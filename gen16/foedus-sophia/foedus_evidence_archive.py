#!/usr/bin/env python3
"""ARDA AETERNITAS-FOEDUS bounded historical evidence archive and in-place operational state writer.

Implements the AETERNITAS three-lifecycle separation for FOEDUS:
  1. Constitutional authority: fixed 2 inodes (authority key + signed deployment envelope).
  2. Operational authorization: bounded in-place files (sophia-current.json, active receipt,
     journal.sqlite, replay.sqlite) updated via flock + seek/write/truncate/fsync so st_ino
     never churns across 30-minute Sophia refreshes.
  3. Historical evidence: bounded hash-chained JSONL segments (arda.foedus.evidence-segment.v1)
     with segment rotation and sealed manifests (arda.foedus.evidence-segment-seal.v1), replacing
     unbounded per-event files under /var/lib/arda/foedus/events/.

Pure Python standard library (zero external dependencies).
"""
from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import fcntl
import hashlib
import json
import os
import re
import shutil
import sys
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

SCHEMA_EVIDENCE_SEGMENT = "arda.foedus.evidence-segment.v1"
SCHEMA_EVIDENCE_SEAL = "arda.foedus.evidence-segment-seal.v1"
GENESIS_SHA256 = "0" * 64
DEFAULT_MAX_ENTRIES = 1024
DEFAULT_MAX_BYTES = 4 * 1024 * 1024  # 4 MiB

_SEG_RE = re.compile(r"^segment-(\d{6})\.jsonl$")
_SEAL_RE = re.compile(r"^segment-(\d{6})\.seal\.json$")


class ArchiveError(Exception):
    pass


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def canonical_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def canonical_sha256(obj: Any) -> str:
    return hashlib.sha256(canonical_bytes(obj)).hexdigest()


def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def write_json_in_place(path: Path, obj: Dict[str, Any], mode: int = 0o644) -> int:
    """Write JSON to path in-place under an exclusive flock, preserving st_ino if the file exists.

    Creates the file with mode on first write. Returns the file st_ino.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = (json.dumps(obj, indent=2, sort_keys=True) + "\n").encode("utf-8")
    existed = path.exists()
    fd = os.open(str(path), os.O_RDWR | os.O_CREAT, mode)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        try:
            if not existed:
                os.fchmod(fd, mode)
            os.lseek(fd, 0, os.SEEK_SET)
            view = memoryview(raw)
            written = 0
            while written < len(raw):
                n = os.write(fd, view[written:])
                if n <= 0:
                    raise OSError("short_write_in_place")
                written += n
            os.ftruncate(fd, len(raw))
            os.fsync(fd)
            return os.fstat(fd).st_ino
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


@contextlib.contextmanager
def _lock_dir(directory: Path) -> Iterator[None]:
    """Acquire an exclusive flock on the directory fd without creating extra regular files."""
    directory.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(directory), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def _segment_path(archive_dir: Path, segment_id: int) -> Path:
    return archive_dir / f"segment-{segment_id:06d}.jsonl"


def _seal_path(archive_dir: Path, segment_id: int) -> Path:
    return archive_dir / f"segment-{segment_id:06d}.seal.json"


def list_segment_ids(archive_dir: Path) -> List[int]:
    if not archive_dir.is_dir():
        return []
    ids: List[int] = []
    for entry in archive_dir.iterdir():
        m = _SEG_RE.match(entry.name)
        if m and entry.is_file():
            ids.append(int(m.group(1)))
    ids.sort()
    return ids


def _read_segment_tail(seg_path: Path) -> Tuple[int, Optional[int], Optional[int], Optional[str], Optional[str], int]:
    """Return (entry_count, first_seq, last_seq, first_prev_sha256, last_entry_sha256, byte_size)."""
    if not seg_path.is_file():
        return 0, None, None, None, None, 0
    size = seg_path.stat().st_size
    count = 0
    first_seq: Optional[int] = None
    last_seq: Optional[int] = None
    first_prev: Optional[str] = None
    last_hash: Optional[str] = None
    with seg_path.open("r", encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, 1):
            s = line.strip()
            if not s:
                continue
            try:
                rec = json.loads(s)
            except ValueError as exc:
                raise ArchiveError(f"corrupt_json:{seg_path.name}:{lineno}:{exc}")
            if not isinstance(rec, dict):
                raise ArchiveError(f"corrupt_entry_type:{seg_path.name}:{lineno}")
            seq = rec.get("seq")
            eh = rec.get("entry_sha256")
            if not isinstance(seq, int) or isinstance(seq, bool) or not isinstance(eh, str):
                raise ArchiveError(f"corrupt_entry_fields:{seg_path.name}:{lineno}")
            if count == 0:
                first_seq = seq
                first_prev = rec.get("prev_sha256")
            last_seq = seq
            last_hash = eh
            count += 1
    return count, first_seq, last_seq, first_prev, last_hash, size


class EvidenceArchive:
    """Bounded, hash-chained, segment-sealed append-only evidence archive."""

    def __init__(
        self,
        archive_dir: Path | str,
        *,
        max_entries: int = DEFAULT_MAX_ENTRIES,
        max_bytes: int = DEFAULT_MAX_BYTES,
        mode: int = 0o640,
    ) -> None:
        if max_entries < 1:
            raise ArchiveError("max_entries_must_be_positive")
        if max_bytes < 256:
            raise ArchiveError("max_bytes_too_small")
        self.archive_dir = Path(archive_dir)
        self.max_entries = max_entries
        self.max_bytes = max_bytes
        self.mode = mode

    def _previous_seal_info(self, segment_id: int) -> Tuple[str, str, int]:
        """Return (prev_segment_sha256, prev_entry_sha256, next_seq) from prior segments."""
        seg_ids = [sid for sid in list_segment_ids(self.archive_dir) if sid < segment_id]
        if not seg_ids:
            return GENESIS_SHA256, GENESIS_SHA256, 0
        prev_id = seg_ids[-1]
        sp = _seal_path(self.archive_dir, prev_id)
        if sp.is_file():
            seal_obj = json.loads(sp.read_text(encoding="utf-8"))
            return (
                str(seal_obj["segment_sha256"]),
                str(seal_obj["last_entry_sha256"]),
                int(seal_obj["last_seq"]) + 1,
            )
        count, _, last_seq, _, last_hash, _ = _read_segment_tail(_segment_path(self.archive_dir, prev_id))
        if count == 0 or last_seq is None or last_hash is None:
            return GENESIS_SHA256, GENESIS_SHA256, 0
        return file_sha256(_segment_path(self.archive_dir, prev_id)), last_hash, last_seq + 1

    def _seal_locked(self, segment_id: int, *, sealed_at_utc: Optional[str] = None) -> Dict[str, Any]:
        seg_path = _segment_path(self.archive_dir, segment_id)
        if not seg_path.is_file():
            raise ArchiveError(f"segment_missing:{seg_path.name}")
        sp = _seal_path(self.archive_dir, segment_id)
        if sp.is_file():
            return json.loads(sp.read_text(encoding="utf-8"))
        count, first_seq, last_seq, first_prev, last_hash, _ = _read_segment_tail(seg_path)
        if count == 0 or first_seq is None or last_seq is None or last_hash is None:
            raise ArchiveError(f"cannot_seal_empty_segment:{seg_path.name}")
        prev_seg_sha, _, _ = self._previous_seal_info(segment_id)
        body = {
            "schema": SCHEMA_EVIDENCE_SEAL,
            "segment_id": segment_id,
            "segment_file": seg_path.name,
            "first_seq": first_seq,
            "last_seq": last_seq,
            "entry_count": count,
            "prev_segment_sha256": prev_seg_sha,
            "first_prev_sha256": first_prev or GENESIS_SHA256,
            "last_entry_sha256": last_hash,
            "segment_sha256": file_sha256(seg_path),
            "sealed_at_utc": sealed_at_utc or utc_now_iso(),
        }
        manifest = dict(body)
        manifest["seal_sha256"] = canonical_sha256(body)
        write_json_in_place(sp, manifest, mode=self.mode)
        return manifest

    def seal(self, segment_id: Optional[int] = None, *, sealed_at_utc: Optional[str] = None) -> Dict[str, Any]:
        with _lock_dir(self.archive_dir):
            if segment_id is None:
                ids = list_segment_ids(self.archive_dir)
                if not ids:
                    raise ArchiveError("no_segments_to_seal")
                segment_id = ids[-1]
            return self._seal_locked(segment_id, sealed_at_utc=sealed_at_utc)

    def _active_segment_locked(self, *, ts_utc: Optional[str] = None) -> Tuple[int, int, str]:
        """Return (active_segment_id, next_seq, prev_entry_sha256), rotating if full."""
        ids = list_segment_ids(self.archive_dir)
        if not ids:
            return 1, 0, GENESIS_SHA256
        cur = ids[-1]
        if _seal_path(self.archive_dir, cur).is_file():
            next_id = cur + 1
            _, prev_hash, next_seq = self._previous_seal_info(next_id)
            return next_id, next_seq, prev_hash
        seg_path = _segment_path(self.archive_dir, cur)
        count, _, last_seq, _, last_hash, size = _read_segment_tail(seg_path)
        if count >= self.max_entries or size >= self.max_bytes:
            self._seal_locked(cur, sealed_at_utc=ts_utc)
            next_id = cur + 1
            _, prev_hash, next_seq = self._previous_seal_info(next_id)
            return next_id, next_seq, prev_hash
        if count == 0 or last_seq is None or last_hash is None:
            _, prev_hash, next_seq = self._previous_seal_info(cur)
            return cur, next_seq, prev_hash
        return cur, last_seq + 1, last_hash

    def append(self, event: Dict[str, Any], *, ts_utc: Optional[str] = None) -> Dict[str, Any]:
        """Append a single canonical hash-chained event entry to the active segment."""
        if not isinstance(event, dict):
            raise ArchiveError("event_must_be_dict")
        now_str = ts_utc or utc_now_iso()
        with _lock_dir(self.archive_dir):
            seg_id, seq, prev_hash = self._active_segment_locked(ts_utc=now_str)
            body = {
                "schema": SCHEMA_EVIDENCE_SEGMENT,
                "segment_id": seg_id,
                "seq": seq,
                "ts_utc": now_str,
                "prev_sha256": prev_hash,
                "event": event,
            }
            entry = dict(body)
            entry["entry_sha256"] = canonical_sha256(body)
            line = canonical_bytes(entry) + b"\n"
            seg_path = _segment_path(self.archive_dir, seg_id)
            existed = seg_path.exists()
            fd = os.open(str(seg_path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, self.mode)
            try:
                if not existed:
                    os.fchmod(fd, self.mode)
                view = memoryview(line)
                written = 0
                while written < len(line):
                    n = os.write(fd, view[written:])
                    if n <= 0:
                        raise OSError("short_write_segment")
                    written += n
                os.fsync(fd)
            finally:
                os.close(fd)
            return entry


    ALLOWED_AUDIT_SCHEMAS = (
        "arda.audit.ringbuf-event.v1",
        "arda.audit.loss-receipt.v1",
        "arda.audit.accounting-receipt.v1",
    )

    def append_audit_event(self, event: Dict[str, Any], *, ts_utc: Optional[str] = None) -> Dict[str, Any]:
        """Validate and append an ARDA GEN18 audit ringbuf event or accounting/loss receipt."""
        if not isinstance(event, dict):
            raise ArchiveError("audit_event_must_be_dict")
        schema = event.get("schema")
        if schema not in self.ALLOWED_AUDIT_SCHEMAS:
            raise ArchiveError(f"unsupported_audit_schema:{schema!r}")
        return self.append(event, ts_utc=ts_utc)


def verify_archive(archive_dir: Path | str) -> Dict[str, Any]:
    """Verify hash-chain integrity across all segments and sealed manifests in archive_dir."""
    adir = Path(archive_dir)
    errors: List[str] = []
    if not adir.is_dir():
        return {
            "ok": False,
            "archive_dir": str(adir),
            "segments": 0,
            "sealed_segments": 0,
            "total_entries": 0,
            "last_entry_sha256": None,
            "errors": [f"archive_dir_missing:{adir}"],
        }

    seg_ids = list_segment_ids(adir)
    for p in sorted(adir.iterdir(), key=lambda x: x.name):
        m = _SEAL_RE.match(p.name)
        if m and int(m.group(1)) not in seg_ids:
            errors.append(f"orphan_seal_without_segment:{p.name}")

    expected_seq = 0
    prev_entry_sha = GENESIS_SHA256
    prev_seg_sha = GENESIS_SHA256
    sealed_count = 0
    total_entries = 0

    for idx, sid in enumerate(seg_ids):
        seg_path = _segment_path(adir, sid)
        seg_count = 0
        seg_first_seq: Optional[int] = None
        seg_last_seq: Optional[int] = None
        seg_first_prev: Optional[str] = None
        seg_last_hash: Optional[str] = None

        with seg_path.open("r", encoding="utf-8") as fh:
            for lineno, raw_line in enumerate(fh, 1):
                s = raw_line.strip()
                if not s:
                    continue
                try:
                    rec = json.loads(s)
                except ValueError as exc:
                    errors.append(f"invalid_json:{seg_path.name}:{lineno}:{exc}")
                    continue
                if not isinstance(rec, dict):
                    errors.append(f"non_object_entry:{seg_path.name}:{lineno}")
                    continue
                if rec.get("schema") != SCHEMA_EVIDENCE_SEGMENT:
                    errors.append(f"schema_mismatch:{seg_path.name}:{lineno}:{rec.get('schema')}")
                if rec.get("segment_id") != sid:
                    errors.append(f"segment_id_mismatch:{seg_path.name}:{lineno}:{rec.get('segment_id')}!={sid}")
                seq = rec.get("seq")
                if seq != expected_seq:
                    errors.append(f"seq_gap_or_mismatch:{seg_path.name}:{lineno}:got={seq}:expected={expected_seq}")
                if rec.get("prev_sha256") != prev_entry_sha:
                    errors.append(f"prev_sha256_mismatch:{seg_path.name}:{lineno}")
                got_hash = rec.get("entry_sha256")
                body = {k: v for k, v in rec.items() if k != "entry_sha256"}
                want_hash = canonical_sha256(body)
                if got_hash != want_hash:
                    errors.append(f"entry_sha256_tampered:{seg_path.name}:{lineno}")
                if seg_count == 0:
                    seg_first_seq = seq
                    seg_first_prev = rec.get("prev_sha256")
                seg_last_seq = seq
                seg_last_hash = got_hash if isinstance(got_hash, str) else want_hash
                prev_entry_sha = seg_last_hash
                expected_seq = (seq + 1) if isinstance(seq, int) and not isinstance(seq, bool) else expected_seq + 1
                seg_count += 1
                total_entries += 1

        if seg_count == 0:
            errors.append(f"empty_segment:{seg_path.name}")

        actual_seg_sha = file_sha256(seg_path)
        sp = _seal_path(adir, sid)
        if sp.is_file():
            sealed_count += 1
            try:
                seal_obj = json.loads(sp.read_text(encoding="utf-8"))
            except ValueError as exc:
                errors.append(f"invalid_seal_json:{sp.name}:{exc}")
                prev_seg_sha = actual_seg_sha
                continue
            if seal_obj.get("schema") != SCHEMA_EVIDENCE_SEAL:
                errors.append(f"seal_schema_mismatch:{sp.name}")
            seal_body = {k: v for k, v in seal_obj.items() if k != "seal_sha256"}
            if seal_obj.get("seal_sha256") != canonical_sha256(seal_body):
                errors.append(f"seal_sha256_tampered:{sp.name}")
            if seal_obj.get("segment_sha256") != actual_seg_sha:
                errors.append(f"seal_segment_sha256_mismatch:{sp.name}")
            if seal_obj.get("prev_segment_sha256") != prev_seg_sha:
                errors.append(f"seal_prev_segment_sha256_mismatch:{sp.name}")
            if seal_obj.get("entry_count") != seg_count:
                errors.append(f"seal_entry_count_mismatch:{sp.name}")
            if seal_obj.get("first_seq") != seg_first_seq or seal_obj.get("last_seq") != seg_last_seq:
                errors.append(f"seal_seq_range_mismatch:{sp.name}")
            if seal_obj.get("first_prev_sha256") != seg_first_prev:
                errors.append(f"seal_first_prev_mismatch:{sp.name}")
            if seal_obj.get("last_entry_sha256") != seg_last_hash:
                errors.append(f"seal_last_entry_sha256_mismatch:{sp.name}")
        elif idx < len(seg_ids) - 1:
            errors.append(f"unsealed_non_tail_segment:{seg_path.name}")

        prev_seg_sha = actual_seg_sha

    return {
        "ok": len(errors) == 0,
        "archive_dir": str(adir),
        "segments": len(seg_ids),
        "sealed_segments": sealed_count,
        "total_entries": total_entries,
        "last_entry_sha256": prev_entry_sha if total_entries > 0 else None,
        "errors": errors,
    }


def _discover_legacy_files(state_dir: Path) -> List[Path]:
    """Deterministically discover legacy per-event files and retired receipts under state_dir."""
    active_receipt_resolved: Optional[Path] = None
    cur_path = state_dir / "sophia-current.json"
    if cur_path.is_file():
        try:
            cur_obj = json.loads(cur_path.read_text(encoding="utf-8"))
            rp = cur_obj.get("sophia_receipt_path")
            if isinstance(rp, str) and rp:
                active_receipt_resolved = Path(rp).resolve()
        except (OSError, ValueError):
            pass

    found: List[Path] = []
    events_dir = state_dir / "events"
    if events_dir.is_dir():
        for p in sorted(events_dir.iterdir(), key=lambda x: x.name):
            if p.is_file() and p.suffix == ".json" and not p.is_symlink():
                found.append(p)

    for p in sorted(state_dir.iterdir(), key=lambda x: x.name):
        if not p.is_file() or p.is_symlink():
            continue
        if p.name == "sophia-current.json":
            continue
        if p.name.startswith("sophia-") and p.suffix == ".json":
            if active_receipt_resolved is not None and p.resolve() == active_receipt_resolved:
                continue
            found.append(p)

    def _sort_key(path: Path) -> Tuple[str, str]:
        ts = ""
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                ts = str(data.get("timestamp_utc") or data.get("issued_at") or "")
        except (OSError, ValueError):
            pass
        return (ts, str(path.relative_to(state_dir)))

    found.sort(key=_sort_key)
    return found


def compact_legacy_events(
    state_dir: Path | str,
    *,
    archive_dir: Optional[Path | str] = None,
    dry_run: bool = False,
    archive_originals: bool = False,
    backup_dir: Optional[Path | str] = None,
    mode: int = 0o640,
) -> Dict[str, Any]:
    """Deterministically and idempotently compact legacy per-event files & retired receipts into segment-000000.

    Originals are NEVER removed unless BOTH archive_originals=True and backup_dir is provided
    (copied + SHA256SUMS verified before removal).
    """
    sdir = Path(state_dir)
    adir = Path(archive_dir) if archive_dir is not None else (sdir / "archive")
    if archive_originals and not backup_dir:
        raise ArchiveError("archive_originals_requires_backup_dir")

    seg0 = _segment_path(adir, 0)
    seal0 = _seal_path(adir, 0)
    legacy_files = _discover_legacy_files(sdir)

    if seal0.is_file():
        existing = json.loads(seal0.read_text(encoding="utf-8"))
        return {
            "status": "already_compacted",
            "ok": True,
            "dry_run": dry_run,
            "segment_file": str(seg0),
            "seal_file": str(seal0),
            "existing_entry_count": existing.get("entry_count"),
            "remaining_legacy_files": len(legacy_files),
            "archived_originals": 0,
        }

    if dry_run:
        return {
            "status": "dry_run",
            "ok": True,
            "dry_run": True,
            "legacy_file_count": len(legacy_files),
            "legacy_files": [str(p.relative_to(sdir)) for p in legacy_files],
            "target_segment": str(seg0),
            "target_seal": str(seal0),
        }

    if not legacy_files:
        return {
            "status": "no_legacy_files",
            "ok": True,
            "dry_run": False,
            "legacy_file_count": 0,
            "archived_originals": 0,
        }

    with _lock_dir(adir):
        if seg0.exists():
            raise ArchiveError(f"unsealed_segment0_exists:{seg0}")
        if list_segment_ids(adir):
            raise ArchiveError("archive_already_has_segments_cannot_prepend_segment0")

        prev_hash = GENESIS_SHA256
        fd = os.open(str(seg0), os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
        try:
            os.fchmod(fd, mode)
            for seq, src in enumerate(legacy_files):
                rel = str(src.relative_to(sdir))
                raw_bytes = src.read_bytes()
                orig_sha = hashlib.sha256(raw_bytes).hexdigest()
                try:
                    parsed: Any = json.loads(raw_bytes.decode("utf-8"))
                except (ValueError, UnicodeDecodeError):
                    parsed = {"raw_utf8_fallback": raw_bytes.decode("utf-8", errors="replace")}
                ts = (
                    parsed.get("timestamp_utc")
                    if isinstance(parsed, dict) and isinstance(parsed.get("timestamp_utc"), str)
                    else utc_now_iso()
                )
                body = {
                    "schema": SCHEMA_EVIDENCE_SEGMENT,
                    "segment_id": 0,
                    "seq": seq,
                    "ts_utc": ts,
                    "prev_sha256": prev_hash,
                    "event": {
                        "compacted_from": rel,
                        "original_sha256": orig_sha,
                        "payload": parsed,
                    },
                }
                entry = dict(body)
                entry["entry_sha256"] = canonical_sha256(body)
                line = canonical_bytes(entry) + b"\n"
                os.write(fd, line)
                prev_hash = entry["entry_sha256"]
            os.fsync(fd)
        finally:
            os.close(fd)

        seal_manifest = EvidenceArchive(adir, mode=mode)._seal_locked(0)

    archived_count = 0
    if archive_originals and backup_dir is not None:
        bdir = Path(backup_dir)
        bdir.mkdir(parents=True, exist_ok=True)
        sums_lines: List[str] = []
        for src in legacy_files:
            rel = src.relative_to(sdir)
            dst = bdir / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
            src_sha = file_sha256(src)
            dst_sha = file_sha256(dst)
            if src_sha != dst_sha:
                raise ArchiveError(f"backup_checksum_mismatch:{rel}")
            sums_lines.append(f"{dst_sha}  {rel.as_posix()}\n")
        (bdir / "SHA256SUMS").write_text("".join(sums_lines), encoding="utf-8")
        for src in legacy_files:
            src.unlink()
            archived_count += 1

    return {
        "status": "compacted",
        "ok": True,
        "dry_run": False,
        "legacy_file_count": len(legacy_files),
        "segment_file": str(seg0),
        "seal_file": str(seal0),
        "seal": seal_manifest,
        "archived_originals": archived_count,
    }


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_ver = sub.add_parser("verify", help="Verify hash chain across all archive segments")
    p_ver.add_argument("--archive-dir", required=True)

    p_comp = sub.add_parser("compact", help="Compact legacy per-event files into sealed segment-000000")
    p_comp.add_argument("--state-dir", required=True)
    p_comp.add_argument("--archive-dir", default=None)
    p_comp.add_argument("--dry-run", action="store_true")
    p_comp.add_argument("--archive-originals", action="store_true")
    p_comp.add_argument("--backup-dir", default=None)

    p_seal = sub.add_parser("seal", help="Seal the current active segment")
    p_seal.add_argument("--archive-dir", required=True)
    p_seal.add_argument("--segment-id", type=int, default=None)

    args = ap.parse_args(argv)
    try:
        if args.cmd == "verify":
            res = verify_archive(args.archive_dir)
            print(json.dumps(res, indent=2, sort_keys=True))
            return 0 if res["ok"] else 1
        if args.cmd == "compact":
            res = compact_legacy_events(
                args.state_dir,
                archive_dir=args.archive_dir,
                dry_run=args.dry_run,
                archive_originals=args.archive_originals,
                backup_dir=args.backup_dir,
            )
            print(json.dumps(res, indent=2, sort_keys=True))
            return 0 if res["ok"] else 1
        if args.cmd == "seal":
            res = EvidenceArchive(args.archive_dir).seal(args.segment_id)
            print(json.dumps(res, indent=2, sort_keys=True))
            return 0
    except ArchiveError as exc:
        print(f"ARCHIVE_ERROR: {exc}", file=sys.stderr)
        return 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
