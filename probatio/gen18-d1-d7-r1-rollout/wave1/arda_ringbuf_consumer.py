#!/usr/bin/env python3
"""ARDA GEN18 Wave 1 (P3) Audit RingBuf decoder, 4-way accounting reconciler, and AETERNITAS archiver.

Pure Python 3 stdlib. Offline-safe: never loads BPF or mutates /sys/fs/bpf.
Decodes 96-byte struct arda_audit_event_v1 records into canonical arda.audit.ringbuf-event.v1 JSON,
reconciles 4-way audit event accounting (produced, persisted, lost, pending) with strict invariant
checking, and appends events + attested loss/accounting receipts into AETERNITAS EvidenceArchive.
"""

from __future__ import annotations

import argparse
import json
import struct
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence

import os
import select
import signal
import time

# --- Wave 1 offline prep (2026-12-21): robust foedus_evidence_archive resolution -----------------
# The installed layout is /usr/local/libexec/arda/foedus/gen18/arda_ringbuf_consumer.py, so
# parents[2] is /usr/local/libexec/arda and the historical "gen16/foedus-sophia" candidate does not
# exist there (ModuleNotFoundError). Search, in order:
#   1. $ARDA_FOEDUS_LIB_DIR
#   2. the directory holding this file and its parents (covers <foedus>/gen18/ and repo layouts)
#   3. <repo>/gen16/foedus-sophia               (source checkout layout)
#   4. /usr/local/libexec/arda/foedus           (installed location)
#   5. /usr/local/libexec/arda/gen16/foedus-sophia (historical path, kept for compatibility)
# The first directory that contains foedus_evidence_archive.py is prepended to sys.path.
_HERE = Path(__file__).resolve().parent
REPO_ROOT = Path(__file__).resolve().parents[2]
FOEDUS_SOPHIA_DIR = REPO_ROOT / "gen16" / "foedus-sophia"


def foedus_lib_candidates() -> List[Path]:
    cands: List[Path] = []
    env = os.environ.get("ARDA_FOEDUS_LIB_DIR", "").strip()
    if env:
        cands.append(Path(env))
    cands.append(_HERE)
    cands.extend(_HERE.parents)
    cands.append(FOEDUS_SOPHIA_DIR)  # source checkout layout first, so repo tests use the repo library
    cands.append(Path("/usr/local/libexec/arda/foedus"))
    cands.append(Path("/usr/local/libexec/arda/gen16/foedus-sophia"))
    out: List[Path] = []
    seen = set()
    for c in cands:
        k = str(c)
        if k not in seen:
            seen.add(k)
            out.append(c)
    return out


def resolve_foedus_lib_dir() -> Optional[Path]:
    for c in foedus_lib_candidates():
        try:
            if (c / "foedus_evidence_archive.py").is_file():
                return c
        except OSError:
            continue
    return None


FOEDUS_LIB_DIR = resolve_foedus_lib_dir()
if FOEDUS_LIB_DIR is not None and str(FOEDUS_LIB_DIR) in sys.path:
    sys.path.remove(str(FOEDUS_LIB_DIR))
if FOEDUS_LIB_DIR is not None:
    sys.path.insert(0, str(FOEDUS_LIB_DIR))
elif str(FOEDUS_SOPHIA_DIR) not in sys.path:
    sys.path.insert(0, str(FOEDUS_SOPHIA_DIR))

try:
    import foedus_evidence_archive as _fea  # noqa: E402
    from foedus_evidence_archive import EvidenceArchive, utc_now_iso, verify_archive  # noqa: E402
except ModuleNotFoundError as exc:  # pragma: no cover - diagnostic path
    sys.stderr.write(
        "arda_ringbuf_consumer: cannot import foedus_evidence_archive; searched: "
        + ", ".join(str(c) for c in foedus_lib_candidates())
        + " (set ARDA_FOEDUS_LIB_DIR)\n"
    )
    raise exc

# The installed /usr/local/libexec/arda/foedus/foedus_evidence_archive.py predates
# EvidenceArchive.append_audit_event (present in the repo copy). Provide an identical shim so the
# consumer works against either copy without modifying the installed archive library.
_ALLOWED_AUDIT_SCHEMAS = (
    "arda.audit.ringbuf-event.v1",
    "arda.audit.loss-receipt.v1",
    "arda.audit.accounting-receipt.v1",
    "arda.audit.stream-receipt.v1",
)
ARCHIVE_APPEND_SHIM_USED = not hasattr(EvidenceArchive, "append_audit_event")


def archive_append_audit_event(archive: Any, event: Dict[str, Any], *, ts_utc: Optional[str] = None) -> Dict[str, Any]:
    """Append via EvidenceArchive.append_audit_event when present, else validate + append (fsync'd)."""
    meth = getattr(archive, "append_audit_event", None)
    if callable(meth):
        return meth(event, ts_utc=ts_utc)
    if not isinstance(event, dict):
        raise _fea.ArchiveError("audit_event_must_be_dict")
    schema = event.get("schema")
    if schema not in _ALLOWED_AUDIT_SCHEMAS:
        raise _fea.ArchiveError(f"unsupported_audit_schema:{schema!r}")
    return archive.append(event, ts_utc=ts_utc)

# Exact ABI parity with bpf/arda_physical_lsm.foedus-gen18.c struct arda_audit_event_v1 (96 bytes)
AUDIT_EVENT_STRUCT = struct.Struct("<5Q10I16s")
AUDIT_EVENT_SIZE = 96
assert AUDIT_EVENT_STRUCT.size == AUDIT_EVENT_SIZE, "arda_audit_event_v1 struct size drift"

ARDA_AUDIT_ABI_VERSION = 1
ARDA_AUDIT_FLAG_ENFORCED = 1 << 0
ARDA_AUDIT_FLAG_FOEDUS_ENROLLED = 1 << 1

SCHEMA_RINGBUF_EVENT = "arda.audit.ringbuf-event.v1"
SCHEMA_LOSS_RECEIPT = "arda.audit.loss-receipt.v1"
SCHEMA_ACCOUNTING_RECEIPT = "arda.audit.accounting-receipt.v1"

HOOK_SOURCES: Dict[int, str] = {
    1: "bprm_check_security",
    2: "file_open",
    3: "inode_unlink",
    4: "inode_rename",
    5: "socket_connect",
    6: "mmap_file",
    7: "bpf_syscall",
}

ARDA_DENY_LABELS: Dict[int, str] = {
    1: "ARDA_DENY_REASON_LOCKDOWN",
    2: "ARDA_DENY_REASON_REDLINE",
    3: "ARDA_DENY_REASON_MISSING_ACTIVE_GENERATION",
    4: "ARDA_DENY_REASON_ZERO_ACTIVE_GENERATION",
    5: "ARDA_DENY_REASON_MEASURED_EXEC_MISS",
    6: "ARDA_DENY_REASON_INVALID_MODE",
    7: "ARDA_DENY_REASON_HARMONY_MISS",
    8: "ARDA_DENY_REASON_VERITY_UNAVAILABLE",
    9: "ARDA_DENY_REASON_VERITY_DIGEST_MISS",
    10: "ARDA_DENY_REASON_SELECTOR_CHANGED",
}

FOEDUS_DENY_LABELS: Dict[int, str] = {
    1: "FOEDUS_DENY_NOT_PROJECTED",
    2: "FOEDUS_DENY_BAD_PROJECTION",
    3: "FOEDUS_DENY_NO_EXEC_TOOL",
    4: "FOEDUS_DENY_EXPIRED",
    5: "FOEDUS_DENY_TASK_IDENTITY",
    6: "FOEDUS_DENY_BAD_ENROLMENT",
    7: "FOEDUS_DENY_NO_ARDA_SCOPE",
    8: "FOEDUS_DENY_PROTECTED_INODE",
    9: "FOEDUS_DENY_NO_READ",
    10: "FOEDUS_DENY_NO_WRITE",
    11: "FOEDUS_DENY_UNLINK_PROTECTED",
    12: "FOEDUS_DENY_RENAME_PROTECTED",
    13: "FOEDUS_DENY_NET_EGRESS_MODEL",
    14: "FOEDUS_DENY_MMAP_UNMEASURED",
    15: "FOEDUS_DENY_BPF_MAP_MUTATION",
}


class AuditDecodeError(ValueError):
    """Raised when a raw ringbuf payload fails ABI validation."""


class AccountingInvariantError(ValueError):
    """Raised when 4-way audit accounting (produced/persisted/lost/pending) violates invariants."""


def deny_label_for(hook_source_id: int, deny_reason: int, foedus_enrolled: bool) -> str:
    if hook_source_id == 1 and not foedus_enrolled:
        return ARDA_DENY_LABELS.get(deny_reason, f"ARDA_DENY_UNKNOWN_{deny_reason}")
    if hook_source_id == 1 and deny_reason in (8, 9, 10) and foedus_enrolled:
        return ARDA_DENY_LABELS[deny_reason]
    return FOEDUS_DENY_LABELS.get(deny_reason, f"FOEDUS_DENY_UNKNOWN_{deny_reason}")


def encode_audit_event(
    *,
    ts_boottime_ns: int,
    seq: int,
    cgroup_id: int,
    generation: int,
    inode: int,
    dev: int,
    cpu: int,
    pid: int,
    tgid: int,
    uid: int,
    hook_source: int,
    enforcement_mode: int,
    deny_reason: int,
    abi_version: int = ARDA_AUDIT_ABI_VERSION,
    flags: int = ARDA_AUDIT_FLAG_ENFORCED | ARDA_AUDIT_FLAG_FOEDUS_ENROLLED,
    comm: str = "python3",
) -> bytes:
    comm_bytes = comm.encode("utf-8")[:15].ljust(16, b"\x00")
    return AUDIT_EVENT_STRUCT.pack(
        ts_boottime_ns,
        seq,
        cgroup_id,
        generation,
        inode,
        dev,
        cpu,
        pid,
        tgid,
        uid,
        hook_source,
        enforcement_mode,
        deny_reason,
        abi_version,
        flags,
        comm_bytes,
    )


def decode_audit_event(
    raw: bytes,
    *,
    ts_utc: Optional[str] = None,
    loss_delta_since_prev: int = 0,
) -> Dict[str, Any]:
    if not isinstance(raw, (bytes, bytearray, memoryview)):
        raise AuditDecodeError("raw_payload_not_bytes")
    if len(raw) != AUDIT_EVENT_SIZE:
        raise AuditDecodeError(f"invalid_record_size:{len(raw)}!=96")
    (
        ts_boottime_ns,
        seq,
        cgroup_id,
        generation,
        inode,
        dev,
        cpu,
        pid,
        tgid,
        uid,
        hook_source_id,
        enforcement_mode,
        deny_reason,
        abi_version,
        flags,
        comm_raw,
    ) = AUDIT_EVENT_STRUCT.unpack(raw)
    if abi_version != ARDA_AUDIT_ABI_VERSION:
        raise AuditDecodeError(f"unsupported_abi_version:{abi_version}")
    if hook_source_id not in HOOK_SOURCES:
        raise AuditDecodeError(f"unknown_hook_source:{hook_source_id}")
    if loss_delta_since_prev < 0:
        raise AuditDecodeError(f"negative_loss_delta:{loss_delta_since_prev}")

    enforced = bool(flags & ARDA_AUDIT_FLAG_ENFORCED)
    foedus_enrolled = bool(flags & ARDA_AUDIT_FLAG_FOEDUS_ENROLLED)
    comm = bytes(comm_raw).split(b"\x00", 1)[0].decode("utf-8", errors="replace")
    return {
        "schema": SCHEMA_RINGBUF_EVENT,
        "abi_version": abi_version,
        "ts_utc": ts_utc or utc_now_iso(),
        "ts_boottime_ns": ts_boottime_ns,
        "cpu": cpu,
        "seq": seq,
        "cgroup_id": cgroup_id,
        "generation": generation,
        "pid": pid,
        "tgid": tgid,
        "uid": uid,
        "comm": comm,
        "hook_source": HOOK_SOURCES[hook_source_id],
        "enforcement_mode": enforcement_mode,
        "deny_reason": deny_reason,
        "deny_label": deny_label_for(hook_source_id, deny_reason, foedus_enrolled),
        "enforced": enforced,
        "foedus_enrolled": foedus_enrolled,
        "inode": inode,
        "dev": dev,
        "loss_delta_since_prev": loss_delta_since_prev,
    }


def reconcile_audit_accounting(
    *,
    produced: int,
    persisted: int,
    lost: int,
    seq_prev: int = 0,
    seq_curr: Optional[int] = None,
    loss_prev: int = 0,
    loss_curr: Optional[int] = None,
    ts_utc: Optional[str] = None,
) -> Dict[str, Any]:
    """Reconcile 4-way audit accounting: produced == persisted + lost + pending.

    - produced: per-CPU arda_audit_seq sum delta (events emitted by kernel hooks)
    - persisted: arda.audit.ringbuf-event.v1 records archived to AETERNITAS
    - lost: per-CPU arda_audit_loss_counters sum delta (ringbuf reserve failures)
    - pending: in-flight events still buffered in ringbuf (produced - persisted - lost)
    Flags negative pending, negative counters, or counter regressions as invariant violations.
    """
    reasons: List[str] = []
    for name, val in (("produced", produced), ("persisted", persisted), ("lost", lost)):
        if not isinstance(val, int) or isinstance(val, bool) or val < 0:
            reasons.append(f"invalid_{name}:{val!r}")
    if seq_curr is not None and seq_curr < seq_prev:
        reasons.append(f"seq_counter_regression:{seq_curr}<{seq_prev}")
    if loss_curr is not None and loss_curr < loss_prev:
        reasons.append(f"loss_counter_regression:{loss_curr}<{loss_prev}")
    if seq_curr is not None and seq_curr >= seq_prev and isinstance(produced, int) and not isinstance(produced, bool):
        if (seq_curr - seq_prev) != produced:
            reasons.append(f"produced_seq_mismatch:{produced}!={seq_curr - seq_prev}")
    if loss_curr is not None and loss_curr >= loss_prev and isinstance(lost, int) and not isinstance(lost, bool):
        if (loss_curr - loss_prev) != lost:
            reasons.append(f"lost_counter_mismatch:{lost}!={loss_curr - loss_prev}")

    pending: Optional[int] = None
    if not any(r.startswith("invalid_") for r in reasons):
        pending = produced - persisted - lost
        if pending < 0:
            reasons.append(f"accounting_invariant_violation:negative_pending_drift:{pending}")
        elif produced != persisted + lost + pending:
            reasons.append("accounting_invariant_violation:sum_mismatch")

    invariant_ok = len(reasons) == 0
    return {
        "schema": SCHEMA_ACCOUNTING_RECEIPT,
        "ts_utc": ts_utc or utc_now_iso(),
        "produced": produced,
        "persisted": persisted,
        "lost": lost,
        "pending": pending,
        "seq_prev": seq_prev,
        "seq_curr": seq_curr if seq_curr is not None else (seq_prev + produced if isinstance(produced, int) else None),
        "loss_prev": loss_prev,
        "loss_curr": loss_curr if loss_curr is not None else (loss_prev + lost if isinstance(lost, int) else None),
        "invariant_ok": invariant_ok,
        "reasons": reasons,
    }


def make_loss_receipt(
    *,
    loss_delta: int,
    loss_prev: int,
    loss_curr: int,
    produced: Optional[int] = None,
    persisted: Optional[int] = None,
    pending: Optional[int] = None,
    ts_utc: Optional[str] = None,
) -> Dict[str, Any]:
    if loss_delta <= 0:
        raise ValueError(f"loss_delta_must_be_positive:{loss_delta}")
    receipt: Dict[str, Any] = {
        "schema": SCHEMA_LOSS_RECEIPT,
        "ts_utc": ts_utc or utc_now_iso(),
        "loss_delta": loss_delta,
        "loss_prev": loss_prev,
        "loss_curr": loss_curr,
    }
    if produced is not None:
        receipt["produced"] = produced
    if persisted is not None:
        receipt["persisted"] = persisted
    if pending is not None:
        receipt["pending"] = pending
    return receipt


class DuplicateConflictError(ValueError):
    """Raised when a replayed event shares an identity with an archived event but differs in content."""


class DedupHydrationError(ValueError):
    """Raised when the persisted archive cannot be scanned safely for deduplication (fail closed)."""


# Fields excluded from duplicate content comparison: ts_utc is assigned by the consumer at ingest
# time, and loss_delta_since_prev depends on the position of the record within its ingest batch.
_DEDUP_IGNORED_FIELDS = frozenset({"ts_utc", "loss_delta_since_prev"})


def event_identity(event: Dict[str, Any]) -> tuple:
    """Exactly-once identity of an arda.audit.ringbuf-event.v1 record.

    The 96-byte ABI record carries no boot ID, so the identity is
    (boot_id or None, cpu, seq, ts_boottime_ns). ts_boottime_ns pins the record to one
    producer lifetime on a boot, so a per-CPU sequence reset yields a different identity,
    while a byte-identical crash replay matches. When the caller supplies boot_id
    (constructor or ingest_batch) it is stamped on the archived event and included as well,
    so a cold reboot that resets seq to 1 is never mistaken for a replay.
    """
    return (event.get("boot_id"), event["cpu"], event["seq"], event["ts_boottime_ns"])


def _dedup_content(event: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in event.items() if k not in _DEDUP_IGNORED_FIELDS}


def load_persisted_event_identities(archive_dir: Path | str) -> Dict[tuple, Dict[str, Any]]:
    """Scan every sealed and active segment-*.jsonl in archive_dir for persisted ringbuf events.

    Fail closed: an unreadable segment, a torn (non newline-terminated) tail, corrupt JSON or a
    malformed ringbuf event raises DedupHydrationError instead of silently forgetting identities.
    """
    adir = Path(archive_dir)
    seen: Dict[tuple, Dict[str, Any]] = {}
    if not adir.is_dir():
        return seen
    for seg in sorted(adir.glob("segment-*.jsonl")):
        try:
            data = seg.read_bytes()
        except OSError as exc:
            raise DedupHydrationError(f"unreadable_segment:{seg.name}:{exc}") from exc
        if data and not data.endswith(b"\n"):
            raise DedupHydrationError(f"torn_segment_tail:{seg.name}")
        for lineno, line in enumerate(data.splitlines(), 1):
            if not line.strip():
                continue
            try:
                entry = json.loads(line)
            except ValueError as exc:
                raise DedupHydrationError(f"corrupt_json:{seg.name}:{lineno}") from exc
            if not isinstance(entry, dict):
                raise DedupHydrationError(f"corrupt_entry:{seg.name}:{lineno}")
            ev = entry.get("event")
            if not isinstance(ev, dict) or ev.get("schema") != SCHEMA_RINGBUF_EVENT:
                continue
            try:
                key = event_identity(ev)
            except KeyError as exc:
                raise DedupHydrationError(f"malformed_ringbuf_event:{seg.name}:{lineno}:{exc}") from exc
            prior = seen.get(key)
            if prior is not None and _dedup_content(prior) != _dedup_content(ev):
                raise DedupHydrationError(f"conflicting_persisted_identity:{seg.name}:{lineno}:{key!r}")
            seen.setdefault(key, ev)
    return seen


class AuditRingbufConsumer:
    """Stateful offline/live consumer that archives decoded ringbuf events + 4-way accounting."""

    def __init__(
        self,
        archive: EvidenceArchive,
        *,
        boot_id: Optional[str] = None,
        deduplicate: bool = True,
    ) -> None:
        self.archive = archive
        self.boot_id = boot_id
        self.deduplicate = deduplicate
        self.seq_watermark = 0
        self.loss_watermark = 0
        self.total_persisted = 0
        self.total_duplicates_skipped = 0
        # Hydrate the exactly-once index from everything already persisted on disk.
        self._seen: Dict[tuple, Dict[str, Any]] = (
            load_persisted_event_identities(archive.archive_dir) if deduplicate else {}
        )

    def ingest_batch(
        self,
        raw_records: Sequence[bytes],
        *,
        seq_total: Optional[int] = None,
        loss_total: Optional[int] = None,
        ts_utc: Optional[str] = None,
        append_accounting_receipt: bool = True,
        strict: bool = True,
        boot_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        now = ts_utc or utc_now_iso()
        effective_boot = self.boot_id if boot_id is None else boot_id
        prev_loss = self.loss_watermark
        curr_loss = prev_loss if loss_total is None else loss_total
        loss_delta = curr_loss - prev_loss

        prev_seq = self.seq_watermark
        curr_seq = (prev_seq + len(raw_records) + max(0, loss_delta)) if seq_total is None else seq_total
        produced = curr_seq - prev_seq

        # Validate accounting BEFORE mutating watermarks so invariant violations fail closed.
        accounting = reconcile_audit_accounting(
            produced=produced,
            persisted=len(raw_records),
            lost=loss_delta,
            seq_prev=prev_seq,
            seq_curr=curr_seq,
            loss_prev=prev_loss,
            loss_curr=curr_loss,
            ts_utc=now,
        )
        if strict and not accounting["invariant_ok"]:
            raise AccountingInvariantError(";".join(accounting["reasons"]))

        # Decode all records first so a corrupt record fails cleanly before partial writes.
        decoded: List[Dict[str, Any]] = []
        for idx, raw in enumerate(raw_records):
            ev = decode_audit_event(
                raw,
                ts_utc=now,
                loss_delta_since_prev=loss_delta if idx == 0 else 0,
            )
            decoded.append(ev)

        if effective_boot is not None:
            for ev in decoded:
                ev["boot_id"] = effective_boot

        # Re-scan disk before deciding, so events persisted by earlier consumer instances
        # (e.g. before a crash/restart) or other writers are recognised. Fail closed on damage.
        seen = load_persisted_event_identities(self.archive.archive_dir) if self.deduplicate else {}
        to_append: List[Dict[str, Any]] = []
        batch_new: Dict[tuple, Dict[str, Any]] = {}
        duplicates_skipped = 0
        for ev in decoded:
            if not self.deduplicate:
                to_append.append(ev)
                continue
            key = event_identity(ev)
            prior = seen.get(key, batch_new.get(key))
            if prior is None:
                batch_new[key] = ev
                to_append.append(ev)
                continue
            if _dedup_content(prior) != _dedup_content(ev):
                raise DuplicateConflictError(f"duplicate_identity_content_conflict:{key!r}")
            duplicates_skipped += 1

        archived_events: List[Dict[str, Any]] = []
        for ev in to_append:
            archived_events.append(archive_append_audit_event(self.archive, ev, ts_utc=now))
        if self.deduplicate:
            self._seen = seen
            self._seen.update(batch_new)

        loss_receipt_entry: Optional[Dict[str, Any]] = None
        if loss_delta > 0:
            loss_obj = make_loss_receipt(
                loss_delta=loss_delta,
                loss_prev=prev_loss,
                loss_curr=curr_loss,
                produced=accounting["produced"],
                persisted=accounting["persisted"],
                pending=accounting["pending"],
                ts_utc=now,
            )
            loss_receipt_entry = archive_append_audit_event(self.archive, loss_obj, ts_utc=now)

        accounting_entry: Optional[Dict[str, Any]] = None
        if append_accounting_receipt:
            accounting_entry = archive_append_audit_event(self.archive, accounting, ts_utc=now)

        if accounting["invariant_ok"]:
            self.seq_watermark = curr_seq
            self.loss_watermark = curr_loss
            self.total_persisted += len(decoded)
            self.total_duplicates_skipped += duplicates_skipped

        return {
            "ok": accounting["invariant_ok"],
            "persisted_count": len(decoded),
            "appended_count": len(archived_events),
            "duplicates_skipped": duplicates_skipped,
            "loss_receipt_emitted": loss_receipt_entry is not None,
            "accounting": accounting,
            "accounting_archived": accounting_entry is not None,
        }


def _cmd_decode(args: argparse.Namespace) -> int:
    data = Path(args.input).read_bytes()
    if len(data) % AUDIT_EVENT_SIZE != 0:
        print(json.dumps({"ok": False, "error": f"input_not_multiple_of_96:{len(data)}"}), file=sys.stderr)
        return 2
    events = []
    for off in range(0, len(data), AUDIT_EVENT_SIZE):
        events.append(decode_audit_event(data[off : off + AUDIT_EVENT_SIZE]))
    print(json.dumps({"ok": True, "count": len(events), "events": events}, indent=2, sort_keys=True))
    return 0


def _cmd_ingest_fixture(args: argparse.Namespace) -> int:
    data = Path(args.input).read_bytes()
    if len(data) % AUDIT_EVENT_SIZE != 0:
        print(json.dumps({"ok": False, "error": f"input_not_multiple_of_96:{len(data)}"}), file=sys.stderr)
        return 2
    records = [data[off : off + AUDIT_EVENT_SIZE] for off in range(0, len(data), AUDIT_EVENT_SIZE)]
    archive = EvidenceArchive(Path(args.archive_dir))
    consumer = AuditRingbufConsumer(archive)
    res = consumer.ingest_batch(
        records,
        seq_total=args.seq_total,
        loss_total=args.loss_total,
        strict=not args.allow_violation,
    )
    print(json.dumps(res, indent=2, sort_keys=True))
    return 0 if res["ok"] else 1


def _cmd_reconcile(args: argparse.Namespace) -> int:
    rec = reconcile_audit_accounting(
        produced=args.produced,
        persisted=args.persisted,
        lost=args.lost,
    )
    print(json.dumps(rec, indent=2, sort_keys=True))
    return 0 if rec["invariant_ok"] else 1


def _cmd_verify(args: argparse.Namespace) -> int:
    res = verify_archive(Path(args.archive_dir))
    print(json.dumps(res, indent=2, sort_keys=True))
    return 0 if res["ok"] else 1



# --- Wave 1 offline prep: live stream consumer ---------------------------------------------------
SCHEMA_STREAM_RECEIPT = "arda.audit.stream-receipt.v1"
SCHEMA_STREAM_SUMMARY = "arda.gen18.wave1.consume_stream_summary.v1"

_STREAM_STOP = {"requested": False, "signal": None}


def _stream_signal_handler(signum: int, _frame: Any) -> None:
    _STREAM_STOP["requested"] = True
    _STREAM_STOP["signal"] = signal.Signals(signum).name


def read_boot_id() -> Optional[str]:
    try:
        v = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
        return v or None
    except OSError:
        return None


class StreamSequenceTracker:
    """Per-CPU sequence-gap / loss / duplicate / regression tracker for arda_audit_event_v1.

    arda_audit_seq is a PERCPU counter incremented once per emitted event (including events lost on
    ringbuf reserve failure), so on each CPU the seq values of delivered records are strictly
    increasing and a jump seq > last + 1 means (seq - last - 1) events were lost on that CPU.
    Events lost after the last delivered record of a CPU cannot be seen from the record stream
    alone; they are only visible if the per-CPU arda_audit_loss_counters map is sampled
    (--loss-counter-file), and are otherwise bounded at the next event from that CPU.
    """

    def __init__(self, *, assume_start_at_one: bool = True) -> None:
        self.assume_start_at_one = assume_start_at_one
        self.last_seq: Dict[int, int] = {}
        self.first_seq: Dict[int, int] = {}
        self.per_cpu_records: Dict[int, int] = {}
        self.per_cpu_gaps: Dict[int, int] = {}
        self.gap_events: List[Dict[str, Any]] = []
        self.seq_gap_lost_total = 0
        self.duplicates = 0
        self.regressions = 0
        self.records = 0

    def observe(self, raw: bytes) -> int:
        """Return the loss delta attributed to this record (gap before it)."""
        fields = AUDIT_EVENT_STRUCT.unpack(raw)
        seq = int(fields[1])
        cpu = int(fields[6])
        self.records += 1
        self.per_cpu_records[cpu] = self.per_cpu_records.get(cpu, 0) + 1
        delta = 0
        if cpu not in self.last_seq:
            self.first_seq[cpu] = seq
            if self.assume_start_at_one and seq > 1:
                delta = seq - 1
        else:
            last = self.last_seq[cpu]
            if seq == last:
                self.duplicates += 1
                return 0
            if seq < last:
                self.regressions += 1
                self.gap_events.append({"cpu": cpu, "kind": "seq_regression", "prev_seq": last, "seq": seq})
                return 0
            if seq > last + 1:
                delta = seq - last - 1
        self.last_seq[cpu] = seq
        if delta:
            self.seq_gap_lost_total += delta
            self.per_cpu_gaps[cpu] = self.per_cpu_gaps.get(cpu, 0) + delta
            self.gap_events.append({
                "cpu": cpu,
                "kind": "seq_gap",
                "prev_seq": seq - delta - 1,
                "seq": seq,
                "lost": delta,
            })
        return delta


def _write_json_atomic(path: Path, obj: Dict[str, Any]) -> None:
    tmp = path.with_name(path.name + f".tmp.{os.getpid()}")
    data = json.dumps(obj, indent=2, sort_keys=True) + "\n"
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640)
    try:
        os.write(fd, data.encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)


class StreamConsumer:
    """Consumes framed 96-byte records and appends them (fsync'd, hash-chained) to AETERNITAS."""

    def __init__(
        self,
        archive_dir: Path,
        *,
        batch_size: int = 64,
        flush_interval_s: float = 1.0,
        boot_id: Optional[str] = None,
        accounting_receipts: bool = True,
        assume_start_at_one: bool = True,
    ) -> None:
        self.archive_dir = Path(archive_dir)
        self.archive_dir.mkdir(parents=True, exist_ok=True)
        self.archive = EvidenceArchive(self.archive_dir)
        self.consumer = AuditRingbufConsumer(self.archive, boot_id=boot_id)
        self.batch_size = max(1, batch_size)
        self.flush_interval_s = max(0.05, flush_interval_s)
        self.accounting_receipts = accounting_receipts
        self.tracker = StreamSequenceTracker(assume_start_at_one=assume_start_at_one)
        self.pending: List[bytes] = []
        self.pending_gap_loss = 0
        self.batches = 0
        self.appended_events = 0
        self.duplicates_skipped = 0
        self.loss_receipts = 0
        self.decode_errors = 0
        self.kernel_loss_reported: Optional[int] = None
        self.errors: List[str] = []
        self.started_utc = utc_now_iso()

    def add_record(self, raw: bytes) -> None:
        try:
            decode_audit_event(raw)  # validate with the existing decoder before buffering
        except AuditDecodeError as exc:
            self.decode_errors += 1
            self.errors.append(f"decode_error:{exc}")
            return
        gap = self.tracker.observe(raw)
        self.pending.append(bytes(raw))
        self.pending_gap_loss += gap

    def flush(self) -> None:
        if not self.pending and self.pending_gap_loss == 0:
            return
        records = self.pending
        gap_loss = self.pending_gap_loss
        self.pending = []
        self.pending_gap_loss = 0
        prev_seq = self.consumer.seq_watermark
        prev_loss = self.consumer.loss_watermark
        loss_total = prev_loss + gap_loss
        seq_total = prev_seq + len(records) + gap_loss
        try:
            res = self.consumer.ingest_batch(
                records,
                seq_total=seq_total,
                loss_total=loss_total,
                append_accounting_receipt=self.accounting_receipts,
                strict=True,
            )
        except (AccountingInvariantError, DuplicateConflictError, DedupHydrationError) as exc:
            self.errors.append(f"ingest_error:{type(exc).__name__}:{exc}")
            return
        self.batches += 1
        self.appended_events += int(res.get("appended_count", 0))
        self.duplicates_skipped += int(res.get("duplicates_skipped", 0))
        if res.get("loss_receipt_emitted"):
            self.loss_receipts += 1

    def summary(self, *, reason: str, trailing_bytes: int, exit_code: int) -> Dict[str, Any]:
        t = self.tracker
        return {
            "schema": SCHEMA_STREAM_SUMMARY,
            "started_utc": self.started_utc,
            "finished_utc": utc_now_iso(),
            "stop_reason": reason,
            "stop_signal": _STREAM_STOP["signal"],
            "archive_dir": str(self.archive_dir),
            "foedus_lib_dir": str(FOEDUS_LIB_DIR) if FOEDUS_LIB_DIR else None,
            "archive_append_shim_used": ARCHIVE_APPEND_SHIM_USED,
            "records_received": t.records,
            "records_archived": self.appended_events,
            "duplicates_skipped": self.duplicates_skipped,
            "batches_flushed": self.batches,
            "loss_receipts_emitted": self.loss_receipts,
            "seq_gap_lost_total": t.seq_gap_lost_total,
            "seq_gap_events": t.gap_events,
            "duplicate_seq_records": t.duplicates,
            "seq_regressions": t.regressions,
            "decode_errors": self.decode_errors,
            "trailing_partial_bytes": trailing_bytes,
            "kernel_loss_counter_reported": self.kernel_loss_reported,
            "per_cpu_records": {str(k): v for k, v in sorted(t.per_cpu_records.items())},
            "per_cpu_first_seq": {str(k): v for k, v in sorted(t.first_seq.items())},
            "per_cpu_last_seq": {str(k): v for k, v in sorted(t.last_seq.items())},
            "per_cpu_seq_gap_lost": {str(k): v for k, v in sorted(t.per_cpu_gaps.items())},
            "errors": self.errors,
            "exit_code": exit_code,
        }


def _read_kernel_loss_file(path: Optional[str]) -> Optional[int]:
    if not path:
        return None
    try:
        obj = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if isinstance(obj, dict):
        for k in ("loss_total", "lost_total", "lost"):
            v = obj.get(k)
            if isinstance(v, int) and not isinstance(v, bool) and v >= 0:
                return v
    if isinstance(obj, int) and not isinstance(obj, bool) and obj >= 0:
        return obj
    return None


def consume_stream(
    fd: int,
    archive_dir: Path,
    *,
    batch_size: int = 64,
    flush_interval_s: float = 1.0,
    boot_id: Optional[str] = None,
    accounting_receipts: bool = True,
    assume_start_at_one: bool = True,
    summary_file: Optional[Path] = None,
    loss_counter_file: Optional[str] = None,
    receipt: bool = True,
) -> Dict[str, Any]:
    sc = StreamConsumer(
        archive_dir,
        batch_size=batch_size,
        flush_interval_s=flush_interval_s,
        boot_id=boot_id,
        accounting_receipts=accounting_receipts,
        assume_start_at_one=assume_start_at_one,
    )
    buf = bytearray()
    last_flush = time.monotonic()
    reason = "eof"
    try:
        os.set_blocking(fd, False)
    except OSError:
        pass
    while True:
        if _STREAM_STOP["requested"]:
            reason = "signal"
            # Drain whatever is already readable/buffered in the pipe before flushing.
        try:
            ready, _, _ = select.select([fd], [], [], min(0.25, sc.flush_interval_s))
        except InterruptedError:
            ready = []
        except (OSError, ValueError):
            reason = "input_error"
            break
        eof = False
        if ready:
            while True:
                try:
                    chunk = os.read(fd, 65536)
                except BlockingIOError:
                    break
                except InterruptedError:
                    continue
                except OSError:
                    eof = True
                    break
                if not chunk:
                    eof = True
                    break
                buf.extend(chunk)
                if len(chunk) < 65536:
                    break
            n = len(buf) // AUDIT_EVENT_SIZE
            for i in range(n):
                sc.add_record(bytes(buf[i * AUDIT_EVENT_SIZE : (i + 1) * AUDIT_EVENT_SIZE]))
            del buf[: n * AUDIT_EVENT_SIZE]
            if len(sc.pending) >= sc.batch_size:
                sc.flush()
                last_flush = time.monotonic()
        if eof:
            reason = "signal" if _STREAM_STOP["requested"] else "eof"
            break
        if _STREAM_STOP["requested"]:
            # Graceful stop: drain everything the reader already wrote into the pipe
            # (reader closes stdout after its own SIGTERM), bounded to 5 seconds.
            reason = "signal"
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                try:
                    r2, _, _ = select.select([fd], [], [], 0.25)
                except InterruptedError:
                    continue
                if not r2:
                    continue
                try:
                    chunk = os.read(fd, 65536)
                except BlockingIOError:
                    continue
                except InterruptedError:
                    continue
                except OSError:
                    break
                if not chunk:
                    break
                buf.extend(chunk)
            n = len(buf) // AUDIT_EVENT_SIZE
            for i in range(n):
                sc.add_record(bytes(buf[i * AUDIT_EVENT_SIZE : (i + 1) * AUDIT_EVENT_SIZE]))
            del buf[: n * AUDIT_EVENT_SIZE]
            break
        now = time.monotonic()
        if sc.pending and (now - last_flush) >= sc.flush_interval_s:
            sc.flush()
            last_flush = now
    sc.flush()
    trailing = len(buf)
    if trailing:
        sc.errors.append(f"trailing_partial_record_bytes:{trailing}")
    sc.kernel_loss_reported = _read_kernel_loss_file(loss_counter_file)
    exit_code = 0
    if sc.errors or sc.decode_errors:
        exit_code = 1
    summ = sc.summary(reason=reason, trailing_bytes=trailing, exit_code=exit_code)
    if receipt:
        try:
            rec = dict(summ)
            rec["schema"] = SCHEMA_STREAM_RECEIPT
            rec.pop("seq_gap_events", None)
            archive_append_audit_event(sc.archive, rec)
        except Exception as exc:  # noqa: BLE001 - receipt failure must be reported, not hidden
            summ["errors"].append(f"stream_receipt_error:{type(exc).__name__}:{exc}")
            summ["exit_code"] = 1
    summ["archive_verify"] = verify_archive(sc.archive_dir)
    if not summ["archive_verify"].get("ok"):
        summ["exit_code"] = 1
    if summary_file is not None:
        _write_json_atomic(Path(summary_file), summ)
    return summ


def _cmd_consume_stream(args: argparse.Namespace) -> int:
    _STREAM_STOP["requested"] = False
    _STREAM_STOP["signal"] = None
    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(sig, _stream_signal_handler)
    signal.signal(signal.SIGPIPE, signal.SIG_DFL)
    fd_to_close: Optional[int] = None
    if args.fd is not None:
        fd = args.fd
    elif args.input and args.input != "-":
        fd = os.open(args.input, os.O_RDONLY)
        fd_to_close = fd
    else:
        fd = sys.stdin.fileno()
    boot_id = args.boot_id
    if boot_id == "auto":
        boot_id = read_boot_id()
    elif boot_id in ("", "none"):
        boot_id = None
    try:
        summ = consume_stream(
            fd,
            Path(args.archive_dir),
            batch_size=args.batch_size,
            flush_interval_s=args.flush_interval,
            boot_id=boot_id,
            accounting_receipts=not args.no_accounting_receipts,
            assume_start_at_one=not args.no_assume_start_at_one,
            summary_file=Path(args.summary_file) if args.summary_file else None,
            loss_counter_file=args.loss_counter_file,
            receipt=not args.no_receipt,
        )
    finally:
        if fd_to_close is not None:
            os.close(fd_to_close)
    print(json.dumps(summ, indent=2, sort_keys=True))
    return int(summ["exit_code"])

def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="ARDA GEN18 Audit RingBuf consumer & 4-way accounting CLI")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_dec = sub.add_parser("decode", help="Decode raw 96-byte arda_audit_event_v1 binary file")
    p_dec.add_argument("--input", required=True)
    p_dec.set_defaults(func=_cmd_decode)

    p_ing = sub.add_parser("ingest-fixture", help="Ingest raw 96-byte fixture into AETERNITAS archive")
    p_ing.add_argument("--input", required=True)
    p_ing.add_argument("--archive-dir", required=True)
    p_ing.add_argument("--seq-total", type=int, default=None)
    p_ing.add_argument("--loss-total", type=int, default=None)
    p_ing.add_argument("--allow-violation", action="store_true")
    p_ing.set_defaults(func=_cmd_ingest_fixture)

    p_rec = sub.add_parser("reconcile", help="Reconcile 4-way audit accounting (produced/persisted/lost/pending)")
    p_rec.add_argument("--produced", type=int, required=True)
    p_rec.add_argument("--persisted", type=int, required=True)
    p_rec.add_argument("--lost", type=int, required=True)
    p_rec.set_defaults(func=_cmd_reconcile)

    p_str = sub.add_parser(
        "consume-stream",
        help="Consume continuous framed 96-byte arda_audit_event_v1 records from stdin/--fd/--input into the archive",
    )
    p_str.add_argument("--archive-dir", required=True)
    src = p_str.add_mutually_exclusive_group()
    src.add_argument("--input", default=None, help="Input file path, or '-' for stdin (default: stdin)")
    src.add_argument("--fd", type=int, default=None, help="Read from an already-open file descriptor")
    p_str.add_argument("--batch-size", type=int, default=64)
    p_str.add_argument("--flush-interval", type=float, default=1.0, help="Seconds before a partial batch is flushed")
    p_str.add_argument("--boot-id", default="auto", help="'auto' (read /proc boot_id), 'none', or an explicit id")
    p_str.add_argument("--summary-file", default=None, help="Write the JSON stream summary atomically here")
    p_str.add_argument("--loss-counter-file", default=None, help="Optional JSON file with kernel loss_total to record")
    p_str.add_argument("--no-accounting-receipts", action="store_true")
    p_str.add_argument("--no-receipt", action="store_true", help="Do not append the final stream receipt")
    p_str.add_argument("--no-assume-start-at-one", action="store_true",
                       help="Do not count seq>1 on a CPU's first record as lost")
    p_str.set_defaults(func=_cmd_consume_stream)

    p_ver = sub.add_parser("verify", help="Verify AETERNITAS evidence archive hash chain")
    p_ver.add_argument("--archive-dir", required=True)
    p_ver.set_defaults(func=_cmd_verify)

    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
