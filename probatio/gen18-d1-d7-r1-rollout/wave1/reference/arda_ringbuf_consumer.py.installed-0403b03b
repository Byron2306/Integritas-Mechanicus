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

REPO_ROOT = Path(__file__).resolve().parents[2]
FOEDUS_SOPHIA_DIR = REPO_ROOT / "gen16" / "foedus-sophia"
if str(FOEDUS_SOPHIA_DIR) not in sys.path:
    sys.path.insert(0, str(FOEDUS_SOPHIA_DIR))

from foedus_evidence_archive import EvidenceArchive, utc_now_iso, verify_archive  # noqa: E402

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
            archived_events.append(self.archive.append_audit_event(ev, ts_utc=now))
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
            loss_receipt_entry = self.archive.append_audit_event(loss_obj, ts_utc=now)

        accounting_entry: Optional[Dict[str, Any]] = None
        if append_accounting_receipt:
            accounting_entry = self.archive.append_audit_event(accounting, ts_utc=now)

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

    p_ver = sub.add_parser("verify", help="Verify AETERNITAS evidence archive hash chain")
    p_ver.add_argument("--archive-dir", required=True)
    p_ver.set_defaults(func=_cmd_verify)

    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
