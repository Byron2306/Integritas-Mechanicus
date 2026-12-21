#!/usr/bin/env python3
"""ARDA R25E2 CONCORDIA SEMANTICA -- Canonical Audit ABI v1, Reconciler, AETERNITAS Archive & HeadAuth Gate.

Pure Python 3 stdlib. Offline-safe: never loads BPF or mutates /sys/fs/bpf.

Single semantic bridge uniting:
  - E2.1: Shared C header (arda_audit_abi_v1.h) + JSON spec (arda_audit_abi_v1.json)
  - E2.2: Exact 96-byte serialization parity ("<5Q10I16s")
  - E2.3: Exhaustive non-colliding denial-code & hook-source mapping
  - E2.4: Per-CPU monotonic sequence reconciliation across interleaved CPUs
  - E2.5: 4-way loss-counter accounting (produced == persisted + lost + pending)
  - E2.8: AETERNITAS hash-chained JSONL evidence archive (arda.foedus.evidence-segment.v1)
  - E2.9: HeadAuth NT-03 telemetry loss fail-closed admission gate (Nat.eqb (gh_nt03_lost h) 0)
"""

from __future__ import annotations

import hashlib
import json
import re
import struct
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

BPF_DIR = Path(__file__).resolve().parent / "bpf"
DEFAULT_ABI_HEADER_PATH = BPF_DIR / "arda_audit_abi_v1.h"
DEFAULT_ABI_JSON_PATH = BPF_DIR / "arda_audit_abi_v1.json"

AUDIT_EVENT_STRUCT = struct.Struct("<5Q10I16s")
AUDIT_EVENT_SIZE = 96
assert AUDIT_EVENT_STRUCT.size == AUDIT_EVENT_SIZE, "arda_audit_event_v1 struct size drift"

ARDA_AUDIT_ABI_VERSION = 1
ARDA_AUDIT_FLAG_ENFORCED = 1 << 0
ARDA_AUDIT_FLAG_FOEDUS_ENROLLED = 1 << 1

SCHEMA_RINGBUF_EVENT = "arda.audit.ringbuf-event.v1"
SCHEMA_LOSS_RECEIPT = "arda.audit.loss-receipt.v1"
SCHEMA_ACCOUNTING_RECEIPT = "arda.audit.accounting-receipt.v1"
SCHEMA_EVIDENCE_SEGMENT = "arda.foedus.evidence-segment.v1"
SCHEMA_EVIDENCE_SEGMENT_SEAL = "arda.foedus.evidence-segment-seal.v1"

GENESIS_SHA256 = "0" * 64

ENFORCEMENT_MODE_LABELS: Dict[int, str] = {
    0: "ARDA_MODE_AUDIT",
    1: "ARDA_MODE_LEGACY_INODE",
    2: "ARDA_MODE_FSVERITY_STRICT",
    3: "ARDA_MODE_SCOPED_STRICT",
}

HOOK_SOURCE_LABELS: Dict[int, str] = {
    1: "bprm_check_security",
    2: "file_open",
    3: "inode_unlink",
    4: "inode_rename",
    5: "socket_connect",
    6: "mmap_file",
    7: "bpf_syscall",
}

HOOK_SOURCE_MACROS: Dict[int, str] = {
    1: "ARDA_AUDIT_SRC_BPRM",
    2: "ARDA_AUDIT_SRC_FILE_OPEN",
    3: "ARDA_AUDIT_SRC_INODE_UNLINK",
    4: "ARDA_AUDIT_SRC_INODE_RENAME",
    5: "ARDA_AUDIT_SRC_SOCKET_CONNECT",
    6: "ARDA_AUDIT_SRC_MMAP_FILE",
    7: "ARDA_AUDIT_SRC_BPF_SYSCALL",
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
    11: "ARDA_DENY_REASON_FSVERITY_NOT_ENABLED",
    12: "ARDA_DENY_REASON_LOCKDOWN_WRITE",
    13: "ARDA_DENY_REASON_LOCKDOWN_CONNECT",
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

_BPRM_SHARED_ARDA_DENY_CODES = frozenset({8, 9, 10})

VALID_HEADAUTH_STAGES = frozenset({"Seed", "Reissue"})
REFUSED_HEADAUTH_STAGES = frozenset({"Withdraw", "Restore", "Stale", "Missing"})


class AuditDecodeError(ValueError):
    """Raised when a raw 96-byte ringbuf record fails ABI v1 validation."""


class AccountingInvariantError(ValueError):
    """Raised when 4-way audit accounting (produced == persisted + lost + pending) fails."""


class ArchiveIntegrityError(ValueError):
    """Raised when an AETERNITAS hash-chained evidence archive fails verification."""


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------------------
# E2.1 & E2.3: Canonical Header / Spec Concordance & Exhaustive Denial Mapping
# ---------------------------------------------------------------------------

_DEFINE_RE = re.compile(r"^\s*#define\s+([A-Z0-9_]+)\s+(.+?)\s*$")


def _parse_c_int_expr(expr: str) -> int:
    cleaned = re.sub(r"/\*.*?\*/", "", expr).strip()
    cleaned = re.sub(r"//.*$", "", cleaned).strip()
    if cleaned.startswith("(") and cleaned.endswith(")"):
        cleaned = cleaned[1:-1].strip()
    shift_m = re.fullmatch(r"(\d+)[uUlL]*\s*<<\s*(\d+)[uUlL]*", cleaned)
    if shift_m:
        return int(shift_m.group(1), 0) << int(shift_m.group(2), 0)
    num = re.sub(r"[uUlL]+$", "", cleaned)
    return int(num, 0)


def parse_c_abi_header(header_path: Path = DEFAULT_ABI_HEADER_PATH) -> Dict[str, Dict[str, int]]:
    """Parse canonical macro families from arda_audit_abi_v1.h with collision checking."""
    families: Dict[str, Dict[str, int]] = {
        "abi": {},
        "modes": {},
        "hook_sources": {},
        "flags": {},
        "arda_deny": {},
        "foedus_deny": {},
    }
    text = Path(header_path).read_text(encoding="utf-8")
    for line in text.splitlines():
        m = _DEFINE_RE.match(line)
        if not m:
            continue
        name, raw_val = m.group(1), m.group(2)
        if name == "ARDA_AUDIT_ABI_V1_H":
            continue
        if name == "ARDA_AUDIT_ABI_VERSION":
            families["abi"][name] = _parse_c_int_expr(raw_val)
        elif name.startswith("ARDA_MODE_"):
            families["modes"][name] = _parse_c_int_expr(raw_val)
        elif name.startswith("ARDA_AUDIT_SRC_"):
            families["hook_sources"][name] = _parse_c_int_expr(raw_val)
        elif name.startswith("ARDA_AUDIT_FLAG_"):
            families["flags"][name] = _parse_c_int_expr(raw_val)
        elif name.startswith("ARDA_DENY_REASON_"):
            families["arda_deny"][name] = _parse_c_int_expr(raw_val)
        elif name.startswith("FOEDUS_DENY_"):
            families["foedus_deny"][name] = _parse_c_int_expr(raw_val)
    return families


def load_abi_spec_json(json_path: Path = DEFAULT_ABI_JSON_PATH) -> Dict[str, Any]:
    return json.loads(Path(json_path).read_text(encoding="utf-8"))


def verify_abi_concordance(
    header_path: Path = DEFAULT_ABI_HEADER_PATH,
    json_path: Path = DEFAULT_ABI_JSON_PATH,
) -> Dict[str, Any]:
    """Verify strict 1-to-1 bijection between C header, JSON spec, and Python tables."""
    c_fam = parse_c_abi_header(header_path)
    spec = load_abi_spec_json(json_path)
    errors: List[str] = []

    def _check_bijection(
        family_name: str,
        c_macros: Dict[str, int],
        py_by_code: Dict[int, str],
        json_by_code: Dict[str, str],
    ) -> None:
        seen_vals: Dict[int, str] = {}
        for macro, code in c_macros.items():
            if code in seen_vals:
                errors.append(f"{family_name}:c_collision:{code}:{seen_vals[code]}=={macro}")
            seen_vals[code] = macro

        if seen_vals != py_by_code:
            c_only = set(seen_vals.items()) - set(py_by_code.items())
            py_only = set(py_by_code.items()) - set(seen_vals.items())
            errors.append(f"{family_name}:c_vs_python_mismatch:c_only={sorted(c_only)}:py_only={sorted(py_only)}")

        json_parsed = {int(k): v for k, v in json_by_code.items()}
        if seen_vals != json_parsed:
            errors.append(f"{family_name}:c_vs_json_mismatch")

    if c_fam["abi"].get("ARDA_AUDIT_ABI_VERSION") != ARDA_AUDIT_ABI_VERSION:
        errors.append("abi_version_mismatch_c_vs_py")
    if spec.get("abi_version") != ARDA_AUDIT_ABI_VERSION:
        errors.append("abi_version_mismatch_json_vs_py")
    if spec.get("struct_size") != AUDIT_EVENT_SIZE or spec.get("struct_format") != "<5Q10I16s":
        errors.append("struct_spec_mismatch")

    _check_bijection("arda_deny", c_fam["arda_deny"], ARDA_DENY_LABELS, spec["arda_deny_reasons"])
    _check_bijection("foedus_deny", c_fam["foedus_deny"], FOEDUS_DENY_LABELS, spec["foedus_deny_reasons"])
    _check_bijection("modes", c_fam["modes"], ENFORCEMENT_MODE_LABELS, spec["enforcement_modes"])
    _check_bijection(
        "hook_sources",
        c_fam["hook_sources"],
        HOOK_SOURCE_MACROS,
        {k: v["macro"] for k, v in spec["hook_sources"].items()},
    )

    json_hook_labels = {int(k): v["label"] for k, v in spec["hook_sources"].items()}
    if HOOK_SOURCE_LABELS != json_hook_labels:
        errors.append("hook_source_labels_mismatch")

    for code, expected in ARDA_DENY_LABELS.items():
        for src in HOOK_SOURCE_LABELS:
            got = deny_label_for(src, code, foedus_enrolled=False)
            if got != expected or "UNKNOWN" in got:
                errors.append(f"deny_label_for_arda_mismatch:src={src}:code={code}:got={got}:exp={expected}")

    for code, expected in FOEDUS_DENY_LABELS.items():
        for src in HOOK_SOURCE_LABELS:
            got = deny_label_for(src, code, foedus_enrolled=True)
            exp = ARDA_DENY_LABELS[code] if (src == 1 and code in _BPRM_SHARED_ARDA_DENY_CODES) else expected
            if got != exp or "UNKNOWN" in got:
                errors.append(f"deny_label_for_foedus_mismatch:src={src}:code={code}:got={got}:exp={exp}")

    return {
        "ok": len(errors) == 0,
        "errors": errors,
        "counts": {
            "arda_deny": len(ARDA_DENY_LABELS),
            "foedus_deny": len(FOEDUS_DENY_LABELS),
            "hook_sources": len(HOOK_SOURCE_LABELS),
            "enforcement_modes": len(ENFORCEMENT_MODE_LABELS),
            "flags": len(c_fam["flags"]),
        },
        "header_sha256": _sha256_hex(Path(header_path).read_bytes()),
        "json_sha256": _sha256_hex(Path(json_path).read_bytes()),
    }


def deny_label_for(hook_source_id: int, deny_reason: int, foedus_enrolled: bool) -> str:
    """Resolve canonical deny label without cross-namespace collision."""
    if not foedus_enrolled:
        return ARDA_DENY_LABELS.get(deny_reason, f"ARDA_DENY_UNKNOWN_{deny_reason}")
    if hook_source_id == 1 and deny_reason in _BPRM_SHARED_ARDA_DENY_CODES:
        return ARDA_DENY_LABELS[deny_reason]
    return FOEDUS_DENY_LABELS.get(deny_reason, f"FOEDUS_DENY_UNKNOWN_{deny_reason}")


# ---------------------------------------------------------------------------
# E2.2: Exact 96-byte Serialization Parity ("<5Q10I16s")
# ---------------------------------------------------------------------------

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
    flags: int = ARDA_AUDIT_FLAG_ENFORCED,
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
    if hook_source_id not in HOOK_SOURCE_LABELS:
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
        "hook_source_id": hook_source_id,
        "hook_source": HOOK_SOURCE_LABELS[hook_source_id],
        "enforcement_mode": enforcement_mode,
        "enforcement_mode_label": ENFORCEMENT_MODE_LABELS.get(
            enforcement_mode, f"ARDA_MODE_UNKNOWN_{enforcement_mode}"
        ),
        "deny_reason": deny_reason,
        "deny_label": deny_label_for(hook_source_id, deny_reason, foedus_enrolled),
        "flags": flags,
        "enforced": enforced,
        "foedus_enrolled": foedus_enrolled,
        "inode": inode,
        "dev": dev,
        "loss_delta_since_prev": loss_delta_since_prev,
    }


# ---------------------------------------------------------------------------
# E2.4: Per-CPU Sequence Reconciliation
# ---------------------------------------------------------------------------

@dataclass
class SequenceGap:
    cpu: int
    expected: int
    observed: int
    gap_count: int


@dataclass
class SequenceAnomaly:
    kind: str  # "duplicate" | "regression" | "invalid_seq"
    cpu: int
    expected: int
    observed: int


class PerCpuSequenceReconciler:
    """Reconciles per-CPU monotonic arda_audit_seq across interleaved ringbuf records."""

    def __init__(self, initial_watermarks: Optional[Mapping[int, int]] = None) -> None:
        self._last_seq: Dict[int, int] = dict(initial_watermarks or {})
        self.gaps: List[SequenceGap] = []
        self.anomalies: List[SequenceAnomaly] = []
        self.observed_count: int = 0

    def observe(self, cpu: int, seq: int) -> None:
        self.observed_count += 1
        if seq <= 0:
            self.anomalies.append(
                SequenceAnomaly(kind="invalid_seq", cpu=cpu, expected=self._last_seq.get(cpu, 0) + 1, observed=seq)
            )
            return
        prev = self._last_seq.get(cpu, 0)
        expected = prev + 1
        if seq == expected:
            self._last_seq[cpu] = seq
        elif seq > expected:
            self.gaps.append(SequenceGap(cpu=cpu, expected=expected, observed=seq, gap_count=seq - expected))
            self._last_seq[cpu] = seq
        elif seq == prev:
            self.anomalies.append(SequenceAnomaly(kind="duplicate", cpu=cpu, expected=expected, observed=seq))
        else:
            self.anomalies.append(SequenceAnomaly(kind="regression", cpu=cpu, expected=expected, observed=seq))

    def observe_events(self, events: Iterable[Mapping[str, Any]]) -> None:
        for ev in events:
            self.observe(int(ev["cpu"]), int(ev["seq"]))

    @property
    def total_gap_events(self) -> int:
        return sum(g.gap_count for g in self.gaps)

    @property
    def watermarks(self) -> Dict[int, int]:
        return dict(self._last_seq)

    @property
    def ok(self) -> bool:
        return len(self.gaps) == 0 and len(self.anomalies) == 0

    def summary(self) -> Dict[str, Any]:
        return {
            "ok": self.ok,
            "observed_count": self.observed_count,
            "cpus_seen": sorted(self._last_seq.keys()),
            "watermarks": dict(self._last_seq),
            "total_gap_events": self.total_gap_events,
            "gaps": [
                {"cpu": g.cpu, "expected": g.expected, "observed": g.observed, "gap_count": g.gap_count}
                for g in self.gaps
            ],
            "anomalies": [
                {"kind": a.kind, "cpu": a.cpu, "expected": a.expected, "observed": a.observed}
                for a in self.anomalies
            ],
        }


# ---------------------------------------------------------------------------
# E2.5: 4-Way Loss-Counter Accounting
# ---------------------------------------------------------------------------

def aggregate_percpu_counters(per_cpu_values: Mapping[int, int] | Sequence[int]) -> int:
    """Aggregate per-CPU BPF_MAP_TYPE_PERCPU_ARRAY values with non-negative validation."""
    vals = per_cpu_values.values() if isinstance(per_cpu_values, Mapping) else per_cpu_values
    total = 0
    for v in vals:
        if not isinstance(v, int) or isinstance(v, bool) or v < 0:
            raise AccountingInvariantError(f"invalid_percpu_counter_value:{v!r}")
        total += v
    return total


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
    strict: bool = True,
) -> Dict[str, Any]:
    """Verify 4-way invariant: produced == persisted + lost + pending (pending >= 0)."""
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
    receipt = {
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
    if strict and not invariant_ok:
        raise AccountingInvariantError("; ".join(reasons))
    return receipt


# ---------------------------------------------------------------------------
# E2.8: AETERNITAS Hash-Chained Evidence Archive & RingBuf Ingestor
# ---------------------------------------------------------------------------

class AeternitasEvidenceArchive:
    """Offline-safe AETERNITAS append-only hash-chained JSONL segment archive.

    Implements schema arda.foedus.evidence-segment.v1 and
    arda.foedus.evidence-segment-seal.v1 as specified in
    AETERNITAS_FOEDUS_LIFECYCLE.md.
    """

    def __init__(self, archive_dir: Path | str, *, segment_id: int = 1) -> None:
        self.archive_dir = Path(archive_dir)
        self.archive_dir.mkdir(parents=True, exist_ok=True)
        self.segment_id = segment_id
        self.segment_path = self.archive_dir / f"segment-{segment_id:06d}.jsonl"
        self.seal_path = self.archive_dir / f"segment-{segment_id:06d}.seal.json"
        self._seq = 0
        self._prev_sha256 = GENESIS_SHA256
        self._hydrate_state()

    def _hydrate_state(self) -> None:
        if not self.segment_path.exists():
            return
        for line in self.segment_path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            entry = json.loads(line)
            self._seq = int(entry["seq"]) + 1
            self._prev_sha256 = str(entry["entry_sha256"])

    def append(self, event: Dict[str, Any], *, ts_utc: Optional[str] = None) -> Dict[str, Any]:
        record: Dict[str, Any] = {
            "schema": SCHEMA_EVIDENCE_SEGMENT,
            "segment_id": self.segment_id,
            "seq": self._seq,
            "ts_utc": ts_utc or utc_now_iso(),
            "prev_sha256": self._prev_sha256,
            "event": event,
        }
        entry_sha256 = _sha256_hex(_canonical_json(record).encode("utf-8"))
        record["entry_sha256"] = entry_sha256
        with self.segment_path.open("a", encoding="utf-8") as fh:
            fh.write(_canonical_json(record) + "\n")
            fh.flush()
        self._seq += 1
        self._prev_sha256 = entry_sha256
        return record

    def seal(self, *, ts_utc: Optional[str] = None) -> Dict[str, Any]:
        raw = self.segment_path.read_bytes() if self.segment_path.exists() else b""
        lines = [json.loads(ln) for ln in raw.decode("utf-8").splitlines() if ln.strip()]
        seal_body: Dict[str, Any] = {
            "schema": SCHEMA_EVIDENCE_SEGMENT_SEAL,
            "segment_id": self.segment_id,
            "segment_file": self.segment_path.name,
            "first_seq": lines[0]["seq"] if lines else 0,
            "last_seq": lines[-1]["seq"] if lines else -1,
            "entry_count": len(lines),
            "prev_segment_sha256": GENESIS_SHA256,
            "first_prev_sha256": lines[0]["prev_sha256"] if lines else GENESIS_SHA256,
            "last_entry_sha256": lines[-1]["entry_sha256"] if lines else GENESIS_SHA256,
            "segment_sha256": _sha256_hex(raw),
            "sealed_at_utc": ts_utc or utc_now_iso(),
        }
        seal_body["seal_sha256"] = _sha256_hex(_canonical_json(seal_body).encode("utf-8"))
        self.seal_path.write_text(_canonical_json(seal_body) + "\n", encoding="utf-8")
        return seal_body

    def read_entries(self) -> List[Dict[str, Any]]:
        if not self.segment_path.exists():
            return []
        return [
            json.loads(ln)
            for ln in self.segment_path.read_text(encoding="utf-8").splitlines()
            if ln.strip()
        ]


def verify_aeternitas_archive(archive_dir: Path | str) -> Dict[str, Any]:
    """Verify hash-chain continuity, contiguous seq, and optional seal of every segment."""
    adir = Path(archive_dir)
    segments = sorted(adir.glob("segment-*.jsonl"))
    total_entries = 0
    expected_seq = 0
    prev_hash = GENESIS_SHA256

    for seg in segments:
        raw = seg.read_bytes()
        if raw and not raw.endswith(b"\n"):
            raise ArchiveIntegrityError(f"torn_segment_tail:{seg.name}")
        lines = [ln for ln in raw.decode("utf-8").splitlines() if ln.strip()]
        for lineno, line in enumerate(lines, 1):
            entry = json.loads(line)
            if entry.get("schema") != SCHEMA_EVIDENCE_SEGMENT:
                raise ArchiveIntegrityError(f"invalid_schema:{seg.name}:{lineno}")
            if entry.get("seq") != expected_seq:
                raise ArchiveIntegrityError(f"seq_discontinuity:{seg.name}:{lineno}:{entry.get('seq')}!={expected_seq}")
            if entry.get("prev_sha256") != prev_hash:
                raise ArchiveIntegrityError(f"hash_chain_break:{seg.name}:{lineno}")
            claimed = entry.get("entry_sha256")
            body = {k: v for k, v in entry.items() if k != "entry_sha256"}
            computed = _sha256_hex(_canonical_json(body).encode("utf-8"))
            if claimed != computed:
                raise ArchiveIntegrityError(f"entry_hash_mismatch:{seg.name}:{lineno}")
            prev_hash = claimed
            expected_seq += 1
            total_entries += 1

        seal_path = seg.with_suffix(".seal.json")
        if seal_path.exists():
            seal = json.loads(seal_path.read_text(encoding="utf-8"))
            claimed_seal = seal.get("seal_sha256")
            seal_body = {k: v for k, v in seal.items() if k != "seal_sha256"}
            if claimed_seal != _sha256_hex(_canonical_json(seal_body).encode("utf-8")):
                raise ArchiveIntegrityError(f"seal_hash_mismatch:{seal_path.name}")
            if seal.get("segment_sha256") != _sha256_hex(raw):
                raise ArchiveIntegrityError(f"segment_sha256_mismatch:{seal_path.name}")
            if seal.get("entry_count") != len(lines):
                raise ArchiveIntegrityError(f"seal_entry_count_mismatch:{seal_path.name}")

    return {
        "ok": True,
        "segments_verified": len(segments),
        "total_entries": total_entries,
        "head_sha256": prev_hash,
    }


class AeternitasRingbufIngestor:
    """Ingests raw 96-byte arda_audit_event_v1 records into AeternitasEvidenceArchive."""

    def __init__(self, archive: AeternitasEvidenceArchive, *, boot_id: Optional[str] = None) -> None:
        self.archive = archive
        self.boot_id = boot_id
        self.reconciler = PerCpuSequenceReconciler()
        self.seq_watermark = 0
        self.loss_watermark = 0
        self.persisted_events = 0
        self._seen_keys: set[Tuple[Any, int, int, int]] = set()

    def ingest_raw_batch(
        self,
        raw_records: Sequence[bytes],
        *,
        percpu_seq: Mapping[int, int] | Sequence[int],
        percpu_loss: Mapping[int, int] | Sequence[int],
        ts_utc: Optional[str] = None,
        strict: bool = True,
    ) -> Dict[str, Any]:
        now = ts_utc or utc_now_iso()
        seq_total = aggregate_percpu_counters(percpu_seq)
        loss_total = aggregate_percpu_counters(percpu_loss)
        produced_delta = seq_total - self.seq_watermark
        loss_delta = loss_total - self.loss_watermark

        persisted_in_batch = 0
        duplicates_skipped = 0
        decoded_events: List[Dict[str, Any]] = []

        for idx, raw in enumerate(raw_records):
            ev = decode_audit_event(
                raw,
                ts_utc=now,
                loss_delta_since_prev=(loss_delta if idx == 0 else 0),
            )
            if self.boot_id is not None:
                ev["boot_id"] = self.boot_id
            key = (ev.get("boot_id"), ev["cpu"], ev["seq"], ev["ts_boottime_ns"])
            if key in self._seen_keys:
                duplicates_skipped += 1
                continue
            self._seen_keys.add(key)
            self.reconciler.observe(ev["cpu"], ev["seq"])
            self.archive.append(ev, ts_utc=now)
            decoded_events.append(ev)
            persisted_in_batch += 1
            self.persisted_events += 1

        if loss_delta > 0:
            self.archive.append(
                {
                    "schema": SCHEMA_LOSS_RECEIPT,
                    "ts_utc": now,
                    "loss_delta": loss_delta,
                    "loss_prev": self.loss_watermark,
                    "loss_curr": loss_total,
                    "produced": produced_delta,
                    "persisted": persisted_in_batch,
                },
                ts_utc=now,
            )

        accounting = reconcile_audit_accounting(
            produced=produced_delta,
            persisted=persisted_in_batch,
            lost=loss_delta,
            seq_prev=self.seq_watermark,
            seq_curr=seq_total,
            loss_prev=self.loss_watermark,
            loss_curr=loss_total,
            ts_utc=now,
            strict=strict,
        )
        self.archive.append(accounting, ts_utc=now)

        self.seq_watermark = seq_total
        self.loss_watermark = loss_total

        return {
            "persisted_in_batch": persisted_in_batch,
            "duplicates_skipped": duplicates_skipped,
            "decoded_events": decoded_events,
            "reconciler": self.reconciler.summary(),
            "accounting": accounting,
        }


# ---------------------------------------------------------------------------
# E2.9: HeadAuth Admission Gate (Coq HeadAuth.v: Nat.eqb (gh_nt03_lost h) 0)
# ---------------------------------------------------------------------------

@dataclass
class HeadAuthAdmissionInput:
    """Python mirror of Coq Record gen18_head + gen18_ticket in HeadAuth.v."""

    abi_version: int
    quorum_ok: bool
    distinct_domains: int
    vote_age_s: int
    max_vote_age_s: int
    now_ns: int
    expires_ns: int
    boot_id: str
    host_boot_id: str
    active_gen: int
    host_gen: int
    seraph_non_expand: bool
    custodia_ok: bool
    nt03_lost: int
    ticket_boot_id: str
    ticket_generation: int
    ticket_stage: str = "Seed"


def evaluate_headauth_admission(inp: HeadAuthAdmissionInput) -> Dict[str, Any]:
    """Evaluate gen18_head_valid + ticket admission from HeadAuth.v (fail-closed)."""
    reasons: List[str] = []

    if inp.abi_version != ARDA_AUDIT_ABI_VERSION:
        reasons.append(f"headauth:abi_version_mismatch:{inp.abi_version}!=1")
    if not inp.quorum_ok:
        reasons.append("wave2:quorum_not_ok")
    if inp.distinct_domains < 2:
        reasons.append(f"wave2:insufficient_distinct_domains:{inp.distinct_domains}<2")
    if inp.vote_age_s > inp.max_vote_age_s:
        reasons.append(f"wave2:vote_stale:{inp.vote_age_s}>{inp.max_vote_age_s}")
    if inp.now_ns >= inp.expires_ns:
        reasons.append(f"wave2:head_expired:{inp.now_ns}>={inp.expires_ns}")
    if inp.boot_id != inp.host_boot_id:
        reasons.append("headauth:boot_id_mismatch")
    if inp.active_gen != inp.host_gen or inp.active_gen <= 0:
        reasons.append(f"headauth:active_generation_invalid:{inp.active_gen}!={inp.host_gen}")
    if not inp.seraph_non_expand:
        reasons.append("wave3:seraph_non_expand_false")
    if not inp.custodia_ok:
        reasons.append("custodia:witness_credentials_not_ok")
    if not isinstance(inp.nt03_lost, int) or isinstance(inp.nt03_lost, bool) or inp.nt03_lost != 0:
        reasons.append(f"wave1:nt03_loss_nonzero:{inp.nt03_lost}")
    if inp.ticket_boot_id != inp.host_boot_id:
        reasons.append("headauth:ticket_boot_id_mismatch")
    if inp.ticket_generation != inp.host_gen:
        reasons.append("headauth:ticket_generation_mismatch")
    if inp.ticket_stage not in VALID_HEADAUTH_STAGES:
        reasons.append(f"headauth:stage_refused:{inp.ticket_stage}")

    return {
        "admitted": len(reasons) == 0,
        "nt03_lost": inp.nt03_lost,
        "reasons": reasons,
    }


def evaluate_headauth_from_loss_counters(
    base_input: HeadAuthAdmissionInput,
    percpu_loss_counters: Mapping[int, int] | Sequence[int],
) -> Dict[str, Any]:
    """Derive gh_nt03_lost directly from kernel per-CPU arda_audit_loss_counters."""
    total_lost = aggregate_percpu_counters(percpu_loss_counters)
    bound = HeadAuthAdmissionInput(**{**base_input.__dict__, "nt03_lost": total_lost})
    return evaluate_headauth_admission(bound)
