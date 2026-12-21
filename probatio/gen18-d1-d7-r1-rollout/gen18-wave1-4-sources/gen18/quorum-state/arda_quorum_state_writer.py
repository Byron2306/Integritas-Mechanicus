#!/usr/bin/env python3
"""ARDA GEN18 Wave 2 (P1) Quorum State ABI packer, freshness/boot_id/generation verifier, and publisher.

Pure Python 3 stdlib. Offline-safe by default: never mutates /sys/fs/bpf unless --apply is explicitly passed.
Exact 56-byte little-endian ABI parity with struct arda_quorum_state_v1 in:
  - Integritas-Mechanicus: bpf/arda_physical_lsm.foedus-gen18.c
  - EdgeK-BEAST:           bpf/arda_quorum_state_abi.h & bpf/beast_x6_admitted_fastpath.bpf.c
"""

from __future__ import annotations

import argparse
import json
import re
import struct
import sys
import uuid
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

QUORUM_STATE_STRUCT = struct.Struct("<5Q4I")
QUORUM_STATE_SIZE = 56
assert QUORUM_STATE_STRUCT.size == QUORUM_STATE_SIZE, "arda_quorum_state_v1 size drift"

ARDA_QUORUM_ABI_VERSION = 1
SCHEMA_QUORUM_STATE = "arda.quorum.state.v1"
DEFAULT_MAX_VOTE_AGE_S = 300
DEFAULT_MIN_DISTINCT_DOMAINS = 2
DEFAULT_PIN_PATH = "/sys/fs/bpf/arda/arda_quorum_state_map"


class QuorumStateError(ValueError):
    """Raised when a quorum state payload or UUID fails ABI validation."""


def boot_id_to_u64_pair(boot_id: str) -> Tuple[int, int]:
    """Convert canonical Linux kernel boot_id UUID string into little-endian (boot_id_lo, boot_id_hi)."""
    if not isinstance(boot_id, str) or not boot_id.strip():
        raise QuorumStateError("invalid_boot_id_empty")
    try:
        raw = uuid.UUID(boot_id.strip()).bytes
    except ValueError as exc:
        raise QuorumStateError(f"invalid_boot_id_uuid:{boot_id!r}") from exc
    lo, hi = struct.unpack("<QQ", raw)
    return lo, hi


def u64_pair_to_boot_id(boot_id_lo: int, boot_id_hi: int) -> str:
    """Convert little-endian (boot_id_lo, boot_id_hi) back into canonical UUID string."""
    raw = struct.pack("<QQ", boot_id_lo, boot_id_hi)
    return str(uuid.UUID(bytes=raw))


def pack_quorum_state_v1(
    *,
    updated_boottime_ns: int,
    expires_boottime_ns: int,
    active_generation: int,
    boot_id: str,
    quorum_ok: bool,
    approvals_count: int,
    max_vote_age_s: int = DEFAULT_MAX_VOTE_AGE_S,
    abi_version: int = ARDA_QUORUM_ABI_VERSION,
) -> bytes:
    boot_lo, boot_hi = boot_id_to_u64_pair(boot_id)
    return QUORUM_STATE_STRUCT.pack(
        int(updated_boottime_ns),
        int(expires_boottime_ns),
        int(active_generation),
        boot_lo,
        boot_hi,
        int(abi_version),
        1 if quorum_ok else 0,
        int(approvals_count),
        int(max_vote_age_s),
    )


def unpack_quorum_state_v1(raw: bytes) -> Dict[str, Any]:
    if not isinstance(raw, (bytes, bytearray, memoryview)):
        raise QuorumStateError("raw_payload_not_bytes")
    if len(raw) != QUORUM_STATE_SIZE:
        raise QuorumStateError(f"invalid_quorum_state_size:{len(raw)}!=56")
    (
        updated_boottime_ns,
        expires_boottime_ns,
        active_generation,
        boot_id_lo,
        boot_id_hi,
        abi_version,
        quorum_ok_int,
        approvals_count,
        max_vote_age_s,
    ) = QUORUM_STATE_STRUCT.unpack(raw)
    if abi_version != ARDA_QUORUM_ABI_VERSION:
        raise QuorumStateError(f"unsupported_abi_version:{abi_version}")
    return {
        "abi_version": abi_version,
        "updated_boottime_ns": updated_boottime_ns,
        "expires_boottime_ns": expires_boottime_ns,
        "active_generation": active_generation,
        "boot_id": u64_pair_to_boot_id(boot_id_lo, boot_id_hi),
        "boot_id_lo": boot_id_lo,
        "boot_id_hi": boot_id_hi,
        "quorum_ok": bool(quorum_ok_int),
        "approvals_count": approvals_count,
        "max_vote_age_s": max_vote_age_s,
    }


ROUND_ID_GENERATION_RE = re.compile(r"^r(\d+)-")
_MISSING = object()


def _coerce_positive_generation(value: Any) -> Optional[int]:
    """Return value as a positive int generation, or None when it is not a valid generation."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value > 0 else None
    if isinstance(value, str) and value.strip().isdigit():
        n = int(value.strip())
        return n if n > 0 else None
    return None


def resolve_gate_generation(quorum_gate: Dict[str, Any]) -> Tuple[Optional[int], str, List[str]]:
    r"""Resolve the gate's generation binding without trusting --expected-generation.

    Order:
      (a) explicit top-level active_generation or generation in the gate JSON;
      (b) nested quorum.active_generation / round.generation;
      (c) the live foedus_quorum_gate.py (arda.foedus.quorum_gate.v1) schema carries no
          generation key, so fall back to the round_id prefix ^r(\d+)-
          (e.g. r16-20261220T152833Z-... -> 16).

    Returns (generation_or_None, source, reasons). Fails closed: a present-but-invalid key,
    conflicting sources, or no resolvable generation yields invalid_gate_generation /
    gate_generation_conflict reasons. The caller still cross-checks the result against
    the expected generation.
    """
    reasons: List[str] = []
    found: List[Tuple[str, int]] = []

    def take(source: str, container: Any, key: str) -> None:
        if not isinstance(container, dict):
            return
        raw = container.get(key, _MISSING)
        if raw is _MISSING or raw is None:
            return
        gen = _coerce_positive_generation(raw)
        if gen is None:
            reasons.append(f"invalid_gate_generation:{source}={raw!r}")
        else:
            found.append((source, gen))

    take("active_generation", quorum_gate, "active_generation")
    take("generation", quorum_gate, "generation")
    if not found and not reasons:
        take("quorum.active_generation", quorum_gate.get("quorum"), "active_generation")
        take("round.generation", quorum_gate.get("round"), "generation")
    if not found and not reasons:
        round_id = quorum_gate.get("round_id")
        if isinstance(round_id, str):
            m = ROUND_ID_GENERATION_RE.match(round_id.strip())
            if m:
                gen = _coerce_positive_generation(m.group(1))
                if gen is None:
                    reasons.append(f"invalid_gate_generation:round_id={round_id!r}")
                else:
                    found.append(("round_id", gen))
    if reasons:
        return None, "invalid", reasons
    if not found:
        return None, "none", ["invalid_gate_generation:None"]
    distinct = {g for _, g in found}
    if len(distinct) > 1:
        detail = ",".join(f"{src}={g}" for src, g in found)
        return None, "conflict", [f"gate_generation_conflict:{detail}"]
    return found[0][1], "+".join(src for src, _ in found), []


def evaluate_quorum_admission(
    quorum_gate: Dict[str, Any],
    *,
    expected_boot_id: str,
    expected_generation: int,
    now_boottime_ns: int,
    updated_boottime_ns: int,
    expires_boottime_ns: int,
    max_vote_age_s: int = DEFAULT_MAX_VOTE_AGE_S,
    min_distinct_domains: int = DEFAULT_MIN_DISTINCT_DOMAINS,
    bpf_pin: str = DEFAULT_PIN_PATH,
) -> Dict[str, Any]:
    """Evaluate quorum gate with explicit freshness, boot_id, and active_generation binding (Amendment #3).

    Fails closed (admitted=False, quorum_ok=False) on any mismatch or stale vote.
    """
    reasons: List[str] = []

    gate_ok = bool(quorum_gate.get("quorum_ok"))
    decision = str(quorum_gate.get("decision", ""))
    if not gate_ok or decision != "allow":
        reasons.append(f"quorum_not_green:quorum_ok={gate_ok},decision={decision!r}")

    distinct_domains = quorum_gate.get("distinct_domains") or []
    if not isinstance(distinct_domains, list):
        distinct_domains = []
    unique_domains = sorted({str(d) for d in distinct_domains if str(d).strip()})
    approvals_count = len(unique_domains)
    if approvals_count < min_distinct_domains:
        reasons.append(f"insufficient_distinct_domains:{approvals_count}<{min_distinct_domains}")

    vote_age = quorum_gate.get("oldest_counted_vote_age_s")
    if not isinstance(vote_age, int) or isinstance(vote_age, bool) or vote_age < 0:
        reasons.append(f"invalid_vote_age_s:{vote_age!r}")
    elif vote_age > max_vote_age_s:
        reasons.append(f"stale_vote_age:{vote_age}>{max_vote_age_s}")

    if expires_boottime_ns <= now_boottime_ns:
        reasons.append(f"expired_quorum_deadline:{expires_boottime_ns}<={now_boottime_ns}")
    if updated_boottime_ns > now_boottime_ns:
        reasons.append(f"future_updated_boottime:{updated_boottime_ns}>{now_boottime_ns}")

    gate_boot_id = str(quorum_gate.get("boot_id", "")).strip()
    try:
        norm_expected_boot = str(uuid.UUID(expected_boot_id.strip()))
    except ValueError:
        reasons.append(f"invalid_expected_boot_id:{expected_boot_id!r}")
        norm_expected_boot = ""
    try:
        norm_gate_boot = str(uuid.UUID(gate_boot_id)) if gate_boot_id else ""
    except ValueError:
        reasons.append(f"invalid_gate_boot_id:{gate_boot_id!r}")
        norm_gate_boot = ""
    if norm_expected_boot and norm_gate_boot != norm_expected_boot:
        reasons.append(f"boot_id_mismatch:{norm_gate_boot}!={norm_expected_boot}")

    gate_gen, gate_gen_source, gate_gen_reasons = resolve_gate_generation(quorum_gate)
    if not isinstance(expected_generation, int) or isinstance(expected_generation, bool) or expected_generation <= 0:
        reasons.append(f"invalid_expected_generation:{expected_generation!r}")
    if gate_gen is None:
        reasons.extend(gate_gen_reasons or ["invalid_gate_generation:None"])
    elif gate_gen != expected_generation:
        reasons.append(f"active_generation_mismatch:{gate_gen}!={expected_generation}")

    admitted = len(reasons) == 0
    effective_boot = norm_expected_boot or "00000000-0000-0000-0000-000000000000"
    effective_gen = expected_generation if (isinstance(expected_generation, int) and expected_generation > 0) else 0
    packed = pack_quorum_state_v1(
        updated_boottime_ns=updated_boottime_ns,
        expires_boottime_ns=expires_boottime_ns,
        active_generation=effective_gen,
        boot_id=effective_boot,
        quorum_ok=admitted,
        approvals_count=approvals_count,
        max_vote_age_s=max_vote_age_s,
    )
    return {
        "schema": SCHEMA_QUORUM_STATE,
        "abi_version": ARDA_QUORUM_ABI_VERSION,
        "boot_id": effective_boot,
        "active_generation": effective_gen,
        "max_vote_age_s": max_vote_age_s,
        "oldest_counted_vote_age_s": vote_age,
        "round_id": quorum_gate.get("round_id", ""),
        "gate_generation": gate_gen,
        "gate_generation_source": gate_gen_source,
        "policy_id": quorum_gate.get("policy_id", ""),
        "quorum_ok": admitted,
        "admitted": admitted,
        "approvals_count": approvals_count,
        "distinct_domains": unique_domains,
        "updated_boottime_ns": updated_boottime_ns,
        "expires_boottime_ns": expires_boottime_ns,
        "reasons": reasons,
        "bpf_pin": bpf_pin,
        "payload_hex": packed.hex(),
        "payload_bytes": len(packed),
    }


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="ARDA GEN18 Wave 2 Quorum State ABI verifier & writer")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_eval = sub.add_parser("evaluate", help="Evaluate quorum gate JSON with freshness/boot_id/generation binding")
    p_eval.add_argument("--gate-json", required=True)
    p_eval.add_argument("--expected-boot-id", required=True)
    p_eval.add_argument("--expected-generation", type=int, required=True)
    p_eval.add_argument("--now-ns", type=int, required=True)
    p_eval.add_argument("--updated-ns", type=int, required=True)
    p_eval.add_argument("--expires-ns", type=int, required=True)
    p_eval.add_argument("--max-vote-age-s", type=int, default=DEFAULT_MAX_VOTE_AGE_S)

    p_dec = sub.add_parser("decode-hex", help="Decode 56-byte hex-encoded struct arda_quorum_state_v1")
    p_dec.add_argument("--hex", required=True)

    args = ap.parse_args(argv)
    if args.cmd == "evaluate":
        gate = json.loads(Path(args.gate_json).read_text(encoding="utf-8"))
        res = evaluate_quorum_admission(
            gate,
            expected_boot_id=args.expected_boot_id,
            expected_generation=args.expected_generation,
            now_boottime_ns=args.now_ns,
            updated_boottime_ns=args.updated_ns,
            expires_boottime_ns=args.expires_ns,
            max_vote_age_s=args.max_vote_age_s,
        )
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0 if res["admitted"] else 1
    if args.cmd == "decode-hex":
        raw = bytes.fromhex(args.hex.strip())
        print(json.dumps(unpack_quorum_state_v1(raw), indent=2, sort_keys=True))
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
