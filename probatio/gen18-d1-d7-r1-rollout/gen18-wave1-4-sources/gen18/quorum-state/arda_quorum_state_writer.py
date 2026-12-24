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
import os
import shutil
import subprocess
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


# ---------------------------------------------------------------------------
# Gen 18 quorum BPF map publisher (--apply)
# ---------------------------------------------------------------------------
# Publishes an exact 56-byte struct arda_quorum_state_v1 into the pinned
# arda_quorum_state_map (BPF_MAP_TYPE_ARRAY, key __u32 0, value 56 bytes) that the
# Gen 18 Wave 1 loader pins at /sys/fs/bpf/arda/arda_quorum_state_map and that
# BEAST X6 (XDP) / X7 (LSM) read. Never mutates bpffs unless --apply is passed.

SCHEMA_MAP_PUBLISH = "arda.gen18.quorum_state_map_publish.v1"
MAP_KEY_INDEX = 0
MAP_KEY_HEX = ("00", "00", "00", "00")
EXPECTED_MAP_TYPE = "array"
DEFAULT_BPFTOOL_CANDIDATES = ("/usr/sbin/bpftool", "/sbin/bpftool", "/usr/bin/bpftool")
DEFAULT_BPFTOOL_TIMEOUT_S = 15.0

# Exit codes for the publish subcommand.
RC_OK = 0
RC_PUBLISH_FAILED = 3
RC_PIN_REQUIRED_MISSING = 4
RC_INVALID_PAYLOAD = 5


def bytes_to_hex_tokens(raw: bytes) -> List[str]:
    return [f"{b:02x}" for b in raw]


def build_bpftool_update_argv(bpftool: str, map_pin: str, raw: bytes) -> List[str]:
    if len(raw) != QUORUM_STATE_SIZE:
        raise QuorumStateError(f"invalid_quorum_state_size:{len(raw)}!=56")
    return [bpftool, "map", "update", "pinned", map_pin, "key", "hex", *MAP_KEY_HEX,
            "value", "hex", *bytes_to_hex_tokens(raw)]


def build_bpftool_lookup_argv(bpftool: str, map_pin: str) -> List[str]:
    return [bpftool, "-j", "map", "lookup", "pinned", map_pin, "key", "hex", *MAP_KEY_HEX]


def build_bpftool_show_argv(bpftool: str, map_pin: str) -> List[str]:
    return [bpftool, "-j", "map", "show", "pinned", map_pin]


def resolve_bpftool(explicit: Optional[str] = None) -> Optional[str]:
    if explicit:
        return explicit
    for cand in DEFAULT_BPFTOOL_CANDIDATES:
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return shutil.which("bpftool")


def _run_bpftool(argv: Sequence[str], timeout_s: float) -> Tuple[Optional[int], str, str, Optional[str]]:
    """Run bpftool with list args (never shell=True). Returns (rc, stdout, stderr, error_reason)."""
    try:
        proc = subprocess.run(list(argv), capture_output=True, text=True, check=False,
                              timeout=timeout_s, shell=False)
    except FileNotFoundError:
        return None, "", "", "bpftool_not_found"
    except PermissionError:
        return None, "", "", "bpftool_permission_denied"
    except subprocess.TimeoutExpired:
        return None, "", "", f"bpftool_timeout:{timeout_s}s"
    except OSError as exc:
        return None, "", "", f"bpftool_os_error:{exc.__class__.__name__}"
    return proc.returncode, proc.stdout or "", proc.stderr or "", None


def _hex_field_to_bytes(value: Any) -> Optional[bytes]:
    if isinstance(value, str):
        toks = value.replace(",", " ").split()
        if len(toks) == 1 and len(toks[0].replace("0x", "")) > 2:
            try:
                return bytes.fromhex(toks[0].replace("0x", ""))
            except ValueError:
                return None
        try:
            return bytes(int(tok, 16) for tok in toks)
        except ValueError:
            return None
    if isinstance(value, list):
        out = bytearray()
        for item in value:
            if isinstance(item, int) and not isinstance(item, bool):
                out.append(item & 0xFF)
            elif isinstance(item, str):
                try:
                    out.append(int(item, 16) & 0xFF)
                except ValueError:
                    return None
            else:
                return None
        return bytes(out)
    return None


def parse_bpftool_lookup_value(stdout: str) -> Optional[bytes]:
    """Extract the looked-up value bytes from `bpftool -j map lookup` output."""
    try:
        doc = json.loads(stdout)
    except (json.JSONDecodeError, TypeError):
        return None
    if isinstance(doc, list) and doc:
        doc = doc[0]
    if not isinstance(doc, dict):
        return None
    if "value" in doc:
        return _hex_field_to_bytes(doc["value"])
    vals = doc.get("values")
    if isinstance(vals, list) and vals and isinstance(vals[0], dict):
        return _hex_field_to_bytes(vals[0].get("value"))
    return None


def check_map_abi(show_stdout: str) -> Tuple[bool, str, Dict[str, Any]]:
    try:
        doc = json.loads(show_stdout)
    except (json.JSONDecodeError, TypeError):
        return False, "map_info_unparsable", {}
    if isinstance(doc, list) and doc:
        doc = doc[0]
    if not isinstance(doc, dict):
        return False, "map_info_unparsable", {}
    info = {k: doc.get(k) for k in ("type", "key_size", "value_size", "max_entries", "id", "name")}
    problems = []
    if str(doc.get("type")) != EXPECTED_MAP_TYPE:
        problems.append(f"type={doc.get('type')!r}")
    if doc.get("key_size") != 4:
        problems.append(f"key_size={doc.get('key_size')!r}")
    if doc.get("value_size") != QUORUM_STATE_SIZE:
        problems.append(f"value_size={doc.get('value_size')!r}")
    if doc.get("max_entries") != 1:
        problems.append(f"max_entries={doc.get('max_entries')!r}")
    if problems:
        return False, "map_abi_mismatch:" + ",".join(problems), info
    return True, "map_abi_ok", info


def probe_pin(map_pin: str) -> str:
    """Return 'present', 'missing', or 'unreadable' for the pinned map path (no writes)."""
    try:
        os.stat(map_pin)
        return "present"
    except FileNotFoundError:
        return "missing"
    except NotADirectoryError:
        return "missing"
    except PermissionError:
        return "unreadable"
    except OSError:
        return "unreadable"


def load_publish_payload(*, bin_path: Optional[str], hex_payload: Optional[str]) -> bytes:
    if (bin_path is None) == (hex_payload is None):
        raise QuorumStateError("exactly_one_of_--bin_or_--hex_required")
    if bin_path is not None:
        try:
            raw = Path(bin_path).read_bytes()
        except OSError as exc:
            raise QuorumStateError(f"bin_unreadable:{bin_path}:{exc.__class__.__name__}") from exc
    else:
        cleaned = "".join(str(hex_payload).split()).lower().replace("0x", "")
        try:
            raw = bytes.fromhex(cleaned)
        except ValueError as exc:
            raise QuorumStateError("invalid_hex_payload") from exc
    if len(raw) != QUORUM_STATE_SIZE:
        raise QuorumStateError(f"invalid_quorum_state_size:{len(raw)}!=56")
    unpack_quorum_state_v1(raw)  # validates abi_version == 1
    return raw


def publish_quorum_state(
    raw: bytes,
    *,
    apply: bool = False,
    dry_run: bool = False,
    map_pin: str = DEFAULT_PIN_PATH,
    bpftool: Optional[str] = None,
    require_pin: bool = False,
    verify_readback: bool = True,
    timeout_s: float = DEFAULT_BPFTOOL_TIMEOUT_S,
) -> Tuple[Dict[str, Any], int]:
    if len(raw) != QUORUM_STATE_SIZE:
        raise QuorumStateError(f"invalid_quorum_state_size:{len(raw)}!=56")
    decoded = unpack_quorum_state_v1(raw)
    tool = resolve_bpftool(bpftool)
    status: Dict[str, Any] = {
        "schema": SCHEMA_MAP_PUBLISH,
        "mode": "apply" if apply else ("dry_run" if dry_run else "offline"),
        "payload_bytes": len(raw),
        "payload_hex": raw.hex(),
        "decoded": decoded,
        "map_pin": map_pin,
        "map_key_hex": " ".join(MAP_KEY_HEX),
        "bpftool": tool,
        "pin_state": None,
        "map_info": None,
        "map_updated": False,
        "readback_match": None,
        "reason": None,
        "planned_command": None,
        "require_pin": require_pin,
    }
    status["planned_command"] = build_bpftool_update_argv(tool or "bpftool", map_pin, raw)

    if not apply and not dry_run:
        status["reason"] = "offline_no_map_access"
        return status, RC_OK

    pin_state = probe_pin(map_pin)
    status["pin_state"] = pin_state
    if pin_state != "present":
        status["reason"] = "map_pin_missing" if pin_state == "missing" else "map_pin_unreadable"
        if require_pin:
            return status, RC_PIN_REQUIRED_MISSING
        return status, RC_OK

    if tool is None:
        status["reason"] = "bpftool_not_found"
        return status, RC_PUBLISH_FAILED

    rc, out, err, run_err = _run_bpftool(build_bpftool_show_argv(tool, map_pin), timeout_s)
    if run_err or rc != 0:
        status["reason"] = run_err or f"map_show_failed:rc={rc}"
        status["bpftool_stderr"] = err.strip()[:500]
        return status, RC_PUBLISH_FAILED
    abi_ok, abi_reason, info = check_map_abi(out)
    status["map_info"] = info
    if not abi_ok:
        status["reason"] = abi_reason
        return status, RC_PUBLISH_FAILED

    if dry_run and not apply:
        status["reason"] = "dry_run_pin_present_abi_ok"
        return status, RC_OK

    rc, out, err, run_err = _run_bpftool(status["planned_command"], timeout_s)
    status["bpftool_update_rc"] = rc
    if run_err or rc != 0:
        status["reason"] = run_err or f"bpftool_update_failed:rc={rc}"
        status["bpftool_stderr"] = err.strip()[:500]
        return status, RC_PUBLISH_FAILED
    status["map_updated"] = True
    status["reason"] = "map_updated"

    if verify_readback:
        rc, out, err, run_err = _run_bpftool(build_bpftool_lookup_argv(tool, map_pin), timeout_s)
        if run_err or rc != 0:
            status["readback_match"] = False
            status["reason"] = "map_updated_readback_failed:" + (run_err or f"rc={rc}")
            return status, RC_PUBLISH_FAILED
        got = parse_bpftool_lookup_value(out)
        status["readback_match"] = got == raw
        if got != raw:
            status["reason"] = "map_updated_readback_mismatch"
            status["readback_hex"] = got.hex() if got is not None else None
            return status, RC_PUBLISH_FAILED
        status["reason"] = "map_updated_readback_verified"
    return status, RC_OK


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

    p_pub = sub.add_parser(
        "publish",
        help="Publish a 56-byte struct arda_quorum_state_v1 into the pinned arda_quorum_state_map (only with --apply)",
    )
    src = p_pub.add_mutually_exclusive_group(required=True)
    src.add_argument("--bin", help="Path to a 56-byte quorum_state_v1.bin")
    src.add_argument("--hex", help="56-byte payload as hex")
    p_pub.add_argument("--apply", action="store_true", help="Update the pinned map if it exists")
    p_pub.add_argument("--dry-run", action="store_true", help="Check pin + map ABI and print the planned bpftool command; never writes")
    p_pub.add_argument("--map-pin", default=DEFAULT_PIN_PATH)
    p_pub.add_argument("--bpftool", default=None, help="bpftool binary (default: /usr/sbin/bpftool or PATH)")
    p_pub.add_argument("--require-pin", action="store_true", help="Exit 4 if the pinned map is missing/unreadable")
    p_pub.add_argument("--no-readback", action="store_true", help="Skip readback verification after update")
    p_pub.add_argument("--timeout-s", type=float, default=DEFAULT_BPFTOOL_TIMEOUT_S)
    p_pub.add_argument("--out-dir", default=None, help="Also write quorum_state_v1.bin/.publish.json copies here")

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
    if args.cmd == "publish":
        if args.apply and args.dry_run:
            print(json.dumps({"schema": SCHEMA_MAP_PUBLISH, "reason": "apply_and_dry_run_mutually_exclusive"}, indent=2))
            return 2
        try:
            raw = load_publish_payload(bin_path=args.bin, hex_payload=args.hex)
            status, rc = publish_quorum_state(
                raw,
                apply=args.apply,
                dry_run=args.dry_run,
                map_pin=args.map_pin,
                bpftool=args.bpftool,
                require_pin=args.require_pin,
                verify_readback=not args.no_readback,
                timeout_s=args.timeout_s,
            )
        except QuorumStateError as exc:
            print(json.dumps({"schema": SCHEMA_MAP_PUBLISH, "map_updated": False,
                              "reason": f"invalid_payload:{exc}"}, indent=2, sort_keys=True))
            return RC_INVALID_PAYLOAD
        if args.out_dir:
            out_dir = Path(args.out_dir)
            out_dir.mkdir(parents=True, exist_ok=True)
            (out_dir / "quorum_state_v1.bin").write_bytes(raw)
            (out_dir / "quorum_state_v1.publish.json").write_text(
                json.dumps(status, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(json.dumps(status, indent=2, sort_keys=True))
        return rc
    return 2


if __name__ == "__main__":
    sys.exit(main())
