#!/usr/bin/env python3
"""Additive FOEDUS enrolment grade reader for valinor_os_grade_live.py.

Reports foedus_enrolment (enrolled, principal, cgroup_id, projection_valid,
expires_at, deny_stats, service_active) without altering existing
hardware_rooted_os_grade, software_os_grade, or ok checks.

All external queries (bpftool, systemctl, CLOCK_BOOTTIME, filesystem paths) are
injectable so the reader is 100% offline unit-testable without touching /sys/fs/bpf.
"""
from __future__ import annotations

import json
import os
import struct
import subprocess
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

PIN_ROOT = "/sys/fs/bpf/arda"
BPFTOOL = "/usr/sbin/bpftool"
DEFAULT_CGROUP_PATH = "/sys/fs/cgroup/arda.slice/arda-sophia.slice/arda-sophia.service"
DEFAULT_RECEIPT_PATH = "/var/lib/arda/foedus/sophia-current.json"
DEFAULT_SERVICE_NAME = "arda-sophia.service"

PRINCIPAL_SOPHIA = 1
FOEDUS_ABI_VERSION = 1
FOEDUS_ENROL_ENFORCE_EXEC_TOOL = 1
FOEDUS_REQUIRED_FLAGS = 7
FOEDUS_ABSOLUTE_DENY_MASK = 0x2F800
FOEDUS_EFFECT_EXEC_TOOL = 1 << 6

PROJ_VALUE_STRUCT = struct.Struct("<IIQQQQQQ32s32s32s32s32s32s")
DENY_STATS_STRUCT = struct.Struct("<QQQII")

FOEDUS_REASON_NAMES: Dict[int, str] = {
    0: "NONE",
    1: "FOEDUS_DENY_NOT_PROJECTED",
    2: "FOEDUS_DENY_BAD_PROJECTION",
    3: "FOEDUS_DENY_NO_EXEC_TOOL",
    4: "FOEDUS_DENY_EXPIRED",
    5: "FOEDUS_DENY_TASK_IDENTITY",
    6: "FOEDUS_DENY_BAD_ENROLMENT",
    7: "FOEDUS_DENY_NO_ARDA_SCOPE",
    # GEN17 lsm/file_open enforcement (not emitted by the live gen15 object)
    8: "FOEDUS_DENY_PROTECTED_INODE",
    9: "FOEDUS_DENY_NO_READ",
    10: "FOEDUS_DENY_NO_WRITE",
}

HOOK_MARKER = "# GEN16_FOEDUS_ENROLMENT_HOOK"
HOOK_SNIPPET = """
    # GEN16_FOEDUS_ENROLMENT_HOOK
    try:
        from .foedus_grade_reader import attach_foedus_enrolment
        attach_foedus_enrolment(report)
    except Exception as _f_exc:
        report["foedus_enrolment"] = {
            "enrolled": False,
            "principal": "sophia",
            "principal_id": 1,
            "altered_verdict": False,
            "error": type(_f_exc).__name__,
        }
"""

CmdRunner = Callable[[List[str]], subprocess.CompletedProcess]


def _default_runner(argv: List[str]) -> subprocess.CompletedProcess:
    return subprocess.run(argv, capture_output=True, text=True, timeout=15)


def _hex_bytes(b: bytes) -> List[str]:
    return [f"{x:02x}" for x in b]


def _parse_bpftool_value(stdout: str) -> Optional[bytes]:
    data = json.loads(stdout)
    val = data.get("value")
    if isinstance(val, list):
        return bytes(int(x, 16) for x in val)
    return None


def _bpftool_lookup(
    pin_name: str,
    key: bytes,
    *,
    pin_root: str = PIN_ROOT,
    runner: CmdRunner = _default_runner,
) -> Tuple[Optional[bytes], Optional[str]]:
    pin = os.path.join(pin_root, pin_name)
    argv = [BPFTOOL, "-j", "map", "lookup", "pinned", pin, "key", "hex", *_hex_bytes(key)]
    try:
        proc = runner(argv)
    except FileNotFoundError:
        return None, "bpftool_missing"
    except Exception as exc:
        return None, f"bpftool_error:{type(exc).__name__}"
    out = (proc.stdout or "").strip()
    if proc.returncode != 0:
        # With -j, bpftool writes {"error": "..."} to STDOUT (stderr stays empty); a missing key on
        # bpftool -j map lookup prints the JSON literal null. Without -j, errors go to stderr.
        err = (proc.stderr or "").strip()
        low = (out + "\n" + err).lower()
        if out == "null" or "no such file" in low or "not found" in low or "enoent" in low:
            return None, None
        if "permission denied" in low or "operation not permitted" in low:
            return None, "permission_denied"
        return None, f"bpftool_rc_{proc.returncode}"
    if out == "null":
        return None, None
    try:
        return _parse_bpftool_value(proc.stdout), None
    except Exception as exc:
        return None, f"bpftool_parse_error:{type(exc).__name__}"


def decode_enrolment(raw: Optional[bytes]) -> Tuple[bool, Optional[Dict[str, int]]]:
    if not raw or len(raw) != 8:
        return False, None
    abi, flags = struct.unpack("<II", raw)
    valid = abi == FOEDUS_ABI_VERSION and flags == FOEDUS_ENROL_ENFORCE_EXEC_TOOL
    return valid, {"abi_version": abi, "flags": flags}


def decode_generation(raw: Optional[bytes]) -> Optional[int]:
    if not raw or len(raw) != 8:
        return None
    return struct.unpack("<Q", raw)[0]


def decode_projection(raw: Optional[bytes], *, boottime_ns: int) -> Tuple[bool, Optional[Dict[str, Any]]]:
    if not raw or len(raw) != 248:
        return False, None
    fields = PROJ_VALUE_STRUCT.unpack(raw)
    abi, flags, allow, deny, abs_deny, _aa, _ad, expires_ns = fields[:8]
    valid = (
        abi == FOEDUS_ABI_VERSION
        and (flags & FOEDUS_REQUIRED_FLAGS) == FOEDUS_REQUIRED_FLAGS
        and abs_deny == FOEDUS_ABSOLUTE_DENY_MASK
        and (allow & abs_deny) == 0
        and bool(allow & FOEDUS_EFFECT_EXEC_TOOL)
        and not bool(deny & FOEDUS_EFFECT_EXEC_TOOL)
        and expires_ns > boottime_ns
    )
    ttl_sec = round((expires_ns - boottime_ns) / 1e9, 3)
    return valid, {
        "abi_version": abi,
        "flags": flags,
        "allow_mask": allow,
        "deny_mask": deny,
        "expires_boottime_ns": expires_ns,
        "ttl_remaining_seconds": ttl_sec,
    }


def decode_deny_stats(raw: Optional[bytes]) -> Optional[Dict[str, Any]]:
    if not raw or len(raw) != 32:
        return None
    count, last_cg, last_gen, last_reason, _reserved = DENY_STATS_STRUCT.unpack(raw)
    return {
        "count": count,
        "last_cgroup_id": last_cg,
        "last_generation": last_gen,
        "last_reason": last_reason,
        "last_reason_name": FOEDUS_REASON_NAMES.get(last_reason, f"UNKNOWN_{last_reason}"),
    }


def _check_service_active(service_name: str, runner: CmdRunner) -> bool:
    try:
        proc = runner(["systemctl", "is-active", service_name])
        return proc.returncode == 0 and (proc.stdout or "").strip() == "active"
    except Exception:
        return False


def inspect_foedus_enrolment(
    *,
    cgroup_path: str = DEFAULT_CGROUP_PATH,
    receipt_path: str = DEFAULT_RECEIPT_PATH,
    service_name: str = DEFAULT_SERVICE_NAME,
    pin_root: str = PIN_ROOT,
    runner: CmdRunner = _default_runner,
    boottime_ns: Optional[int] = None,
) -> Dict[str, Any]:
    """Read live Sophia FOEDUS enrolment, projection, deny stats, and service state."""
    boot_ns = boottime_ns if boottime_ns is not None else time.clock_gettime_ns(time.CLOCK_BOOTTIME)
    errors: List[str] = []

    service_active = _check_service_active(service_name, runner)

    cg_id: Optional[int] = None
    cg_p = Path(cgroup_path)
    if cg_p.is_dir():
        try:
            cg_id = os.stat(cg_p).st_ino
        except OSError as exc:
            errors.append(f"cgroup_stat:{exc.errno}")

    receipt: Dict[str, Any] = {}
    rp = Path(receipt_path)
    if rp.is_file():
        try:
            receipt = json.loads(rp.read_text(encoding="utf-8"))
        except Exception as exc:
            errors.append(f"receipt_read:{type(exc).__name__}")

    deny_raw, deny_err = _bpftool_lookup("foedus_deny_stats", struct.pack("<I", 0), pin_root=pin_root, runner=runner)
    if deny_err:
        errors.append(f"deny_stats:{deny_err}")
    deny_stats = decode_deny_stats(deny_raw)

    enrol_valid = False
    enrol_meta: Optional[Dict[str, int]] = None
    generation: Optional[int] = None
    proj_valid = False
    proj_meta: Optional[Dict[str, Any]] = None

    if cg_id is not None:
        enrol_raw, enrol_err = _bpftool_lookup(
            "foedus_enrolment_map", struct.pack("<Q", cg_id), pin_root=pin_root, runner=runner
        )
        if enrol_err:
            errors.append(f"enrolment:{enrol_err}")
        enrol_valid, enrol_meta = decode_enrolment(enrol_raw)

        gen_raw, gen_err = _bpftool_lookup(
            "active_generation_map", struct.pack("<Q", cg_id), pin_root=pin_root, runner=runner
        )
        if gen_err:
            errors.append(f"active_generation:{gen_err}")
        generation = decode_generation(gen_raw)

        if generation is not None:
            proj_key = struct.pack("<QQQ", cg_id, generation, PRINCIPAL_SOPHIA)
            proj_raw, proj_err = _bpftool_lookup(
                "foedus_projection_map", proj_key, pin_root=pin_root, runner=runner
            )
            if proj_err:
                errors.append(f"projection:{proj_err}")
            proj_valid, proj_meta = decode_projection(proj_raw, boottime_ns=boot_ns)

    enrolled = bool(enrol_valid and generation is not None and service_active)

    return {
        "enrolled": enrolled,
        "principal": "sophia",
        "principal_id": PRINCIPAL_SOPHIA,
        "service_name": service_name,
        "service_active": service_active,
        "cgroup_path": cgroup_path,
        "cgroup_id": cg_id,
        "generation": generation,
        "enrolment_map_valid": enrol_valid,
        "enrolment_row": enrol_meta,
        "projection_valid": proj_valid,
        "expires_at": receipt.get("expires_at") if receipt.get("cgroup_id") == cg_id else None,
        "expires_boottime_ns": proj_meta["expires_boottime_ns"] if proj_meta else None,
        "ttl_remaining_seconds": proj_meta["ttl_remaining_seconds"] if proj_meta else None,
        "last_refreshed_at": receipt.get("last_refreshed_at") if receipt.get("cgroup_id") == cg_id else None,
        "authority_pub_sha256": receipt.get("authority_pub_sha256") if receipt.get("cgroup_id") == cg_id else None,
        "deny_stats": deny_stats,
        "altered_verdict": False,
        "errors": errors,
    }


def attach_foedus_enrolment(report: Dict[str, Any], **kwargs: Any) -> Dict[str, Any]:
    """Attach additive foedus_enrolment section to an arda-grade report without altering verdict fields."""
    report["foedus_enrolment"] = inspect_foedus_enrolment(**kwargs)
    return report


def patch_valinor_os_grade_live_text(source: str) -> Tuple[str, bool]:
    """Idempotently insert GEN16_FOEDUS_ENROLMENT_HOOK before return report in valinor_os_grade_live.py."""
    if HOOK_MARKER in source:
        return source, False
    anchor = "    return report"
    idx = source.rfind(anchor)
    if idx == -1:
        raise ValueError("could not find return report anchor in valinor_os_grade_live.py")
    patched = source[:idx] + HOOK_SNIPPET.lstrip("\n") + "\n" + source[idx:]
    return patched, True


if __name__ == "__main__":
    print(json.dumps(inspect_foedus_enrolment(), indent=2, sort_keys=True))
