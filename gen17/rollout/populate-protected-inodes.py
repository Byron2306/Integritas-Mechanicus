#!/usr/bin/python3
"""GEN17 protected-inode populator (pre-Sophia). NOT deployed by this commit.

Populates foedus_protected_inode_map (pinned at /sys/fs/bpf/arda/foedus_protected_inode_map by
foedus_gen17_loader) so FOEDUS-enrolled cgroups cannot read or write ARDA control-plane files:
  - /etc/arda/foedus/authority.key           (FOEDUS projection signing key)
  - every regular file under /var/lib/arda/foedus (FOEDUS state, receipts, journals, ledgers)
  - the active boot deployment envelope      (deployment_envelope in /etc/arda/production-profile.json)

Modes:
  --dry-run   (default) compute and print the rows; never opens /sys/fs/bpf; writes nothing unless --out FILE.
  --apply     root only; requires the gen17 map pin; writes rows with the bpf(2) syscall, reads each back.
              Fail closed: any missing required target, unreadable directory, or readback mismatch exits 1.
  --verify    root only; checks every expected row is present in the pinned map (read-only).

Only stat() metadata is used (inode + kernel s_dev). File contents, including the authority key, are never read.
Rows are keyed by inode, so files replaced by rename (e.g. atomic receipt writes) get a new inode; the unit runs
once per boot before Sophia is enrolled, and --verify reports drift.
"""
from __future__ import annotations

import argparse
import ctypes
import json
import os
import stat
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

HERE = Path(__file__).resolve().parent


def _bootstrap() -> None:
    cands = [HERE.parent / "file-open", HERE, HERE.parent / "vendor_foedus"]
    if len(HERE.parents) >= 2:
        repo = HERE.parents[1]
        cands += [repo / "gen17" / "file-open", repo / "gen15" / "foedus"]
    for p in cands:
        if p.is_dir() and str(p) not in sys.path:
            sys.path.insert(0, str(p))


_bootstrap()
import foedus_file_open_rows as F  # noqa: E402

PIN_PATH = "/sys/fs/bpf/arda/foedus_protected_inode_map"
AUTHORITY_KEY = "/etc/arda/foedus/authority.key"
FOEDUS_STATE_DIR = "/var/lib/arda/foedus"
PROFILE = "/etc/arda/production-profile.json"
FALLBACK_ENVELOPE = "/var/lib/arda/deployment-staging/gen16-boot-r1/gen16-deployment.signed.json"
SCHEMA = "arda.foedus.protected_inodes.v1"
F_VALUE_SIZE = 4  # foedus_protected_inode_map value is __u32
BPF_MAP_LOOKUP_ELEM = 1
BPF_MAP_UPDATE_ELEM = 2
BPF_OBJ_GET = 7
SYS_BPF = {"x86_64": 321, "aarch64": 280}.get(os.uname().machine)


class PopulatorError(Exception):
    pass


def deployment_envelope_path(profile: str = PROFILE, fallback: str = FALLBACK_ENVELOPE) -> Tuple[str, str]:
    try:
        cfg = json.loads(Path(profile).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return fallback, "fallback_profile_missing"
    except PermissionError:
        return fallback, "fallback_profile_unreadable"
    except (OSError, ValueError) as exc:
        raise PopulatorError(f"production_profile_invalid:{type(exc).__name__}")
    env = cfg.get("deployment_envelope") if isinstance(cfg, dict) else None
    if not isinstance(env, str) or not env.startswith("/"):
        raise PopulatorError("production_profile_deployment_envelope_missing")
    return env, "production_profile"


def _row_for(path: str, role: str) -> Dict[str, Any]:
    st = os.stat(path, follow_symlinks=False)
    if not stat.S_ISREG(st.st_mode):
        raise PopulatorError(f"not_regular_file:{path}")
    e = F.protected_inode_row(st.st_ino, F.kernel_dev(st.st_dev), path)
    d = e.as_dict()
    d["role"] = role
    return d


def collect_rows(
    *,
    authority_key: str = AUTHORITY_KEY,
    state_dir: str = FOEDUS_STATE_DIR,
    envelope: Optional[str] = None,
    profile: str = PROFILE,
) -> Dict[str, Any]:
    errors: List[str] = []
    rows: Dict[Tuple[int, int], Dict[str, Any]] = {}
    sources: Dict[str, Any] = {}

    def add(path: str, role: str) -> None:
        try:
            r = _row_for(path, role)
        except FileNotFoundError:
            errors.append(f"missing:{role}:{path}")
            return
        except PermissionError:
            errors.append(f"unreadable:{role}:{path}")
            return
        except (OSError, PopulatorError) as exc:
            errors.append(f"error:{role}:{path}:{exc}")
            return
        rows.setdefault((r["inode"], r["dev"]), r)

    add(authority_key, "authority_key")

    state_count = 0
    try:
        for dirpath, dirnames, filenames in os.walk(state_dir, followlinks=False, onerror=lambda e: errors.append(
                f"unreadable:foedus_state:{getattr(e, 'filename', state_dir)}")):
            dirnames.sort()
            for name in sorted(filenames):
                p = os.path.join(dirpath, name)
                try:
                    if not stat.S_ISREG(os.lstat(p).st_mode):
                        continue
                except OSError as exc:
                    errors.append(f"error:foedus_state:{p}:{type(exc).__name__}")
                    continue
                before = len(rows)
                add(p, "foedus_state")
                state_count += len(rows) - before
    except OSError as exc:
        errors.append(f"error:foedus_state:{state_dir}:{type(exc).__name__}")
    if not os.path.isdir(state_dir):
        errors.append(f"missing:foedus_state_dir:{state_dir}")
    sources["foedus_state_files"] = state_count

    if envelope is None:
        try:
            envelope, src = deployment_envelope_path(profile)
        except PopulatorError as exc:
            errors.append(str(exc))
            envelope, src = None, "error"
        sources["deployment_envelope_source"] = src
    else:
        sources["deployment_envelope_source"] = "explicit"
    sources["deployment_envelope"] = envelope
    if envelope:
        add(envelope, "deployment_envelope")

    if len(rows) > F.MAX_PROTECTED_ENTRIES:
        errors.append(f"too_many_protected_inodes:{len(rows)}>{F.MAX_PROTECTED_ENTRIES}")
    return {
        "schema": SCHEMA,
        "map": F.PROTECTED_INODE_MAP[0],
        "pin": PIN_PATH,
        "sources": sources,
        "row_count": len(rows),
        "rows": sorted(rows.values(), key=lambda r: (r["role"], r["note"])),
        "errors": errors,
        "ok": not errors,
    }


class _BpfAttr(ctypes.Structure):
    """bpf_attr for MAP_LOOKUP/UPDATE: u32 map_fd, pad, u64 key, u64 value, u64 flags (32 bytes)."""
    _fields_ = [("a", ctypes.c_uint32), ("b", ctypes.c_uint32), ("c", ctypes.c_uint64),
                ("d", ctypes.c_uint64), ("e", ctypes.c_uint64)]


class _BpfObjAttr(ctypes.Structure):
    """bpf_attr for BPF_OBJ_GET: u64 pathname, u32 bpf_fd, u32 file_flags (16 bytes)."""
    _fields_ = [("pathname", ctypes.c_uint64), ("bpf_fd", ctypes.c_uint32), ("file_flags", ctypes.c_uint32)]


class BpfMap:
    """Opens the bpffs pin with bpf(BPF_OBJ_GET); open(2) on a bpffs pin does not return a usable map fd.
    Layouts and calling convention match the live-proven BpfSyscallBackend in sophia_foedus.py."""

    def __init__(self, pin: str = PIN_PATH):
        if SYS_BPF is None:
            raise PopulatorError(f"protected_map_unsupported_machine:{os.uname().machine}")
        self.pin = pin
        self.fd: Optional[int] = None
        self.libc = ctypes.CDLL(None, use_errno=True)
        self.libc.syscall.restype = ctypes.c_long
        buf = ctypes.create_string_buffer(os.fsencode(pin))
        self._path_buf = buf  # keep alive across the syscall
        attr = _BpfObjAttr()
        attr.pathname = ctypes.addressof(buf)
        attr.bpf_fd = 0
        attr.file_flags = 0
        rc, err = self._bpf(BPF_OBJ_GET, attr)
        if rc < 0:
            raise PopulatorError(f"protected_map_pin_unavailable:{pin} errno={err}")
        self.fd = rc

    def _bpf(self, cmd: int, attr: ctypes.Structure) -> Tuple[int, int]:
        ctypes.set_errno(0)
        rc = self.libc.syscall(ctypes.c_long(SYS_BPF), ctypes.c_int(cmd), ctypes.byref(attr),
                               ctypes.c_uint(ctypes.sizeof(attr)))
        return int(rc), ctypes.get_errno()

    def _call(self, cmd: int, key: bytes, val: Optional[bytes]) -> Tuple[int, Optional[bytes], int]:
        if self.fd is None:
            raise PopulatorError("protected_map_closed")
        k = ctypes.create_string_buffer(bytes(key), len(key))
        if cmd == BPF_MAP_UPDATE_ELEM:
            v = ctypes.create_string_buffer(bytes(val), len(val))
        else:
            v = ctypes.create_string_buffer(F_VALUE_SIZE + 8)
        attr = _BpfAttr()
        attr.a, attr.b = self.fd, 0
        attr.c, attr.d, attr.e = ctypes.addressof(k), ctypes.addressof(v), 0  # BPF_ANY
        rc, err = self._bpf(cmd, attr)
        return rc, (v.raw[:F_VALUE_SIZE] if cmd != BPF_MAP_UPDATE_ELEM else None), err

    def update(self, key: bytes, val: bytes) -> None:
        rc, _, err = self._call(BPF_MAP_UPDATE_ELEM, key, val)
        if rc != 0:
            raise PopulatorError(f"protected_map_update_failed errno={err}")

    def lookup(self, key: bytes) -> Optional[bytes]:
        rc, val, _ = self._call(BPF_MAP_LOOKUP_ELEM, key, None)
        return None if rc != 0 else val

    def close(self) -> None:
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None


def apply_rows(plan: Dict[str, Any], bpf: BpfMap) -> int:
    n = 0
    for r in plan["rows"]:
        key, val = bytes.fromhex(r["key_hex"]), bytes.fromhex(r["value_hex"])
        bpf.update(key, val)
        got = bpf.lookup(key)
        if got != val:
            raise PopulatorError(f"protected_map_readback_mismatch:{r['note']}")
        n += 1
    return n


def verify_rows(plan: Dict[str, Any], bpf: BpfMap) -> List[str]:
    missing = []
    for r in plan["rows"]:
        if bpf.lookup(bytes.fromhex(r["key_hex"])) != bytes.fromhex(r["value_hex"]):
            missing.append(r["note"])
    return missing


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    m = ap.add_mutually_exclusive_group()
    m.add_argument("--dry-run", action="store_true")
    m.add_argument("--apply", action="store_true")
    m.add_argument("--verify", action="store_true")
    ap.add_argument("--authority-key", default=AUTHORITY_KEY)
    ap.add_argument("--state-dir", default=FOEDUS_STATE_DIR)
    ap.add_argument("--envelope", default=None, help="deployment envelope path (default: from production profile)")
    ap.add_argument("--profile", default=PROFILE)
    ap.add_argument("--pin", default=PIN_PATH)
    ap.add_argument("--out", help="dry-run only: write the plan JSON here")
    a = ap.parse_args(argv)
    if a.out and (a.apply or a.verify):
        print("REFUSE: --out is dry-run only", file=sys.stderr)
        return 2
    plan = collect_rows(authority_key=a.authority_key, state_dir=a.state_dir, envelope=a.envelope, profile=a.profile)
    mode = "apply" if a.apply else "verify" if a.verify else "dry-run"
    plan["mode"] = mode
    if mode == "dry-run":
        if a.out:
            Path(a.out).write_text(json.dumps(plan, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(json.dumps(plan, indent=2, sort_keys=True))
        print(f"PROTECTED_INODES_DRY_RUN={'OK' if plan['ok'] else 'INCOMPLETE'} rows={plan['row_count']}")
        return 0 if plan["ok"] else 1
    if os.geteuid() != 0:
        print("REFUSE: --apply/--verify require root", file=sys.stderr)
        return 1
    if not plan["ok"]:
        print(json.dumps(plan, indent=2, sort_keys=True))
        print("PROTECTED_INODES_FAILED plan_incomplete", file=sys.stderr)
        return 1
    bpf = None
    try:
        bpf = BpfMap(a.pin)
        if mode == "apply":
            n = apply_rows(plan, bpf)
            print(f"PROTECTED_INODES_APPLIED rows={n} pin={a.pin}")
            return 0
        missing = verify_rows(plan, bpf)
        if missing:
            print(json.dumps({"missing": missing}, indent=2))
            print("PROTECTED_INODES_VERIFY=FAIL")
            return 1
        print(f"PROTECTED_INODES_VERIFY=PASS rows={plan['row_count']}")
        return 0
    except PopulatorError as exc:
        print(f"PROTECTED_INODES_FAILED {exc}", file=sys.stderr)
        return 1
    finally:
        if bpf is not None:
            bpf.close()


if __name__ == "__main__":
    raise SystemExit(main())
