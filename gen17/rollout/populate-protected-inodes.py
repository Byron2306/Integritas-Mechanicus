#!/usr/bin/python3
"""GEN17 / AETERNITAS-FOEDUS protected-inode populator and reconciler.

Populates and reconciles foedus_protected_inode_map (pinned at /sys/fs/bpf/arda/foedus_protected_inode_map
by foedus_gen17_loader) across the three AETERNITAS lifecycles so FOEDUS-enrolled cgroups cannot read or
write ARDA control-plane files:
  1. Constitutional authority (fixed 2 inodes):
       - /etc/arda/foedus/authority.key           (FOEDUS projection signing key)
       - active signed deployment envelope        (deployment_envelope in /etc/arda/production-profile.json)
  2. Operational authorization (bounded in-place files under /var/lib/arda/foedus):
       - sophia-current.json, active sophia receipt, sophia/journal.sqlite, sophia/replay.sqlite
  3. Historical evidence (bounded hash-chained archive segments under /var/lib/arda/foedus/archive):
       - archive/segment-*.jsonl, archive/segment-*.seal.json
       - (plus any remaining legacy events/*.json or retired receipts unless --allowlist-only is set)

Modes:
  --dry-run    (default) compute and print the rows; never opens /sys/fs/bpf; writes nothing unless --out FILE.
  --apply      root only; add/update expected rows with bpf(2) and verify readback.
  --reconcile  root only; full reconcile pass (evicts dead/orphan keys via BPF_MAP_GET_NEXT_KEY +
               BPF_MAP_DELETE_ELEM, adds missing keys, enforces --min-free-rows, emits
               arda.foedus.reconcile-receipt.v1 JSON receipt).
  --verify     root only; checks every expected row is present in the pinned map (read-only).

Only stat() metadata is used (inode + kernel s_dev) for key derivation. The authority key is never read.
"""
from __future__ import annotations

import argparse
import ctypes
import datetime as dt
import errno
import json
import os
import re
import stat
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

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
RECONCILE_RECEIPT_SCHEMA = "arda.foedus.reconcile-receipt.v1"
DEFAULT_MIN_FREE_ROWS = 64

F_KEY_SIZE = F.PROTECTED_INODE_MAP[1]    # 16 bytes (<QII)
F_VALUE_SIZE = F.PROTECTED_INODE_MAP[2]  # 4 bytes (<I)
BPF_MAP_LOOKUP_ELEM = 1
BPF_MAP_UPDATE_ELEM = 2
BPF_MAP_DELETE_ELEM = 3
BPF_MAP_GET_NEXT_KEY = 4
BPF_OBJ_GET = 7
SYS_BPF = {"x86_64": 321, "aarch64": 280}.get(os.uname().machine)

_ARCHIVE_FILE_RE = re.compile(r"^segment-\d{6}\.(jsonl|seal\.json)$")
_OPERATIONAL_RELPATHS = {
    "sophia-current.json",
    "sophia/journal.sqlite",
    "sophia/replay.sqlite",
}


class PopulatorError(Exception):
    pass


def _utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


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


def _active_receipt_path(state_dir: str) -> Optional[str]:
    cur = Path(state_dir) / "sophia-current.json"
    if not cur.is_file():
        return None
    try:
        data = json.loads(cur.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    rp = data.get("sophia_receipt_path") if isinstance(data, dict) else None
    if isinstance(rp, str) and rp:
        return os.path.realpath(rp)
    return None


def classify_state_file(state_dir: str, path: str, active_receipt_real: Optional[str] = None) -> str:
    """Classify a regular file under state_dir into operational or historical lifecycle."""
    rel = os.path.relpath(path, state_dir).replace(os.sep, "/")
    if rel in _OPERATIONAL_RELPATHS:
        return "operational"
    if active_receipt_real and os.path.realpath(path) == active_receipt_real:
        return "operational"
    if rel.startswith("archive/") and _ARCHIVE_FILE_RE.match(os.path.basename(rel)):
        return "historical"
    if rel.startswith("events/") or (rel.startswith("sophia-") and rel.endswith(".json")):
        return "historical"
    return "operational"


def _row_for(path: str, role: str, lifecycle: str) -> Dict[str, Any]:
    st = os.stat(path, follow_symlinks=False)
    if not stat.S_ISREG(st.st_mode):
        raise PopulatorError(f"not_regular_file:{path}")
    e = F.protected_inode_row(st.st_ino, F.kernel_dev(st.st_dev), path)
    d = e.as_dict()
    d["role"] = role
    d["lifecycle"] = lifecycle
    return d


def collect_rows(
    *,
    authority_key: str = AUTHORITY_KEY,
    state_dir: str = FOEDUS_STATE_DIR,
    envelope: Optional[str] = None,
    profile: str = PROFILE,
    allowlist_only: bool = False,
    min_free_rows: int = 0,
) -> Dict[str, Any]:
    errors: List[str] = []
    rows: Dict[Tuple[int, int], Dict[str, Any]] = {}
    sources: Dict[str, Any] = {"allowlist_only": allowlist_only}

    def add(path: str, role: str, lifecycle: str) -> None:
        try:
            r = _row_for(path, role, lifecycle)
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

    # 1. Constitutional authority
    add(authority_key, "authority_key", "constitutional")

    # 2 & 3. Operational authorization + Historical evidence under state_dir
    state_count = 0
    active_rec_real = _active_receipt_path(state_dir)
    if not os.path.isdir(state_dir):
        errors.append(f"missing:foedus_state_dir:{state_dir}")
    elif allowlist_only:
        # Explicit three-lifecycle allowlist: bounded operational files + archive segments only
        op_candidates: List[str] = [os.path.join(state_dir, rel) for rel in sorted(_OPERATIONAL_RELPATHS)]
        if active_rec_real and active_rec_real.startswith(os.path.realpath(state_dir) + os.sep):
            if active_rec_real not in [os.path.realpath(p) for p in op_candidates]:
                op_candidates.append(active_rec_real)
        for p in op_candidates:
            if os.path.exists(p):
                before = len(rows)
                add(p, "foedus_state", "operational")
                state_count += len(rows) - before
        archive_dir = os.path.join(state_dir, "archive")
        if os.path.isdir(archive_dir):
            for name in sorted(os.listdir(archive_dir)):
                if not _ARCHIVE_FILE_RE.match(name):
                    continue
                p = os.path.join(archive_dir, name)
                try:
                    if not stat.S_ISREG(os.lstat(p).st_mode):
                        continue
                except OSError as exc:
                    errors.append(f"error:foedus_archive:{p}:{type(exc).__name__}")
                    continue
                before = len(rows)
                add(p, "foedus_archive", "historical")
                state_count += len(rows) - before
    else:
        try:
            for dirpath, dirnames, filenames in os.walk(
                state_dir,
                followlinks=False,
                onerror=lambda e: errors.append(
                    f"unreadable:foedus_state:{getattr(e, 'filename', state_dir)}"
                ),
            ):
                dirnames.sort()
                for name in sorted(filenames):
                    p = os.path.join(dirpath, name)
                    try:
                        if not stat.S_ISREG(os.lstat(p).st_mode):
                            continue
                    except OSError as exc:
                        errors.append(f"error:foedus_state:{p}:{type(exc).__name__}")
                        continue
                    lc = classify_state_file(state_dir, p, active_rec_real)
                    before = len(rows)
                    add(p, "foedus_state", lc)
                    state_count += len(rows) - before
        except OSError as exc:
            errors.append(f"error:foedus_state:{state_dir}:{type(exc).__name__}")
    sources["foedus_state_files"] = state_count

    # Constitutional: active deployment envelope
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
        add(envelope, "deployment_envelope", "constitutional")

    lifecycle_counts = {"constitutional": 0, "operational": 0, "historical": 0}
    for r in rows.values():
        lc = r.get("lifecycle", "operational")
        lifecycle_counts[lc] = lifecycle_counts.get(lc, 0) + 1

    free_rows_after = F.MAX_PROTECTED_ENTRIES - len(rows)
    if len(rows) > F.MAX_PROTECTED_ENTRIES:
        errors.append(f"too_many_protected_inodes:{len(rows)}>{F.MAX_PROTECTED_ENTRIES}")
    elif min_free_rows > 0 and free_rows_after < min_free_rows:
        errors.append(f"free_rows_below_minimum:{free_rows_after}<{min_free_rows}")

    return {
        "schema": SCHEMA,
        "map": F.PROTECTED_INODE_MAP[0],
        "pin": PIN_PATH,
        "max_entries": F.MAX_PROTECTED_ENTRIES,
        "minimum_free_rows": min_free_rows,
        "free_rows_after": free_rows_after,
        "lifecycle_counts": lifecycle_counts,
        "sources": sources,
        "row_count": len(rows),
        "rows": sorted(rows.values(), key=lambda r: (r["role"], r["note"])),
        "errors": errors,
        "ok": not errors,
    }


class _BpfAttr(ctypes.Structure):
    """bpf_attr for MAP_LOOKUP/UPDATE/DELETE/GET_NEXT_KEY: u32 map_fd, pad, u64 key, u64 val/next_key, u64 flags."""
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

    def delete(self, key: bytes) -> None:
        if self.fd is None:
            raise PopulatorError("protected_map_closed")
        k = ctypes.create_string_buffer(bytes(key), len(key))
        attr = _BpfAttr()
        attr.a, attr.b = self.fd, 0
        attr.c, attr.d, attr.e = ctypes.addressof(k), 0, 0
        rc, err = self._bpf(BPF_MAP_DELETE_ELEM, attr)
        if rc != 0 and err != errno.ENOENT:
            raise PopulatorError(f"protected_map_delete_failed errno={err}")

    def iter_keys(self) -> List[bytes]:
        """Enumerate all resident keys via BPF_MAP_GET_NEXT_KEY."""
        if self.fd is None:
            raise PopulatorError("protected_map_closed")
        keys: List[bytes] = []
        seen: Set[bytes] = set()
        cur_key: Optional[bytes] = None
        guard_limit = F.MAX_PROTECTED_ENTRIES + 1024
        for _ in range(guard_limit):
            next_buf = ctypes.create_string_buffer(F_KEY_SIZE)
            attr = _BpfAttr()
            attr.a, attr.b = self.fd, 0
            if cur_key is None:
                k_buf = None
                attr.c = 0
            else:
                k_buf = ctypes.create_string_buffer(bytes(cur_key), len(cur_key))
                attr.c = ctypes.addressof(k_buf)
            attr.d = ctypes.addressof(next_buf)
            attr.e = 0
            rc, err = self._bpf(BPF_MAP_GET_NEXT_KEY, attr)
            if rc != 0:
                if err == errno.ENOENT:
                    return keys
                raise PopulatorError(f"protected_map_get_next_key_failed errno={err}")
            nk = next_buf.raw[:F_KEY_SIZE]
            if nk in seen:
                return keys
            seen.add(nk)
            keys.append(nk)
            cur_key = nk
        raise PopulatorError("protected_map_iter_keys_exceeded_guard_limit")

    def close(self) -> None:
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None


def apply_rows(plan: Dict[str, Any], bpf: Any) -> int:
    n = 0
    for r in plan["rows"]:
        key, val = bytes.fromhex(r["key_hex"]), bytes.fromhex(r["value_hex"])
        bpf.update(key, val)
        got = bpf.lookup(key)
        if got != val:
            raise PopulatorError(f"protected_map_readback_mismatch:{r['note']}")
        n += 1
    return n


def verify_rows(plan: Dict[str, Any], bpf: Any) -> List[str]:
    missing = []
    for r in plan["rows"]:
        if bpf.lookup(bytes.fromhex(r["key_hex"])) != bytes.fromhex(r["value_hex"]):
            missing.append(r["note"])
    return missing


def reconcile_rows(
    plan: Dict[str, Any],
    bpf: Any,
    *,
    min_free_rows: int = DEFAULT_MIN_FREE_ROWS,
    max_entries: int = F.MAX_PROTECTED_ENTRIES,
    pin: Optional[str] = None,
) -> Dict[str, Any]:
    """Reconcile the live BPF map to match plan["rows"] exactly, evicting dead/orphan keys.

    Evicts non-live keys BEFORE adding new keys so orphans cannot cause E2BIG during refresh.
    Returns a structured arda.foedus.reconcile-receipt.v1 JSON dictionary.
    """
    errors: List[str] = []
    resident_before_keys = set(bpf.iter_keys())
    expected_map: Dict[bytes, Tuple[bytes, str]] = {
        bytes.fromhex(r["key_hex"]): (bytes.fromhex(r["value_hex"]), str(r.get("note", "")))
        for r in plan["rows"]
    }
    expected_keys = set(expected_map.keys())

    # 1. Evict stale/orphan keys first to reclaim map headroom
    to_evict = sorted(resident_before_keys - expected_keys)
    evicted = 0
    for k in to_evict:
        bpf.delete(k)
        evicted += 1

    # 2. Add/update all expected keys with readback verification
    added = 0
    for k, (val, note) in expected_map.items():
        was_present = k in resident_before_keys
        bpf.update(k, val)
        got = bpf.lookup(k)
        if got != val:
            raise PopulatorError(f"protected_map_readback_mismatch:{note}")
        if not was_present:
            added += 1

    # 3. Verify final resident state & capacity floor
    resident_after_keys = set(bpf.iter_keys())
    missing_after = expected_keys - resident_after_keys
    orphans_after = resident_after_keys - expected_keys
    if missing_after:
        errors.append(f"missing_after_reconcile:{len(missing_after)}")
    if orphans_after:
        errors.append(f"orphans_after_reconcile:{len(orphans_after)}")

    free_rows = max_entries - len(resident_after_keys)
    if free_rows < min_free_rows:
        errors.append(f"free_rows_below_minimum:{free_rows}<{min_free_rows}")

    return {
        "schema": RECONCILE_RECEIPT_SCHEMA,
        "ts_utc": _utc_now_iso(),
        "map_name": plan.get("map", F.PROTECTED_INODE_MAP[0]),
        "pin": pin or plan.get("pin", PIN_PATH),
        "max_entries": max_entries,
        "expected_count": len(expected_keys),
        "resident_before": len(resident_before_keys),
        "resident_after": len(resident_after_keys),
        "added": added,
        "evicted": evicted,
        "free_rows": free_rows,
        "minimum_free_rows": min_free_rows,
        "lifecycle_counts": plan.get("lifecycle_counts", {}),
        "errors": errors,
        "ok": len(errors) == 0,
    }


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    m = ap.add_mutually_exclusive_group()
    m.add_argument("--dry-run", action="store_true")
    m.add_argument("--apply", action="store_true")
    m.add_argument("--reconcile", action="store_true")
    m.add_argument("--verify", action="store_true")
    ap.add_argument("--authority-key", default=AUTHORITY_KEY)
    ap.add_argument("--state-dir", default=FOEDUS_STATE_DIR)
    ap.add_argument("--envelope", default=None, help="deployment envelope path (default: from production profile)")
    ap.add_argument("--profile", default=PROFILE)
    ap.add_argument("--pin", default=PIN_PATH)
    ap.add_argument("--allowlist-only", action="store_true",
                    help="only pin explicit three-lifecycle allowlist (constitutional + operational + archive)")
    ap.add_argument("--min-free-rows", type=int, default=None,
                    help=f"minimum free map slots required (default: {DEFAULT_MIN_FREE_ROWS} for --reconcile, 0 otherwise)")
    ap.add_argument("--receipt-out", default=None, help="optional path to write arda.foedus.reconcile-receipt.v1 JSON")
    ap.add_argument("--out", help="dry-run only: write the plan JSON here")
    a = ap.parse_args(argv)
    if a.out and (a.apply or a.verify or a.reconcile):
        print("REFUSE: --out is dry-run only", file=sys.stderr)
        return 2
    mode = "reconcile" if a.reconcile else "apply" if a.apply else "verify" if a.verify else "dry-run"
    min_free = a.min_free_rows if a.min_free_rows is not None else (DEFAULT_MIN_FREE_ROWS if mode == "reconcile" else 0)
    plan = collect_rows(
        authority_key=a.authority_key,
        state_dir=a.state_dir,
        envelope=a.envelope,
        profile=a.profile,
        allowlist_only=a.allowlist_only,
        min_free_rows=min_free,
    )
    plan["mode"] = mode
    if mode == "dry-run":
        if a.out:
            Path(a.out).write_text(json.dumps(plan, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(json.dumps(plan, indent=2, sort_keys=True))
        print(f"PROTECTED_INODES_DRY_RUN={'OK' if plan['ok'] else 'INCOMPLETE'} rows={plan['row_count']}")
        return 0 if plan["ok"] else 1
    if os.geteuid() != 0:
        print("REFUSE: --apply/--reconcile/--verify require root", file=sys.stderr)
        return 1
    if not plan["ok"]:
        print(json.dumps(plan, indent=2, sort_keys=True))
        print("PROTECTED_INODES_FAILED plan_incomplete", file=sys.stderr)
        return 1
    bpf = None
    try:
        bpf = BpfMap(a.pin)
        if mode == "reconcile":
            receipt = reconcile_rows(plan, bpf, min_free_rows=min_free, pin=a.pin)
            receipt_json = json.dumps(receipt, indent=2, sort_keys=True)
            if a.receipt_out:
                Path(a.receipt_out).write_text(receipt_json + "\n", encoding="utf-8")
            print(receipt_json)
            print(
                f"PROTECTED_INODES_RECONCILED={'OK' if receipt['ok'] else 'FAIL'} "
                f"resident={receipt['resident_after']}/{receipt['max_entries']} "
                f"added={receipt['added']} evicted={receipt['evicted']} free={receipt['free_rows']}"
            )
            return 0 if receipt["ok"] else 1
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
