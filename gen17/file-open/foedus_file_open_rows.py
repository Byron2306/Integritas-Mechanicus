#!/usr/bin/python3
"""Gen17 FOEDUS file_open map-row ABI (offline tooling; NOT deployed).

Adds the row encoder for the gen17-only map foedus_protected_inode_map and the gen17 Sophia effect set.
Reuses gen15/foedus/foedus_rows.py (kernel_dev, u64, RowError) without modifying it, so every gen15/gen16
tool, test and map table (foedus_rows.MAPS / WRITE_ORDER / RETIRE_ORDER) stays exactly as qualified.

  map (pin under /sys/fs/bpf/arda)   key                                          value
  foedus_protected_inode_map         <QII  {inode u64, kernel dev u32, pad 0}     <I 1 (nonzero = protected)

The key is NOT cgroup-scoped: a protected file is protected for every FOEDUS-enrolled cgroup. 'dev' is the
kernel s_dev of the inode's superblock, encoded exactly like measured_exec_map's dev
(foedus_rows.kernel_dev: (major & 0xfff) << 20 | (minor & 0xfffff)).
"""
from __future__ import annotations

import os
import struct
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Tuple

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
for _p in (REPO / "gen15" / "foedus", HERE):
    if _p.is_dir() and str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import foedus_rows as R  # noqa: E402

PIN_ROOT = R.PIN_ROOT
PROTECTED_INODE_MAP = ("foedus_protected_inode_map", 16, 4)
PROTECTED_KEY = struct.Struct("<QII")
PROTECTED_VALUE = struct.Struct("<I")
PROTECTED_FLAG = 1
MAX_PROTECTED_ENTRIES = 256

# FOEDUS effect bits (tests/FOEDUS-EFFECT-NAMESPACE-v1.json)
READ_PUBLIC = 1 << 0
READ_PROTECTED = 1 << 1
WRITE_OWN_MEMORY = 1 << 2
WRITE_SHARED_DATA = 1 << 3
EXEC_TOOL = 1 << 6

# lsm/file_open deny reasons added by gen17 (foedus_deny_stats.last_reason)
FILE_OPEN_REASON_NAMES = {
    8: "FOEDUS_DENY_PROTECTED_INODE",
    9: "FOEDUS_DENY_NO_READ",
    10: "FOEDUS_DENY_NO_WRITE",
}

# Sophia projection effect sets.
#   gen16 (live today): READ_PUBLIC + EXEC_TOOL. Under gen17 file_open enforcement this still allows reads,
#     but the sentinel's heartbeat write (/run/arda-sophia/heartbeat.json, fopen "w") would be denied with
#     reason 10 (FOEDUS_DENY_NO_WRITE).
#   gen17: adds WRITE_OWN_MEMORY so Sophia can write her own runtime files (heartbeat, temp files).
SOPHIA_GEN16_EFFECTS: Tuple[str, ...] = ("READ_PUBLIC", "EXEC_TOOL")
SOPHIA_GEN17_EFFECTS: Tuple[str, ...] = ("READ_PUBLIC", "WRITE_OWN_MEMORY", "EXEC_TOOL")
SOPHIA_GEN17_ALLOW_MASK = READ_PUBLIC | WRITE_OWN_MEMORY | EXEC_TOOL

kernel_dev = R.kernel_dev


@dataclass(frozen=True)
class ProtectedInodeEntry:
    map: str
    key: bytes
    value: bytes
    inode: int
    dev: int
    note: str = ""

    @property
    def pin(self) -> str:
        return os.path.join(PIN_ROOT, self.map)

    def as_dict(self):
        return {"map": self.map, "pin": self.pin, "key_hex": self.key.hex(), "value_hex": self.value.hex(),
                "inode": self.inode, "dev": self.dev, "note": self.note}


def _u32(name, v, minimum=0):
    if isinstance(v, bool) or not isinstance(v, int):
        raise R.RowError(f"{name}_not_integer")
    if v < minimum or v > 0xFFFFFFFF:
        raise R.RowError(f"{name}_out_of_range")
    return v


def protected_inode_key(inode, kdev) -> bytes:
    """16-byte key {u64 inode; u32 dev; u32 pad=0}."""
    R.u64("inode", inode)
    _u32("dev", kdev)
    return PROTECTED_KEY.pack(inode, kdev, 0)


def protected_inode_row(inode, kdev, note="") -> ProtectedInodeEntry:
    """Row marking (inode, kernel dev) protected. kdev must already be kernel_dev(st_dev)."""
    return ProtectedInodeEntry(PROTECTED_INODE_MAP[0], protected_inode_key(inode, kdev),
                               PROTECTED_VALUE.pack(PROTECTED_FLAG), inode, kdev, note)


def protected_inode_row_for_path(path, note="") -> ProtectedInodeEntry:
    """Row for an existing regular file, from its stat (inode + kernel dev of its filesystem)."""
    st = os.stat(path, follow_symlinks=False)
    return protected_inode_row(st.st_ino, kernel_dev(st.st_dev), note or str(path))


def decode_protected_key(key: bytes):
    if len(key) != PROTECTED_KEY.size:
        raise R.RowError("protected_inode_key_size")
    inode, dev, pad = PROTECTED_KEY.unpack(key)
    if pad != 0:
        raise R.RowError("protected_inode_key_pad_nonzero")
    return inode, dev


def sophia_gen17_allow_effects(include_read_protected: bool = False):
    """Effect names for a gen17 Sophia decision. Never includes READ_PROTECTED unless explicitly asked:
    Sophia does not need to read ARDA control-plane files."""
    eff = list(SOPHIA_GEN17_EFFECTS)
    if include_read_protected:
        eff.insert(1, "READ_PROTECTED")
    return eff
