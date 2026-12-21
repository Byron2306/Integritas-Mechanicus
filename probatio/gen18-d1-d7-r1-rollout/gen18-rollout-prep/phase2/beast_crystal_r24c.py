#!/usr/bin/env python3
"""BEAST <-> ARDA Gen18 Crystal Compute / R24C Native Runtime Bridge.

Zero external dependencies (Python 3 stdlib only).
Provides fail-closed bindings for:
  1. libgraph_r24.so      — verified native C selective/dense NAND DAG engine (D1-D3 Coq-refined)
  2. libarda_gen18_abi.so — 56-byte struct arda_quorum_state_v1 C ABI verifier
  3. R24C 1-RTT Envelope  — authenticated execution envelope binding graph state root + C ABI quorum state
"""

from __future__ import annotations

import argparse
import ctypes
import dataclasses
import hashlib
import json
import os
import struct
import sys
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

QUORUM_ABI_VERSION = 1
QUORUM_STATE_BYTES = 56
QUORUM_STRUCT_FMT = "<5Q4I"
SPLIT_TABLE_BYTES = 512
ENVELOPE_DOMAIN = b"ARDA-R24C-CRYSTAL-ENVELOPE-V1\x00"
GRAPH_ROOT_DOMAIN = b"ARDA-R24C-GRAPH-SNAPSHOT-ROOT-V1\x00"
VALID_LANES = ("r23j9_crystal", "r24b_unified", "r24c_1rtt_unified")

QUORUM_ABI_ERRORS: Dict[int, str] = {
    0: "OK",
    -1: "INVALID_BUFFER_OR_LENGTH",
    -2: "ABI_VERSION_MISMATCH",
    -3: "QUORUM_NOT_OK",
    -4: "INSUFFICIENT_APPROVALS",
    -5: "GENERATION_MISMATCH_OR_ZERO",
    -6: "BOOT_ID_MISMATCH",
    -7: "EXPIRED_OR_FUTURE_TIMESTAMP",
}

GRAPH_BATCH_ERRORS: Dict[int, str] = {
    -1: "INVALID_BATCH_ARGUMENTS_OR_FAILED_GRAPH",
    -2: "NODE_INDEX_OUT_OF_RANGE",
    -3: "INVALID_OP_OR_CYCLE_OR_BYTE_RANGE",
}


class CrystalR24CError(RuntimeError):
    """Fail-closed error raised by the Crystal Compute / R24C runtime bridge."""


def uuid_to_u64_pair(boot_id_str: str) -> Tuple[int, int]:
    """Convert a UUID string into (boot_id_lo, boot_id_hi) little-endian u64 pair."""
    raw = uuid.UUID(boot_id_str).bytes
    lo, hi = struct.unpack("<QQ", raw)
    return lo, hi


def u64_pair_to_uuid(lo: int, hi: int) -> str:
    """Convert (boot_id_lo, boot_id_hi) little-endian u64 pair back to canonical UUID string."""
    raw = struct.pack("<QQ", lo, hi)
    return str(uuid.UUID(bytes=raw))


def snapshot_root_sha256(snapshot: Dict[str, Any]) -> str:
    """Deterministic SHA-256 commitment over all NXSTATE1 node IDs in a graph snapshot."""
    ids = snapshot.get("ids")
    if not isinstance(ids, list) or not ids:
        raise CrystalR24CError("Invalid snapshot: missing non-empty 'ids' list")
    joined = "|".join(str(x) for x in ids).encode("ascii")
    return hashlib.sha256(GRAPH_ROOT_DOMAIN + joined).hexdigest()


def resolve_r24_paths(lib_dir: Optional[str | Path] = None) -> Dict[str, Path]:
    """Resolve libgraph_r24.so, libarda_gen18_abi.so, and split.bin fail-closed."""
    candidates: List[Path] = []
    if lib_dir:
        candidates.append(Path(lib_dir))
    env_dir = os.environ.get("ARDA_R24_LIB_DIR")
    if env_dir:
        candidates.append(Path(env_dir))
    candidates.append(Path("/usr/local/libexec/arda/foedus/gen18/r24"))

    for base in candidates:
        g = base / "libgraph_r24.so"
        a = base / "libarda_gen18_abi.so"
        s = base / "split.bin"
        if g.is_file() and a.is_file() and s.is_file():
            return {"graph_so": g, "abi_so": a, "split_bin": s}

    qual_root = Path(os.environ.get("ARDA_R24_QUAL_DIR", "/data/byron/PROBATIO-R24-QUAL"))
    g = qual_root / "track_a" / "libgraph_r24.so"
    s = qual_root / "track_a" / "split.bin"
    a = qual_root / "track_b" / "libarda_gen18_abi.so"
    if g.is_file() and a.is_file() and s.is_file():
        return {"graph_so": g, "abi_so": a, "split_bin": s}

    raise CrystalR24CError(
        "Unable to locate libgraph_r24.so, libarda_gen18_abi.so, and split.bin "
        f"(checked: {[str(c) for c in candidates]} and {qual_root})"
    )


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class CrystalGraphEngine:
    """Fail-closed ctypes wrapper around libgraph_r24.so."""

    def __init__(self, graph_so: Path, split_bin: Path) -> None:
        self.graph_so = Path(graph_so)
        self.split_bin = Path(split_bin)
        self.split_table = self.split_bin.read_bytes()
        if len(self.split_table) != SPLIT_TABLE_BYTES:
            raise CrystalR24CError(
                f"split.bin must be {SPLIT_TABLE_BYTES} bytes, got {len(self.split_table)}"
            )
        lib = ctypes.CDLL(str(self.graph_so))
        lib.sweep.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_char_p]
        lib.sweep.restype = ctypes.c_int
        lib.make_graph.argtypes = [
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.POINTER(ctypes.c_int),
            ctypes.POINTER(ctypes.c_int),
            ctypes.POINTER(ctypes.c_int),
            ctypes.c_char_p,
        ]
        lib.make_graph.restype = ctypes.c_void_p
        lib.apply_batch.argtypes = [
            ctypes.c_void_p,
            ctypes.c_int,
            ctypes.POINTER(ctypes.c_int),
            ctypes.POINTER(ctypes.c_uint64),
            ctypes.c_char_p,
        ]
        lib.apply_batch.restype = ctypes.c_int
        lib.snapshot_json.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t]
        lib.snapshot_json.restype = ctypes.c_int
        lib.release_graph.argtypes = [ctypes.c_void_p]
        lib.release_graph.restype = None
        self._lib = lib

    def sweep(self, mode: int) -> bytes:
        buf = ctypes.create_string_buffer(65536)
        rc = self._lib.sweep(int(mode), self.split_table, buf)
        if rc != 0:
            raise CrystalR24CError(f"libgraph_r24.sweep(mode={mode}) failed: rc={rc}")
        return buf.raw

    def create_graph(
        self,
        n: int,
        parents: Sequence[int],
        enabled: Sequence[int],
        inputs: Sequence[int],
        *,
        select: int = 1,
        mode: int = 2,
    ) -> "CrystalGraphHandle":
        if not (3 <= n <= 1_000_000):
            raise CrystalR24CError(f"graph n out of bounds [3, 1000000]: {n}")
        if select not in (0, 1):
            raise CrystalR24CError(f"select must be 0 or 1, got {select}")
        if mode not in (0, 1, 2):
            raise CrystalR24CError(f"mode must be 0, 1, or 2, got {mode}")
        if len(parents) != 2 * n:
            raise CrystalR24CError(f"parents length must be 2*n ({2 * n}), got {len(parents)}")
        if len(enabled) != n:
            raise CrystalR24CError(f"enabled length must be n ({n}), got {len(enabled)}")
        if len(inputs) != 3:
            raise CrystalR24CError(f"inputs length must be 3, got {len(inputs)}")

        c_p = (ctypes.c_int * (2 * n))(*parents)
        c_e = (ctypes.c_int * n)(*enabled)
        c_in = (ctypes.c_int * 3)(*inputs)
        ptr = self._lib.make_graph(n, select, mode, c_p, c_e, c_in, self.split_table)
        if not ptr:
            raise CrystalR24CError("libgraph_r24.make_graph returned NULL")
        return CrystalGraphHandle(self._lib, ptr, n)


class CrystalGraphHandle:
    """RAII handle for a native libgraph_r24.so graph instance."""

    def __init__(self, lib: ctypes.CDLL, ptr: int, n: int) -> None:
        self._lib = lib
        self._ptr: Optional[int] = ptr
        self.n = n

    def _require_open(self) -> int:
        if not self._ptr:
            raise CrystalR24CError("CrystalGraphHandle already released")
        return self._ptr

    def apply_batch(
        self, ops: Sequence[Tuple[int, int, int, int]]
    ) -> Tuple[int, Tuple[int, int, int], bytes]:
        """Apply a batch of 4-int edits (kind, node_idx, a, b) atomically.

        kind 0: input edit  (0, idx in 0..2, byte in 0..255, 0)
        kind 1: enable edit (1, idx in 0..n-1, 0|1, 0)
        kind 2: rewire edit (2, idx in 3..n-1, p0 in -1..idx-1, p1 in -1..idx-1)

        Returns (dirty_count, (t0_ns, t1_ns, t2_ns), dirty_mask_bytes).
        Raises CrystalR24CError on negative rc (-1/-2/-3).
        """
        ptr = self._require_open()
        m = len(ops)
        flat: List[int] = []
        for kind, idx, a, b in ops:
            flat.extend((int(kind), int(idx), int(a), int(b)))
        c_ops = (ctypes.c_int * (4 * m))(*flat)
        timings = (ctypes.c_uint64 * 3)()
        mask = ctypes.create_string_buffer(self.n)
        rc = self._lib.apply_batch(ptr, m, c_ops, timings, mask)
        if rc < 0:
            reason = GRAPH_BATCH_ERRORS.get(rc, f"UNKNOWN_ERROR_{rc}")
            raise CrystalR24CError(f"apply_batch failed: rc={rc} ({reason})")
        return int(rc), (int(timings[0]), int(timings[1]), int(timings[2])), mask.raw

    def snapshot(self) -> Dict[str, Any]:
        ptr = self._require_open()
        cap = 512 + self.n * 180
        buf = ctypes.create_string_buffer(cap)
        rc = self._lib.snapshot_json(ptr, buf, cap)
        if rc <= 0:
            raise CrystalR24CError(f"snapshot_json failed: rc={rc}")
        return json.loads(buf.raw[:rc].decode("ascii"))

    def snapshot_root(self) -> str:
        return snapshot_root_sha256(self.snapshot())

    def close(self) -> None:
        if self._ptr:
            self._lib.release_graph(self._ptr)
            self._ptr = None

    def __enter__(self) -> "CrystalGraphHandle":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass


@dataclasses.dataclass(frozen=True)
class QuorumStateV1:
    updated_boottime_ns: int
    expires_boottime_ns: int
    active_generation: int
    boot_id: str
    abi_version: int = QUORUM_ABI_VERSION
    quorum_ok: int = 1
    approvals_count: int = 2
    max_vote_age_s: int = 0

    def to_bytes(self) -> bytes:
        lo, hi = uuid_to_u64_pair(self.boot_id)
        return struct.pack(
            QUORUM_STRUCT_FMT,
            int(self.updated_boottime_ns),
            int(self.expires_boottime_ns),
            int(self.active_generation),
            lo,
            hi,
            int(self.abi_version),
            int(self.quorum_ok),
            int(self.approvals_count),
            int(self.max_vote_age_s),
        )

    @classmethod
    def from_bytes(cls, raw: bytes) -> "QuorumStateV1":
        if len(raw) != QUORUM_STATE_BYTES:
            raise CrystalR24CError(
                f"Expected {QUORUM_STATE_BYTES} bytes for arda_quorum_state_v1, got {len(raw)}"
            )
        upd, exp, gen, lo, hi, ver, qok, app, age = struct.unpack(QUORUM_STRUCT_FMT, raw)
        return cls(
            updated_boottime_ns=upd,
            expires_boottime_ns=exp,
            active_generation=gen,
            boot_id=u64_pair_to_uuid(lo, hi),
            abi_version=ver,
            quorum_ok=qok,
            approvals_count=app,
            max_vote_age_s=age,
        )


class QuorumStateABI:
    """Fail-closed ctypes wrapper around libarda_gen18_abi.so."""

    def __init__(self, abi_so: Path) -> None:
        self.abi_so = Path(abi_so)
        lib = ctypes.CDLL(str(self.abi_so))
        lib.verify_quorum_state_bytes.argtypes = [
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_uint64,
            ctypes.c_uint64,
            ctypes.c_uint64,
            ctypes.c_uint64,
        ]
        lib.verify_quorum_state_bytes.restype = ctypes.c_int
        self._lib = lib

    def verify_bytes(
        self,
        raw: bytes,
        *,
        now_ns: int,
        expected_generation: int,
        expected_boot_id: str,
    ) -> Tuple[bool, int, str]:
        lo, hi = uuid_to_u64_pair(expected_boot_id)
        rc = int(
            self._lib.verify_quorum_state_bytes(
                raw,
                len(raw),
                int(now_ns),
                int(expected_generation),
                lo,
                hi,
            )
        )
        return (rc == 0, rc, QUORUM_ABI_ERRORS.get(rc, f"UNKNOWN_ERROR_{rc}"))


@dataclasses.dataclass(frozen=True)
class R24CEnvelope:
    schema: str
    lane: str
    graph_root_sha256: str
    quorum_state_hex: str
    quorum_state_sha256: str
    boot_id: str
    active_generation: int
    issued_at_ns: int
    expires_at_ns: int
    commitment_sha256: str

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


def _compute_envelope_commitment(
    *,
    lane: str,
    graph_root_sha256: str,
    quorum_state_sha256: str,
    boot_id: str,
    active_generation: int,
    issued_at_ns: int,
    expires_at_ns: int,
) -> str:
    payload = "|".join(
        [
            lane,
            graph_root_sha256.lower(),
            quorum_state_sha256.lower(),
            str(uuid.UUID(boot_id)),
            str(int(active_generation)),
            str(int(issued_at_ns)),
            str(int(expires_at_ns)),
        ]
    ).encode("ascii")
    return hashlib.sha256(ENVELOPE_DOMAIN + payload).hexdigest()


def bind_r24c_envelope(
    *,
    abi: QuorumStateABI,
    lane: str,
    graph_root_sha256: str,
    quorum_state_bytes: bytes,
    expected_boot_id: str,
    expected_generation: int,
    now_ns: int,
    ttl_ns: int = 300_000_000_000,
) -> R24CEnvelope:
    """Bind a native graph root to a C-ABI-verified 56-byte Gen18 quorum state."""
    if lane not in VALID_LANES:
        raise CrystalR24CError(f"Invalid R24C lane: {lane!r}")
    if len(graph_root_sha256) != 64:
        raise CrystalR24CError("graph_root_sha256 must be a 64-char hex digest")
    int(graph_root_sha256, 16)
    if ttl_ns <= 0:
        raise CrystalR24CError(f"ttl_ns must be > 0, got {ttl_ns}")

    ok, rc, reason = abi.verify_bytes(
        quorum_state_bytes,
        now_ns=now_ns,
        expected_generation=expected_generation,
        expected_boot_id=expected_boot_id,
    )
    if not ok:
        raise CrystalR24CError(f"Quorum ABI check failed before bind: rc={rc} ({reason})")

    st = QuorumStateV1.from_bytes(quorum_state_bytes)
    expires_at_ns = min(now_ns + ttl_ns, st.expires_boottime_ns)
    if expires_at_ns <= now_ns:
        raise CrystalR24CError("Computed envelope expiry is not in the future")

    q_sha = hashlib.sha256(quorum_state_bytes).hexdigest()
    commitment = _compute_envelope_commitment(
        lane=lane,
        graph_root_sha256=graph_root_sha256,
        quorum_state_sha256=q_sha,
        boot_id=expected_boot_id,
        active_generation=expected_generation,
        issued_at_ns=now_ns,
        expires_at_ns=expires_at_ns,
    )
    return R24CEnvelope(
        schema="arda.beast.crystal_r24c_envelope.v1",
        lane=lane,
        graph_root_sha256=graph_root_sha256.lower(),
        quorum_state_hex=quorum_state_bytes.hex(),
        quorum_state_sha256=q_sha,
        boot_id=str(uuid.UUID(expected_boot_id)),
        active_generation=int(expected_generation),
        issued_at_ns=int(now_ns),
        expires_at_ns=int(expires_at_ns),
        commitment_sha256=commitment,
    )


def verify_r24c_envelope(
    envelope: R24CEnvelope,
    *,
    abi: QuorumStateABI,
    expected_boot_id: str,
    expected_generation: int,
    now_ns: int,
) -> Tuple[bool, str]:
    """Fail-closed verification of an R24CEnvelope against live C ABI + commitment."""
    if envelope.schema != "arda.beast.crystal_r24c_envelope.v1":
        return False, "SCHEMA_MISMATCH"
    if envelope.lane not in VALID_LANES:
        return False, "INVALID_LANE"
    if envelope.active_generation != int(expected_generation):
        return False, "GENERATION_MISMATCH"
    if str(uuid.UUID(envelope.boot_id)) != str(uuid.UUID(expected_boot_id)):
        return False, "BOOT_ID_MISMATCH"
    if now_ns < envelope.issued_at_ns or now_ns >= envelope.expires_at_ns:
        return False, "ENVELOPE_EXPIRED_OR_FUTURE"

    try:
        raw_q = bytes.fromhex(envelope.quorum_state_hex)
    except ValueError:
        return False, "INVALID_QUORUM_HEX"

    if hashlib.sha256(raw_q).hexdigest() != envelope.quorum_state_sha256:
        return False, "QUORUM_SHA256_MISMATCH"

    expected_commit = _compute_envelope_commitment(
        lane=envelope.lane,
        graph_root_sha256=envelope.graph_root_sha256,
        quorum_state_sha256=envelope.quorum_state_sha256,
        boot_id=envelope.boot_id,
        active_generation=envelope.active_generation,
        issued_at_ns=envelope.issued_at_ns,
        expires_at_ns=envelope.expires_at_ns,
    )
    if expected_commit != envelope.commitment_sha256:
        return False, "COMMITMENT_TAMPERED"

    ok, rc, reason = abi.verify_bytes(
        raw_q,
        now_ns=now_ns,
        expected_generation=expected_generation,
        expected_boot_id=expected_boot_id,
    )
    if not ok:
        return False, f"QUORUM_ABI_REJECTED:{rc}:{reason}"
    return True, "OK"


def self_test(lib_dir: Optional[str | Path] = None) -> Dict[str, Any]:
    """Run a non-destructive end-to-end native self-test and return a JSON receipt."""
    t0 = time.monotonic()
    paths = resolve_r24_paths(lib_dir)
    engine = CrystalGraphEngine(paths["graph_so"], paths["split_bin"])
    abi = QuorumStateABI(paths["abi_so"])

    ref = bytes(255 ^ (a & b) for a in range(256) for b in range(256))
    for mode in (0, 1, 2):
        if engine.sweep(mode) != ref:
            raise CrystalR24CError(f"sweep mode {mode} mismatch against NAND reference")

    n = 32
    parents = [-1, -1, -1, -1, -1, -1]
    for i in range(3, n):
        parents.extend([(i - 1) % i, (i - 2) % i])
    enabled = [1] * n
    inputs = [0xAA, 0x55, 0xF0]
    with (
        engine.create_graph(n, parents, enabled, inputs, select=1, mode=2) as g_sel,
        engine.create_graph(n, parents, enabled, inputs, select=0, mode=0) as g_den,
    ):
        s_sel = g_sel.snapshot()
        s_den = g_den.snapshot()
        if s_sel != s_den:
            raise CrystalR24CError("initial selective vs dense snapshot mismatch")
        ops = [(0, 0, 0x3C, 0), (0, 2, 0x0F, 0), (1, 5, 0, 0), (2, 7, 1, 3)]
        d_sel, _, _ = g_sel.apply_batch(ops)
        d_den, _, _ = g_den.apply_batch(ops)
        if d_den != n or d_sel <= 0:
            raise CrystalR24CError(f"unexpected dirty counts: sel={d_sel} den={d_den}")
        s_sel2 = g_sel.snapshot()
        s_den2 = g_den.snapshot()
        if s_sel2 != s_den2:
            raise CrystalR24CError("post-batch selective vs dense snapshot mismatch")
        final_root = snapshot_root_sha256(s_sel2)

    boot_id = (
        Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
        if Path("/proc/sys/kernel/random/boot_id").is_file()
        else str(uuid.uuid4())
    )
    now_ns = time.monotonic_ns() + 10_000_000_000
    qs = QuorumStateV1(
        updated_boottime_ns=now_ns - 5_000_000_000,
        expires_boottime_ns=now_ns + 600_000_000_000,
        active_generation=18,
        boot_id=boot_id,
        abi_version=QUORUM_ABI_VERSION,
        quorum_ok=1,
        approvals_count=2,
        max_vote_age_s=12,
    )
    raw_q = qs.to_bytes()
    env = bind_r24c_envelope(
        abi=abi,
        lane="r24c_1rtt_unified",
        graph_root_sha256=final_root,
        quorum_state_bytes=raw_q,
        expected_boot_id=boot_id,
        expected_generation=18,
        now_ns=now_ns,
    )
    ok, reason = verify_r24c_envelope(
        env,
        abi=abi,
        expected_boot_id=boot_id,
        expected_generation=18,
        now_ns=now_ns,
    )
    if not ok:
        raise CrystalR24CError(f"R24C envelope self-verify failed: {reason}")

    elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
    return {
        "schema": "arda.beast.crystal_r24c_selftest.v1",
        "ok": True,
        "elapsed_ms": elapsed_ms,
        "artifacts": {
            "libgraph_r24_so": str(paths["graph_so"]),
            "libgraph_r24_sha256": _sha256_file(paths["graph_so"]),
            "libarda_gen18_abi_so": str(paths["abi_so"]),
            "libarda_gen18_abi_sha256": _sha256_file(paths["abi_so"]),
            "split_bin": str(paths["split_bin"]),
            "split_bin_sha256": _sha256_file(paths["split_bin"]),
        },
        "checks": {
            "sweep_65536_modes_0_1_2": "PASS",
            "selective_vs_dense_parity": "PASS",
            "quorum_abi_56b_verify": "PASS",
            "r24c_envelope_bind_verify": "PASS",
        },
        "sample_graph_root": final_root,
        "sample_envelope_commitment": env.commitment_sha256,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    p = argparse.ArgumentParser(description="BEAST Crystal Compute / R24C Native Runtime Bridge")
    p.add_argument("--self-test", action="store_true", help="Run native self-test and print JSON")
    p.add_argument("--lib-dir", default=None, help="Directory containing libgraph_r24.so, libarda_gen18_abi.so, split.bin")
    p.add_argument("--out-json", default=None, help="Optional path to write JSON receipt")
    args = p.parse_args(argv)

    if not args.self_test:
        p.print_help()
        return 0

    receipt = self_test(args.lib_dir)
    text = json.dumps(receipt, indent=2) + "\n"
    if args.out_json:
        Path(args.out_json).write_text(text, encoding="utf-8")
    sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
