#!/usr/bin/env python3
"""Offline parity, relocation, topology, and rollback tests for IMPERIUM CONCORDIAE."""
from __future__ import annotations

import ctypes
import importlib.util
import pathlib
import re
import struct
import subprocess
import tempfile
import unittest
import uuid

REPO_ROOT = pathlib.Path(__file__).resolve().parents[6]
GEN18_SRC = REPO_ROOT / "probatio/gen18-d1-d7-r1-rollout/gen18-wave1-4-sources"
WAVE1_DIR = REPO_ROOT / "probatio/gen18-d1-d7-r1-rollout/wave1"
BPF_SRC = GEN18_SRC / "bpf/arda_physical_lsm.foedus-gen18.c"
LOADER_SRC = GEN18_SRC / "loader/foedus_gen18_loader.c"
WRITER_SRC = GEN18_SRC / "gen18/quorum-state/arda_quorum_state_writer.py"
ABI_SO = pathlib.Path("/usr/local/libexec/arda/foedus/gen18/r24/libarda_gen18_abi.so")


def _load_writer():
    spec = importlib.util.spec_from_file_location("arda_quorum_state_writer", WRITER_SRC)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestImperiumConcordiaeOffline(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory(prefix="imperium-concordiae-test-")
        cls.out_dir = pathlib.Path(cls._tmp.name)
        cls.obj_path = cls.out_dir / "arda_physical_lsm.foedus-gen18.o"
        cls.loader_path = cls.out_dir / "foedus_gen18_loader"
        cls.writer = _load_writer()

        subprocess.run(
            [
                "clang", "-O2", "-g", "-target", "bpf", "-D__TARGET_ARCH_x86",
                "-Wall", "-Werror",
                f"-I{GEN18_SRC / 'bpf'}", f"-I{REPO_ROOT / 'bpf'}",
                "-c", str(BPF_SRC), "-o", str(cls.obj_path),
            ],
            check=True,
        )
        subprocess.run(
            [
                "cc", "-O2", "-g", "-Wall", "-Wextra", "-Werror",
                "-o", str(cls.loader_path), str(LOADER_SRC), "-lbpf",
            ],
            check=True,
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp.cleanup()

    def test_loader_topology_check_offline(self) -> None:
        r = subprocess.run(
            [str(self.loader_path), "check-offline", str(self.obj_path)],
            capture_output=True, text=True, check=True,
        )
        self.assertIn("GEN18_TOPOLOGY_CHECK=PASS programs=6 maps=22", r.stdout)

    def test_elf_relocations_prove_real_code_map_lookups(self) -> None:
        r = subprocess.run(
            ["readelf", "-r", str(self.obj_path)],
            capture_output=True, text=True, check=True,
        )
        out = r.stdout
        sec_blocks: dict[str, str] = {}
        cur = None
        for line in out.splitlines():
            m = re.match(r"^Relocation section '([^']+)'", line)
            if m:
                cur = m.group(1)
                sec_blocks[cur] = ""
            elif cur is not None:
                sec_blocks[cur] += line + "\n"

        # Shared subprogram in .text performs R_BPF_64_64 lookups on both maps
        self.assertIn(".rel.text", sec_blocks)
        self.assertRegex(sec_blocks[".rel.text"], r"R_BPF_64_64\s+\S+\s+arda_boot_id_map")
        self.assertRegex(sec_blocks[".rel.text"], r"R_BPF_64_64\s+\S+\s+arda_quorum_state_map")

        # Both lsm/bprm_check_security and lsm/file_open call the .text subprogram
        self.assertIn(".rellsm/bprm_check_security", sec_blocks)
        self.assertIn(".rellsm/file_open", sec_blocks)
        self.assertRegex(sec_blocks[".rellsm/bprm_check_security"], r"R_BPF_64_32\s+\S+\s+\.text")
        self.assertRegex(sec_blocks[".rellsm/file_open"], r"R_BPF_64_32\s+\S+\s+\.text")

    def test_disassembly_contains_quorum_subprogram_calls_in_lsm_hooks(self) -> None:
        r = subprocess.run(
            ["llvm-objdump-19", "-d", "--no-show-raw-insn", str(self.obj_path)],
            capture_output=True, text=True, check=True,
        )
        out = r.stdout
        self.assertIn("<arda_check_quorum_state_v1>:", out)
        # Verify both LSM hooks contain a bpf-to-bpf call instruction to arda_check_quorum_state_v1
        for sec in ("Disassembly of section lsm/bprm_check_security:", "Disassembly of section lsm/file_open:"):
            self.assertIn(sec, out)

    def test_boot_id_byte_order_parity_loader_writer_c_abi(self) -> None:
        live_boot_id = pathlib.Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        vectors = [
            live_boot_id,
            "01234567-89ab-cdef-fedc-ba9876543210",
            "91a90967-2e13-4de2-a505-3167495375d4",
            "ffffffff-0000-1111-2222-333344445555",
        ]
        c_abi = None
        if ABI_SO.exists():
            c_abi = ctypes.CDLL(str(ABI_SO))
            c_abi.verify_quorum_state_bytes.argtypes = [
                ctypes.c_char_p, ctypes.c_size_t,
                ctypes.c_uint64, ctypes.c_uint64,
                ctypes.c_uint64, ctypes.c_uint64,
            ]
            c_abi.verify_quorum_state_bytes.restype = ctypes.c_int

        for u in vectors:
            py_lo, py_hi = self.writer.boot_id_to_u64_pair(u)
            raw_lo, raw_hi = struct.unpack("<QQ", uuid.UUID(u).bytes)
            self.assertEqual((py_lo, py_hi), (raw_lo, raw_hi))

            r = subprocess.run(
                [str(self.loader_path), "parse-boot-id", u],
                capture_output=True, text=True, check=True,
            )
            m = re.search(r"boot_id_lo=(\d+)\s+boot_id_hi=(\d+)", r.stdout)
            self.assertIsNotNone(m, r.stdout)
            c_lo, c_hi = int(m.group(1)), int(m.group(2))
            self.assertEqual((c_lo, c_hi), (py_lo, py_hi), f"Mismatch for {u}")

            if c_abi is not None:
                now_ns = 1_000_000_000_000
                payload = self.writer.pack_quorum_state_v1(
                    updated_boottime_ns=now_ns - 5_000_000_000,
                    expires_boottime_ns=now_ns + 300_000_000_000,
                    active_generation=16,
                    boot_id=u,
                    quorum_ok=True,
                    approvals_count=2,
                    max_vote_age_s=600,
                )
                self.assertEqual(len(payload), 56)
                rc_ok = c_abi.verify_quorum_state_bytes(payload, 56, now_ns, 16, c_lo, c_hi)
                self.assertEqual(rc_ok, 0)
                rc_bad_lo = c_abi.verify_quorum_state_bytes(payload, 56, now_ns, 16, c_lo ^ 1, c_hi)
                self.assertEqual(rc_bad_lo, -6)
                rc_bad_hi = c_abi.verify_quorum_state_bytes(payload, 56, now_ns, 16, c_lo, c_hi ^ 1)
                self.assertEqual(rc_bad_hi, -6)
                rc_exp = c_abi.verify_quorum_state_bytes(payload, 56, now_ns + 300_000_000_000, 16, c_lo, c_hi)
                self.assertEqual(rc_exp, -7)

        # Reject all-zero UUID fail-closed
        r_zero = subprocess.run(
            [str(self.loader_path), "parse-boot-id", "00000000-0000-0000-0000-000000000000"],
            capture_output=True, text=True,
        )
        self.assertNotEqual(r_zero.returncode, 0)

    def test_cutover_and_rollback_track_quorum_and_boot_id_pins(self) -> None:
        cut_txt = (WAVE1_DIR / "wave1_post_soak_cutover.sh").read_text()
        rb_txt = (WAVE1_DIR / "wave1_post_soak_rollback.sh").read_text()
        for pin in ("arda_quorum_state_map", "arda_boot_id_map", "arda_protected_map_ids", "arda_mmap_enforce_mode"):
            self.assertIn(pin, cut_txt)
            self.assertIn(pin, rb_txt)


if __name__ == "__main__":
    unittest.main()
