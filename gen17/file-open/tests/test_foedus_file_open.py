#!/usr/bin/env python3
"""Offline tests for the gen17 lsm/file_open candidate: row encoder, reason names, Sophia gen17 effects,
and (when clang is present) the host-compiled decision model. No root, no BPF, no /sys/fs/bpf."""
from __future__ import annotations

import hashlib
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
PKG = HERE.parent
REPO = PKG.parents[1]
sys.path.insert(0, str(PKG))
sys.path.insert(0, str(REPO / "gen16" / "foedus-sophia"))

import foedus_file_open_rows as F  # noqa: E402
import foedus_rows as R  # noqa: E402

GEN15_SRC_SHA256 = "fa0fb46480c0618812625436c708da195f955fa2ebec218d443a29e8e415e342"


class TestProtectedInodeRows(unittest.TestCase):
    def test_key_layout_16_bytes_inode_dev_pad0(self):
        k = F.protected_inode_key(0x0102030405060708, 0x10300005)
        self.assertEqual(len(k), 16)
        self.assertEqual(k, struct.pack("<QII", 0x0102030405060708, 0x10300005, 0))
        self.assertEqual(k[12:], b"\x00\x00\x00\x00")

    def test_row_value_is_one(self):
        e = F.protected_inode_row(42, 0x10300005, "x")
        self.assertEqual(e.map, "foedus_protected_inode_map")
        self.assertEqual(e.value, b"\x01\x00\x00\x00")
        self.assertEqual(e.pin, "/sys/fs/bpf/arda/foedus_protected_inode_map")
        self.assertEqual(F.decode_protected_key(e.key), (42, 0x10300005))

    def test_dev_matches_measured_exec_kernel_dev_encoding(self):
        p = REPO / "bpf" / "arda_physical_lsm.foedus-gen15.c"
        st = os.stat(p)
        kdev = R.kernel_dev(st.st_dev)
        measured = R.measured_row(167554, 16, st.st_ino, kdev).key
        e = F.protected_inode_row_for_path(p)
        self.assertEqual(e.key[8:12], measured[24:28])
        self.assertEqual(e.key[:8], measured[16:24])
        self.assertEqual(e.inode, st.st_ino)

    def test_kernel_dev_formula(self):
        dev = os.makedev(259, 5)
        self.assertEqual(F.kernel_dev(dev), (259 << 20) | 5)

    def test_refusals(self):
        for bad in (0, -1, True, 1 << 64):
            with self.assertRaises(R.RowError):
                F.protected_inode_key(bad, 1)
        for bad in (-1, True, 1 << 32, "1"):
            with self.assertRaises(R.RowError):
                F.protected_inode_key(1, bad)
        with self.assertRaises(R.RowError):
            F.decode_protected_key(struct.pack("<QII", 1, 1, 1))
        with self.assertRaises(R.RowError):
            F.decode_protected_key(b"\x00" * 15)

    def test_gen15_map_tables_unchanged(self):
        self.assertEqual(sorted(R.MAPS), ["active_generation", "foedus_enrolment", "foedus_projection",
                                          "measured_exec", "verity_identity"])
        self.assertNotIn("foedus_protected_inode", R.MAPS)
        self.assertEqual(R.MAPS["measured_exec"], ("measured_exec_map", 32, 4))


class TestReasonsAndEffects(unittest.TestCase):
    def test_grade_reader_reason_names(self):
        import foedus_grade_reader as GR
        self.assertEqual(GR.FOEDUS_REASON_NAMES[8], "FOEDUS_DENY_PROTECTED_INODE")
        self.assertEqual(GR.FOEDUS_REASON_NAMES[9], "FOEDUS_DENY_NO_READ")
        self.assertEqual(GR.FOEDUS_REASON_NAMES[10], "FOEDUS_DENY_NO_WRITE")
        self.assertEqual(GR.FOEDUS_REASON_NAMES[7], "FOEDUS_DENY_NO_ARDA_SCOPE")
        for n, name in F.FILE_OPEN_REASON_NAMES.items():
            self.assertEqual(GR.FOEDUS_REASON_NAMES[n], name)

    def test_bpf_reason_numbers_match(self):
        src = (REPO / "bpf" / "arda_physical_lsm.foedus-gen17.c").read_text()
        for d in ("#define FOEDUS_DENY_PROTECTED_INODE     8", "#define FOEDUS_DENY_NO_READ             9",
                  "#define FOEDUS_DENY_NO_WRITE            10"):
            self.assertIn(d, src)

    def test_sophia_gen17_effects(self):
        self.assertEqual(F.SOPHIA_GEN16_EFFECTS, ("READ_PUBLIC", "EXEC_TOOL"))
        self.assertEqual(F.sophia_gen17_allow_effects(), ["READ_PUBLIC", "WRITE_OWN_MEMORY", "EXEC_TOOL"])
        self.assertEqual(F.SOPHIA_GEN17_ALLOW_MASK, (1 << 0) | (1 << 2) | (1 << 6))
        self.assertFalse(F.SOPHIA_GEN17_ALLOW_MASK & R.ABSOLUTE_DENY_MASK)
        self.assertNotIn("READ_PROTECTED", F.sophia_gen17_allow_effects())
        self.assertIn("READ_PROTECTED", F.sophia_gen17_allow_effects(include_read_protected=True))

    def test_gen16_default_effects_unchanged(self):
        lc = (REPO / "gen16" / "foedus-sophia" / "foedus_lifecycle.py").read_text()
        self.assertIn('"allow_effects": ["READ_PUBLIC", "EXEC_TOOL"]', lc)

    def test_gen15_bpf_source_untouched(self):
        h = hashlib.sha256((REPO / "bpf" / "arda_physical_lsm.foedus-gen15.c").read_bytes()).hexdigest()
        self.assertEqual(h, GEN15_SRC_SHA256)

    def test_gen17_file_open_fast_path_order(self):
        src = (REPO / "bpf" / "arda_physical_lsm.foedus-gen17.c").read_text()
        body = src[src.rindex('\nSEC("lsm/file_open")\n'):]
        i_enrol = body.index("foedus_enrolment(cgroup_id)")
        self.assertLess(body.index("if (ret != 0)"), i_enrol)
        self.assertLess(i_enrol, body.index("arda_active_generation_map"))
        self.assertIn("if (enrolment == FOEDUS_ENROL_NONE)\n        return ret;", body)


def _build(tmp: Path, src: Path, harness: Path, out: Path):
    (tmp / "bpf").mkdir(parents=True, exist_ok=True)
    shutil.copy(REPO / "tests/gen17-model/shim/vmlinux.h", tmp / "vmlinux.h")
    for h in (REPO / "tests/gen17-model/shim/bpf").iterdir():
        shutil.copy(h, tmp / "bpf" / h.name)
    local = tmp / src.name
    shutil.copy(src, local)
    subprocess.run(["cc", "-O1", "-Wall", f"-I{tmp}", f'-DSRC_FILE="{local}"', "-o", str(out), str(harness)],
                   check=True, capture_output=True, text=True)


@unittest.skipUnless(shutil.which("cc"), "host C compiler not available")
class TestDecisionModel(unittest.TestCase):
    def test_model_all_cases(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            _build(d / "a", REPO / "bpf/arda_physical_lsm.foedus-gen15.c",
                   REPO / "tests/gen15-model/rows_harness.c", d / "g15rows")
            _build(d / "b", REPO / "bpf/arda_physical_lsm.foedus-gen17.c",
                   REPO / "tests/gen17-model/rows_harness.c", d / "g17rows")
            p = subprocess.run([sys.executable, str(REPO / "tests/gen17-model/run_model.py"),
                                str(d / "g15rows"), str(d / "g17rows")], capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            self.assertIn("GEN17_DECISION_MODEL=PASS", p.stdout)
            self.assertIn("bprm_check_security: gen17 == gen15 on 288 cases", p.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
