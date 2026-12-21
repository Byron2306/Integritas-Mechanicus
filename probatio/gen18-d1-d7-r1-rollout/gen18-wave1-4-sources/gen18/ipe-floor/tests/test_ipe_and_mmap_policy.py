#!/usr/bin/env python3
"""Offline tests for ARDA GEN18 Wave 3 (P5b lsm/mmap_file + lsm/bpf + P4 Linux 6.12 IPE floor)."""

from __future__ import annotations

import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "tests" / "FOEDUS-PROJECTION-R1"))

import foedus_projection as fp  # noqa: E402


class TestGen18Wave3MmapBpfAndIpe(unittest.TestCase):
    def test_make_check18_6_hooks_21_maps(self) -> None:
        proc = subprocess.run(
            ["make", "-C", str(REPO_ROOT), "check18"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"make check18 failed:\n{proc.stdout}\n{proc.stderr}")
        self.assertIn("GEN18_TOPOLOGY_CHECK=PASS programs=6 maps=21", proc.stdout)
        self.assertIn("ELF section present: lsm/mmap_file", proc.stdout)
        self.assertIn("ELF section present: lsm/bpf", proc.stdout)
        self.assertIn("lsm/mmap_file references arda_mmap_enforce_mode", proc.stdout)
        self.assertIn("lsm/bpf references arda_protected_map_ids", proc.stdout)
        self.assertIn("GEN18_OFFLINE_CHECK=PASS", proc.stdout)

    def test_anonymous_jit_preservation_and_audit_default_invariants(self) -> None:
        bpf_c = (REPO_ROOT / "bpf" / "arda_physical_lsm.foedus-gen18.c").read_text(encoding="utf-8")
        # NT-06: anonymous PROT_EXEC (file == NULL) returns early BEFORE enrolment/verity checks
        mmap_fn = bpf_c.split("foedus_mmap_file_guard", 1)[1].split("foedus_bpf_map_guard", 1)[0]
        idx_null = mmap_fn.index("if (!file)")
        idx_enrol = mmap_fn.index("foedus_enrolment")
        self.assertLess(idx_null, idx_enrol, "anonymous JIT fast-path must precede enrolment/verity")
        # Audit default (mode 0) allows and emits audit event; enforce only when *enforce == 1U
        self.assertIn("if (enforce && *enforce == 1U)", mmap_fn)
        self.assertIn("ARDA_AUDIT_SRC_MMAP_FILE", mmap_fn)

    def test_net_egress_model_bit18_non_colliding(self) -> None:
        self.assertEqual(fp.EFFECT_BITS["NET_EGRESS_MODEL"], 18)
        bit18 = 1 << fp.EFFECT_BITS["NET_EGRESS_MODEL"]
        abs_mask = fp.effect_mask(sorted(fp.ABSOLUTE_DENIES))
        self.assertEqual(abs_mask, 0x2F800)
        self.assertEqual(bit18 & abs_mask, 0, "bit 18 must not collide with FOEDUS_ABSOLUTE_DENY_MASK")

    def test_ipe_policy_build_and_rollout_dry_run(self) -> None:
        ipe = subprocess.run(
            ["bash", str(REPO_ROOT / "gen18" / "ipe-floor" / "build_ipe_policy.sh"), str(REPO_ROOT / "gen18" / "ipe-floor" / "arda-ipe-policy.txt")],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(ipe.returncode, 0, ipe.stderr)
        self.assertIn("IPE_POLICY_CHECK=PASS", ipe.stdout)

        dry = subprocess.run(
            ["bash", str(REPO_ROOT / "gen18" / "rollout" / "g18-30-wave3-ipe-permissive.sh"), "--dry-run"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(dry.returncode, 0, dry.stderr)
        self.assertIn("GEN18_WAVE3_ROLLOUT=DRY_RUN", dry.stdout)
        self.assertIn("ipe.enforce=0", dry.stdout)
        self.assertIn("15:59 SAST", dry.stdout)


if __name__ == "__main__":
    unittest.main()
