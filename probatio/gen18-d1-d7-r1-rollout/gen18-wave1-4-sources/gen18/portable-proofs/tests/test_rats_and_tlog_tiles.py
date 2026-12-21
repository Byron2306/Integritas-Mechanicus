#!/usr/bin/env python3
"""Offline unit & negative tests for ARDA GEN18 Wave 4 (RATS/EAT + C2SP tlog-tiles + zero-ARDA verifier)."""

from __future__ import annotations

import ast
import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "gen18" / "portable-proofs"))
sys.path.insert(0, str(REPO_ROOT / "gen16" / "foedus-sophia"))

import arda_rats_eat_export as eat_exp  # noqa: E402
import arda_tlog_tiles_export as tlog_exp  # noqa: E402
import verify_portable_proofs as cleanroom  # noqa: E402
from foedus_evidence_archive import EvidenceArchive  # noqa: E402

BOOT_ID = "82ca22e1-f55d-47fd-9453-5b3adf60b1c6"


def _sample_snapshot(**overrides):
    base = {
        "boot_id": BOOT_ID,
        "active_generation": 16,
        "overall_pass": True,
        "tpm_pcr11": {"pcr11_sha256": "a" * 64, "kernel_release": "6.12.111-valinor"},
        "quorum_state": {
            "quorum_ok": True,
            "distinct_domains": ["cloud-hf", "lan-acer"],
            "boot_id": BOOT_ID,
            "active_generation": 16,
            "max_vote_age_s": 300,
            "oldest_counted_vote_age_s": 120,
        },
        "aeternitas_archive": {
            "segments": 2,
            "sealed_segments": 2,
            "total_entries": 10,
            "last_entry_sha256": "b" * 64,
        },
        "bpf_lsm_topology": {"hooks": 6, "maps": 21, "protected_inodes_resident": 14, "protected_inodes_max": 256},
    }
    base.update(overrides)
    return base


class TestWave4RatsAndTlogTiles(unittest.TestCase):
    def test_cleanroom_verifier_has_zero_arda_imports(self) -> None:
        src = (REPO_ROOT / "gen18" / "portable-proofs" / "verify_portable_proofs.py").read_text(encoding="utf-8")
        tree = ast.parse(src)
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        for mod in imported:
            self.assertIn(mod, sys.stdlib_module_names, f"non-stdlib import in cleanroom verifier: {mod}")
            for forbidden in ("arda", "foedus", "gen16", "gen17", "gen18"):
                self.assertNotIn(forbidden, mod.lower())

    def test_eat_export_verify_and_negative_cases(self) -> None:
        bundle = eat_exp.build_rats_eat_claims(_sample_snapshot(), iat=1_798_000_000, ttl_seconds=3600)
        ok = cleanroom.verify_eat_bundle(
            bundle,
            now_epoch=1_798_000_100,
            expected_boot_id=BOOT_ID,
            expected_generation=16,
            max_vote_age_s=300,
        )
        self.assertTrue(ok["ok"], ok)

        # Expired EAT rejected
        exp_fail = cleanroom.verify_eat_bundle(bundle, now_epoch=1_798_003_600, expected_boot_id=BOOT_ID, expected_generation=16)
        self.assertFalse(exp_fail["ok"])
        self.assertTrue(any("eat_expired" in e for e in exp_fail["errors"]))

        # boot_id mismatch rejected
        boot_fail = cleanroom.verify_eat_bundle(bundle, now_epoch=1_798_000_100, expected_boot_id="11111111-2222-3333-4444-555555555555", expected_generation=16)
        self.assertFalse(boot_fail["ok"])
        self.assertTrue(any("boot_id_mismatch" in e for e in boot_fail["errors"]))

        # active_generation mismatch rejected
        gen_fail = cleanroom.verify_eat_bundle(bundle, now_epoch=1_798_000_100, expected_boot_id=BOOT_ID, expected_generation=15)
        self.assertFalse(gen_fail["ok"])
        self.assertTrue(any("generation_mismatch" in e for e in gen_fail["errors"]))

        # Stale quorum vote rejected
        stale_snap = _sample_snapshot()
        stale_snap["quorum_state"]["oldest_counted_vote_age_s"] = 450
        stale_bundle = eat_exp.build_rats_eat_claims(stale_snap, iat=1_798_000_000)
        stale_fail = cleanroom.verify_eat_bundle(stale_bundle, now_epoch=1_798_000_100, max_vote_age_s=300)
        self.assertFalse(stale_fail["ok"])
        self.assertTrue(any("stale_quorum_vote" in e for e in stale_fail["errors"]))

        # Missing mandatory RATS claim & tampered digest rejected
        tampered = copy.deepcopy(bundle)
        del tampered["claims"]["ueid"]
        t_fail = cleanroom.verify_eat_bundle(tampered, now_epoch=1_798_000_100)
        self.assertFalse(t_fail["ok"])
        self.assertIn("claims_sha256_mismatch", t_fail["errors"])
        self.assertIn("missing_required_claim:ueid", t_fail["errors"])

    def test_tlog_tiles_export_verify_consistency_and_tamper(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            arch_dir = Path(td) / "archive"
            arch = EvidenceArchive(arch_dir, max_entries=5)
            for i in range(5):
                arch.append({"kind": "refresh", "idx": i})
            arch.seal(1)

            leaves_1 = tlog_exp.load_sealed_archive_entries(arch_dir)
            self.assertEqual(len(leaves_1), 5)
            tiles_1 = Path(td) / "tiles1"
            exp1 = tlog_exp.export_tlog_tiles(leaves_1, tiles_1)
            self.assertTrue(exp1["ok"])
            ver1 = cleanroom.verify_tlog_tiles_dir(tiles_1)
            self.assertTrue(ver1["ok"], ver1)
            root1 = bytes.fromhex(exp1["root_hash_hex"])

            # Verify inclusion proof for leaf 2
            inc_proof = tlog_exp.generate_inclusion_proof(leaves_1, 2)
            self.assertTrue(cleanroom.verify_inclusion_proof(leaves_1[2], 2, 5, inc_proof, root1))
            self.assertFalse(cleanroom.verify_inclusion_proof(b"forged", 2, 5, inc_proof, root1))

            # Append and seal segment 2 (total 9 entries) and verify consistency proof 5 -> 9
            for i in range(5, 9):
                arch.append({"kind": "refresh", "idx": i})
            arch.seal(2)
            leaves_2 = tlog_exp.load_sealed_archive_entries(arch_dir)
            self.assertEqual(len(leaves_2), 9)
            tiles_2 = Path(td) / "tiles2"
            exp2 = tlog_exp.export_tlog_tiles(leaves_2, tiles_2)
            ver2 = cleanroom.verify_tlog_tiles_dir(tiles_2)
            self.assertTrue(ver2["ok"], ver2)
            root2 = bytes.fromhex(exp2["root_hash_hex"])

            cons_proof = tlog_exp.generate_consistency_proof(leaves_2, 5, 9)
            self.assertTrue(cleanroom.verify_consistency_proof(5, 9, root1, root2, cons_proof))
            self.assertFalse(cleanroom.verify_consistency_proof(5, 9, b"\x00" * 32, root2, cons_proof))

            # Negative tamper 1: single-byte flip in tile/0 hash tile
            htile = tiles_2 / "tile/0/000.p/9"
            orig_h = htile.read_bytes()
            bad_h = bytearray(orig_h)
            bad_h[0] ^= 0x01
            htile.write_bytes(bytes(bad_h))
            self.assertFalse(cleanroom.verify_tlog_tiles_dir(tiles_2)["ok"])
            htile.write_bytes(orig_h)

            # Negative tamper 2: single-byte flip in tile/entries data tile
            etile = tiles_2 / "tile/entries/000.p/9"
            orig_e = etile.read_bytes()
            bad_e = bytearray(orig_e)
            bad_e[-1] ^= 0x01
            etile.write_bytes(bytes(bad_e))
            self.assertFalse(cleanroom.verify_tlog_tiles_dir(tiles_2)["ok"])
            etile.write_bytes(orig_e)

            # Negative tamper 3: checkpoint tamper
            cp = tiles_2 / "checkpoint"
            orig_cp = cp.read_text(encoding="utf-8")
            cp.write_text(orig_cp.replace("\n9\n", "\n8\n"), encoding="utf-8")
            self.assertFalse(cleanroom.verify_tlog_tiles_dir(tiles_2)["ok"])
            cp.write_text(orig_cp, encoding="utf-8")

    def test_cli_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            snap_p = Path(td) / "snap.json"
            eat_p = Path(td) / "eat.json"
            snap_p.write_text(json.dumps(_sample_snapshot()), encoding="utf-8")
            self.assertEqual(eat_exp.main(["--snapshot", str(snap_p), "--out", str(eat_p), "--iat", "1798000000"]), 0)
            self.assertEqual(cleanroom.main(["verify-eat", "--eat", str(eat_p), "--now", "1798000100", "--expected-boot-id", BOOT_ID, "--expected-generation", "16"]), 0)

            arch_dir = Path(td) / "arch"
            arch = EvidenceArchive(arch_dir)
            arch.append({"kind": "admit", "ok": True})
            arch.seal(1)
            tiles_dir = Path(td) / "tiles"
            self.assertEqual(tlog_exp.main(["--archive-dir", str(arch_dir), "--out-dir", str(tiles_dir)]), 0)
            self.assertEqual(cleanroom.main(["verify-tiles", "--tiles-dir", str(tiles_dir)]), 0)


if __name__ == "__main__":
    unittest.main()
