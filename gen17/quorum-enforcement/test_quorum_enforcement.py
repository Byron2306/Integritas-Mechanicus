"""Offline unit tests for ARDA gen17 Mandatory Production Quorum Enforcement."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import foedus_quorum_gate as fgate  # noqa: E402
import prove_mandatory_enforcement as proof  # noqa: E402
import quorum_enforcement as qe  # noqa: E402
import quorum_shadow as qs  # noqa: E402


class TestConfigValidation(unittest.TestCase):
    def test_repo_enforcement_json_is_valid(self):
        cfg, err, details = qe.load_enforcement_config(HERE / "enforcement.json")
        self.assertIsNone(err, details)
        self.assertIsNotNone(cfg)
        self.assertEqual(cfg["mode"], "mandatory")
        self.assertTrue(cfg["fail_closed"])
        self.assertEqual(cfg["max_vote_age_s"], 900)
        self.assertEqual(cfg["min_approvals"], 2)
        self.assertEqual(cfg["min_distinct_domains"], 2)

    def test_mandatory_requires_fail_closed_true(self):
        cfg = json.loads((HERE / "enforcement.json").read_text(encoding="utf-8"))
        cfg["fail_closed"] = False
        errs = qe.validate_enforcement_config(cfg)
        self.assertIn("mandatory_requires_fail_closed_true", errs)

    def test_unknown_mode_rejected(self):
        cfg = json.loads((HERE / "enforcement.json").read_text(encoding="utf-8"))
        cfg["mode"] = "permissive"
        errs = qe.validate_enforcement_config(cfg)
        self.assertIn("invalid_mode", errs)

    def test_missing_config_fails_closed_in_foedus_gate(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            gate = qe.evaluate_foedus_refresh_gate(
                config_path=p / "enforcement.json",
                policy_dir=p,
                state_dir=p,
                boot_id_path=p / "boot_id",
            )
            self.assertFalse(gate["allowed"])
            self.assertEqual(gate["decision"], "refuse")
            self.assertEqual(gate["reason"], "config_missing")


class TestProofHarness(unittest.TestCase):
    def test_all_ten_scenarios_pass_and_are_deterministic(self):
        r1 = proof.run_all_scenarios()
        r2 = proof.run_all_scenarios()
        self.assertTrue(r1["all_pass"], json.dumps(r1, indent=2))
        self.assertEqual(r1["total_scenarios"], 10)
        self.assertEqual(r1["passed_scenarios"], 10)
        self.assertEqual(r1["proof_sha256"], r2["proof_sha256"])
        self.assertEqual(r1["spend"], {"cloudflare_hss_leaves": 0, "rekor_entries": 0})

    def test_vote_age_exceeded_without_ttl_expiry(self):
        keys, pol, psha, rnd, req = proof._make_fixture()
        votes = [
            proof._sign_vote(keys, pol, rnd, req, "acer:debian-1", "approve"),
            proof._sign_vote(keys, pol, rnd, req, "hf:Byron230686.arda-pq-policy-witness", "approve"),
        ]
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pdir, sdir, bpath = root / "p", root / "s", root / "boot_id"
            pdir.mkdir(); sdir.mkdir()
            bpath.write_text(proof.LIVE_BOOT_ID + "\n", encoding="utf-8")
            proof._write_json(pdir / "policy-routine.json", pol)
            (pdir / "policy-routine.sha256").write_text(psha + "\n", encoding="utf-8")
            proof._write_json(pdir / "enforcement.json", proof._make_config(pol, psha, max_vote_age_s=30))
            proof._write_json(sdir / "latest-request.json", req)
            proof._write_json(sdir / "latest-votes.json", {"boot_id": proof.LIVE_BOOT_ID, "votes": votes})
            rep = proof._base_grade_report()
            sh = qs.attach_quorum_shadow(
                rep, policy_dir=pdir, state_dir=sdir, boot_id_path=bpath,
                now=proof.FIXED_NOW + timedelta(seconds=120),
            )
            self.assertFalse(rep["ok"])
            self.assertTrue(sh["altered_verdict"])
            self.assertEqual(sh["enforcement_reason"], "stale")
            self.assertIn("quorum:stale", rep["failures"])

    def test_foedus_gate_cli_exit_codes(self):
        keys, pol, psha, rnd, req = proof._make_fixture()
        votes = [
            proof._sign_vote(keys, pol, rnd, req, "acer:debian-1", "approve"),
            proof._sign_vote(keys, pol, rnd, req, "hf:Byron230686.arda-pq-policy-witness", "approve"),
        ]
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pdir, sdir, bpath = root / "p", root / "s", root / "boot_id"
            pdir.mkdir(); sdir.mkdir()
            bpath.write_text(proof.LIVE_BOOT_ID + "\n", encoding="utf-8")
            proof._write_json(pdir / "policy-routine.json", pol)
            (pdir / "policy-routine.sha256").write_text(psha + "\n", encoding="utf-8")
            proof._write_json(pdir / "enforcement.json", proof._make_config(pol, psha))
            # Missing state -> CLI exits 1
            rc_missing = fgate.main([
                "--config", str(pdir / "enforcement.json"),
                "--policy-dir", str(pdir),
                "--state-dir", str(sdir),
                "--boot-id-path", str(bpath),
            ])
            self.assertEqual(rc_missing, 1)
            # Shadow mode -> CLI exits 0 even when state missing
            proof._write_json(pdir / "enforcement.json", proof._make_config(pol, psha, mode="shadow"))
            rc_shadow = fgate.main([
                "--config", str(pdir / "enforcement.json"),
                "--policy-dir", str(pdir),
                "--state-dir", str(sdir),
                "--boot-id-path", str(bpath),
            ])
            self.assertEqual(rc_shadow, 0)

    def test_legacy_shadow_mode_without_enforcement_json(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pdir, sdir = root / "p", root / "s"
            pdir.mkdir(); sdir.mkdir()
            proof._write_json(pdir / "shadow-mode.json", {"mode": "live", "tier": "routine", "never_alters_verdict": True})
            rep = proof._base_grade_report()
            sh = qs.attach_quorum_shadow(rep, policy_dir=pdir, state_dir=sdir)
            self.assertTrue(rep["ok"])
            self.assertFalse(sh["altered_verdict"])

    def test_installer_syntax_and_dry_run(self):
        installer = HERE / "q-50-install-mandatory-quorum.sh"
        r_syn = subprocess.run(["bash", "-n", str(installer)], capture_output=True, text=True, timeout=10)
        self.assertEqual(r_syn.returncode, 0, r_syn.stderr)
        r_dry = subprocess.run(["bash", str(installer), "--dry-run"], capture_output=True, text=True, timeout=10)
        self.assertEqual(r_dry.returncode, 0, r_dry.stderr)
        self.assertIn("DRY-RUN complete", r_dry.stdout)


if __name__ == "__main__":
    unittest.main()
