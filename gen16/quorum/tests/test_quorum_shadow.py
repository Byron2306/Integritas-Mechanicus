import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import quorum_shadow as qs
import verdict_quorum as vq

POLICIES_DIR = Path(__file__).resolve().parents[1] / "policies"


class TestQuorumShadow(unittest.TestCase):
    def test_pinned_policies_match_sha256_files(self):
        for tier in ("routine", "admission"):
            pol = json.loads((POLICIES_DIR / f"quorum-policy-{tier}.json").read_text())
            want = (POLICIES_DIR / f"quorum-policy-{tier}.sha256").read_text().strip()
            self.assertIsNone(vq.validate_policy(pol))
            self.assertEqual(vq.policy_sha256(pol), want)

    def test_shadow_disabled_when_config_missing(self):
        with tempfile.TemporaryDirectory() as d:
            report = {"ok": True, "failures": []}
            qs.attach_quorum_shadow(report, policy_dir=Path(d), state_dir=Path(d))
            self.assertEqual(report["quorum_shadow"]["mode"], "disabled")
            self.assertTrue(report["ok"])
            self.assertEqual(report["failures"], [])

    def test_shadow_awaiting_votes_never_alters_verdict(self):
        with tempfile.TemporaryDirectory() as d:
            pdir = Path(d) / "etc"
            sdir = Path(d) / "var"
            pdir.mkdir(); sdir.mkdir()
            pol_txt = (POLICIES_DIR / "quorum-policy-routine.json").read_text()
            sha_txt = (POLICIES_DIR / "quorum-policy-routine.sha256").read_text()
            (pdir / "policy-routine.json").write_text(pol_txt)
            (pdir / "policy-routine.sha256").write_text(sha_txt)
            (pdir / "shadow-mode.json").write_text(json.dumps({"mode": "shadow", "tier": "routine", "never_alters_verdict": True}))
            report = {"ok": True, "failures": []}
            qs.attach_quorum_shadow(report, policy_dir=pdir, state_dir=sdir, now=datetime(2026, 12, 20, tzinfo=timezone.utc))
            sh = report["quorum_shadow"]
            self.assertEqual(sh["status"], "awaiting_votes")
            self.assertTrue(sh["policy_pin_verified"])
            self.assertFalse(sh["altered_verdict"])
            self.assertTrue(report["ok"])
            self.assertEqual(report["failures"], [])
            self.assertTrue((sdir / "latest.json").is_file())

    def test_shadow_pin_mismatch_never_alters_verdict(self):
        with tempfile.TemporaryDirectory() as d:
            pdir = Path(d)
            (pdir / "policy-routine.json").write_text((POLICIES_DIR / "quorum-policy-routine.json").read_text())
            (pdir / "policy-routine.sha256").write_text("0" * 64 + "\n")
            (pdir / "shadow-mode.json").write_text(json.dumps({"mode": "shadow", "tier": "routine"}))
            report = {"ok": True, "failures": []}
            qs.attach_quorum_shadow(report, policy_dir=pdir, state_dir=pdir)
            self.assertEqual(report["quorum_shadow"]["status"], "policy_pin_mismatch")
            self.assertFalse(report["quorum_shadow"]["policy_pin_verified"])
            self.assertTrue(report["ok"])
            self.assertEqual(report["failures"], [])


if __name__ == "__main__":
    unittest.main()
