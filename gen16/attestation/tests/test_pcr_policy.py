"""Piece 1: PCR set from policy, strict baseline, pre-approved candidates, gate integration."""
import json
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

import _harness as H

P = H.pcr_policy()
G = H.gate()
NOW = datetime(2026, 12, 15, 12, 0, tzinfo=timezone.utc)
GEN16_SEL = "sha256:0,1,2,3,4,5,6,7,8,9,11,14"


class PolicyParsing(unittest.TestCase):
    def test_gen16_policy_file(self):
        policy = P.parse_policy(H.gen16_policy_dict())
        self.assertEqual(policy.enforced_pcrs, (0, 1, 4, 7, 8, 9, 11))
        self.assertEqual(policy.selection, GEN16_SEL)
        self.assertTrue(policy.strict_baseline)
        self.assertTrue(policy.digest.startswith("sha256:"))

    def test_legacy_when_no_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            old = os.environ.get("ARDA_PCR_POLICY_PATH")
            os.environ["ARDA_PCR_POLICY_PATH"] = os.path.join(tmp, "absent.json")
            try:
                policy = P.load_pcr_policy()
            finally:
                if old is None:
                    os.environ.pop("ARDA_PCR_POLICY_PATH")
                else:
                    os.environ["ARDA_PCR_POLICY_PATH"] = old
        self.assertEqual(policy.selection, "sha256:0,1,7,11")
        self.assertFalse(policy.strict_baseline)

    def test_invalid_file_fails_closed(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
            json.dump({"schema_version": "arda.pcr_policy.v1", "enforced_pcrs": []}, handle)
        try:
            with self.assertRaises(P.PcrPolicyError):
                P.load_pcr_policy(handle.name)
        finally:
            os.unlink(handle.name)

    def test_rejects_overlap_bad_index_and_candidate_outside_enforced(self):
        for bad in (
            {"enforced_pcrs": [0, 4], "advisory_pcrs": [4]},
            {"enforced_pcrs": [0, 24]},
            {"enforced_pcrs": [0], "pre_approved": [{"candidate_id": "c", "not_after": "2027-01-01T00:00:00Z", "pcrs": {"8": "a" * 64}}]},
            {"enforced_pcrs": [0], "pre_approved": [{"candidate_id": "c", "pcrs": {"0": "a" * 64}}]},
            {"enforced_pcrs": [0], "pre_approved": [{"candidate_id": "c", "not_after": "2027-01-01T00:00:00Z", "pcrs": {"0": "xyz"}}]},
        ):
            with self.assertRaises(P.PcrPolicyError, msg=bad):
                P.parse_policy({"schema_version": "arda.pcr_policy.v1", **bad})


class Evaluation(unittest.TestCase):
    def setUp(self):
        self.policy = P.parse_policy(H.gen16_policy_dict())
        self.baseline = {"pcrs": dict(H.GEN16_PCRS)}

    def test_match(self):
        result = P.evaluate_pcrs(self.policy, H.GEN16_PCRS, self.baseline, now=NOW)
        self.assertEqual(result["failures"], [])
        self.assertEqual(result["matched"], "baseline")

    def test_pcr4_8_9_change_fails(self):
        for index in ("4", "8", "9"):
            pcrs = dict(H.GEN16_PCRS, **{index: H.hexval("new-kernel")})
            result = P.evaluate_pcrs(self.policy, pcrs, self.baseline, now=NOW)
            self.assertIn("local_evidence_pcr_mismatch", result["failures"], index)
            self.assertIn(index, result["mismatches"])

    def test_advisory_change_does_not_fail(self):
        pcrs = dict(H.GEN16_PCRS, **{"14": H.hexval("mok")})
        result = P.evaluate_pcrs(self.policy, pcrs, self.baseline, now=NOW)
        self.assertEqual(result["failures"], [])
        self.assertIn("14", result["advisory_mismatches"])

    def test_strict_baseline_missing_enforced_value_fails(self):
        baseline = {"pcrs": {k: v for k, v in H.GEN16_PCRS.items() if k != "8"}}
        result = P.evaluate_pcrs(self.policy, H.GEN16_PCRS, baseline, now=NOW)
        self.assertIn("local_evidence_pcr_baseline_incomplete", result["failures"])
        result = P.evaluate_pcrs(self.policy, H.GEN16_PCRS, None, now=NOW)
        self.assertIn("local_evidence_pcr_baseline_missing", result["failures"])

    def test_legacy_lenient_baseline_unchanged(self):
        legacy = P.legacy_policy()
        baseline = {"pcrs": {"0": H.GEN16_PCRS["0"]}}
        self.assertEqual(P.evaluate_pcrs(legacy, H.GEN16_PCRS, baseline, now=NOW)["failures"], [])

    def test_missing_and_zero_pcr(self):
        pcrs = {k: v for k, v in H.GEN16_PCRS.items() if k != "9"}
        pcrs["11"] = "0" * 64
        result = P.evaluate_pcrs(self.policy, pcrs, self.baseline, now=NOW)
        self.assertIn("local_evidence_pcr_missing", result["failures"])
        self.assertIn("local_evidence_pcr11_zero", result["failures"])

    def _with_candidate(self, not_after, pcrs):
        raw = P.add_candidate(H.gen16_policy_dict(), {
            "candidate_id": "kernel-6.12.99", "reason": "test", "approved_by": "byron",
            "not_after": not_after, "pcrs": pcrs}, now=NOW)
        return P.parse_policy(raw)

    def test_pre_approved_candidate(self):
        new = {"4": H.hexval("k4"), "8": H.hexval("k8"), "9": H.hexval("k9")}
        policy = self._with_candidate((NOW + timedelta(days=7)).isoformat(), new)
        result = P.evaluate_pcrs(policy, dict(H.GEN16_PCRS, **new), self.baseline, now=NOW)
        self.assertEqual(result["failures"], [])
        self.assertEqual(result["matched"], "pre_approved:kernel-6.12.99")
        # a partial match (only PCR 4 as predicted) is rejected
        partial = dict(H.GEN16_PCRS, **{"4": new["4"], "8": H.hexval("other")})
        self.assertIn("local_evidence_pcr_mismatch", P.evaluate_pcrs(policy, partial, self.baseline, now=NOW)["failures"])
        # after expiry the candidate no longer applies
        later = NOW + timedelta(days=8)
        result = P.evaluate_pcrs(policy, dict(H.GEN16_PCRS, **new), self.baseline, now=later)
        self.assertIn("local_evidence_pcr_mismatch", result["failures"])
        self.assertEqual(result["expired_candidates"], ["kernel-6.12.99"])
        self.assertEqual(P.prune_expired(policy.raw, now=later)["pre_approved"], [])

    def test_candidate_window_capped(self):
        with self.assertRaises(P.PcrPolicyError):
            self._with_candidate((NOW + timedelta(days=45)).isoformat(), {"4": H.hexval("k4")})

    def test_checkquote_text(self):
        text = P.checkquote_pcr_text(self.policy, H.GEN16_PCRS)
        self.assertTrue(text.startswith("sha256:\n   0: 0x"))
        self.assertIn("  11: 0x", text)
        self.assertIn("   9: 0x", text)


class GateIntegration(unittest.TestCase):
    def setUp(self):
        self.gate = G.Phase4AttestationGate()
        self.policy = P.parse_policy(H.gen16_policy_dict())

    def run_local(self, ev, baseline, policy=None):
        return self.gate._evaluate_local_evidence(ev, baseline, policy=policy or self.policy, now=NOW)

    def test_gen16_evidence_passes_with_full_baseline(self):
        summary, failures = self.run_local(H.evidence(GEN16_SEL, H.GEN16_PCRS), {"pcrs": H.GEN16_PCRS})
        self.assertEqual(failures, [])
        self.assertEqual(summary["enforced_pcrs"], ["0", "1", "4", "7", "8", "9", "11"])
        self.assertEqual(summary["pcr_evaluation"]["matched"], "baseline")

    def test_old_selection_rejected_under_gen16_policy(self):
        _, failures = self.run_local(H.evidence("sha256:0,1,7,11", H.GEN16_PCRS), {"pcrs": H.GEN16_PCRS})
        self.assertIn("local_evidence_pcr_selection", failures)

    def test_pcr8_drift_fails_gate(self):
        pcrs = dict(H.GEN16_PCRS, **{"8": H.hexval("grub-cmdline-edit")})
        _, failures = self.run_local(H.evidence(GEN16_SEL, pcrs), {"pcrs": H.GEN16_PCRS})
        self.assertIn("local_evidence_pcr_mismatch", failures)

    def test_legacy_policy_matches_gen15_behaviour(self):
        legacy_pcrs = {k: H.GEN16_PCRS[k] for k in ("0", "1", "7", "11")}
        _, failures = self.run_local(H.evidence("sha256:0,1,7,11", legacy_pcrs), {"pcrs": legacy_pcrs}, P.legacy_policy())
        self.assertEqual(failures, [])

    def test_evaluate_reports_invalid_policy(self):
        report = self.gate.evaluate(
            {"manifest_id": "m"}, {"payload": {"timestamp": NOW.isoformat(), "boot_context": {}}},
            local_evidence=H.evidence(GEN16_SEL, H.GEN16_PCRS), pcr_baseline={"pcrs": H.GEN16_PCRS},
            now=NOW, pcr_policy={"schema_version": "bogus"})
        self.assertIn("pcr_policy_invalid", report["failures"])
        self.assertFalse(report["ok"])

    def test_evaluate_inline_policy_ok(self):
        report = self.gate.evaluate(
            {"manifest_id": "m"}, {"payload": {"timestamp": NOW.isoformat(), "boot_context": {}}},
            local_evidence=H.evidence(GEN16_SEL, H.GEN16_PCRS), pcr_baseline={"pcrs": H.GEN16_PCRS},
            now=NOW, pcr_policy=H.gen16_policy_dict())
        self.assertEqual(report["failures"], [], report["failures"])
        self.assertEqual(report["pcr_policy"]["policy_id"], "gen16-pcr-0-1-4-7-8-9-11")


if __name__ == "__main__":
    unittest.main()
