"""Comprehensive unit & negative tamper tests for Gen17 Qualification #5 (reproduction + soak)."""
from __future__ import annotations

import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PACK_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = PACK_DIR.parent.parent
FIXTURES_DIR = PACK_DIR / "fixtures"
sys.path.insert(0, str(PACK_DIR))
import verify_soak as vs  # noqa: E402
import reproduce as rp  # noqa: E402


def _make_record(recorded_at: str, boot_id: str, round_id: str, green: bool = True, failures=None, manifest_id="measured-6524e9b6e6264525a57af8a4636cdda9"):
    return {
        "schema": vs.LEDGER_SCHEMA,
        "recorded_at": recorded_at,
        "source": "unit_test",
        "hostname": "arda-test-host",
        "boot_id": boot_id,
        "boot_time": "2026-12-20T02:00:00Z",
        "grade": {
            "rc": 0 if green else 1,
            "ok": green,
            "hardware_rooted_os_grade": green,
            "failures": list(failures or []),
            "active_generation": 16,
            "active_manifest_id": manifest_id,
            "hardware_checks": {"passed": 12, "total": 12},
            "software_checks": {"passed": 18, "total": 18},
        },
        "verdict_age_seconds": 30.0,
        "quorum": {
            "source": "quorum-shadow/latest.json",
            "shadow_read_error": None,
            "round_id": round_id,
            "outcome": "green" if green else "insufficient",
            "status": "green" if green else "insufficient",
            "mode": "shadow",
            "tier": "routine",
            "k": 2,
            "policy_sha256": "8daeb859f0f9d4a65e6d99a0f7700cc98878f1d45283d827ef7e695c5043934a",
            "collected_at": recorded_at,
            "approvals": ["acer:debian-1", "hf:Byron230686.arda-pq-policy-witness"] if green else [],
            "rejects": [],
            "witness_votes": {},
        },
        "transparency": {
            "status": "unanchored_zero_spend",
            "verified": False,
            "rekor_log_index": None,
            "commitment_sha256": None,
            "receipt_read_error": None,
        },
        "green": green,
    }


class TestPositiveReproductionAndSoak(unittest.TestCase):
    def test_01_public_snapshot_fixture_passes_and_honestly_reports_under_72h(self):
        snap_path = FIXTURES_DIR / "operational_snapshot.json"
        snap = json.loads(snap_path.read_text(encoding="utf-8"))
        res = vs.verify_snapshot(snap, base_dir=FIXTURES_DIR, min_soak_hours=72.0, require_soak_target=False)
        self.assertTrue(res["overall_ok"])
        self.assertTrue(res["already_verified"]["ok"])
        self.assertTrue(res["already_verified"]["multi_boot_continuity_ok"])
        self.assertTrue(res["already_verified"]["service_stability_ok"])
        self.assertTrue(res["already_verified"]["ledger_integrity_ok"])
        self.assertEqual(res["multi_boot"]["rekor_anchored_boots"], 3)
        self.assertGreaterEqual(res["multi_boot"]["total_boots"], 5)
        self.assertEqual(res["sustained_soak_window"]["status"], "accumulating")
        self.assertFalse(res["sustained_soak_window"]["target_72h_met"])
        self.assertFalse(res["sustained_soak_window"]["target_7d_met"])

    def test_02_require_soak_target_72h_fails_honestly_on_6h_fixture(self):
        snap_path = FIXTURES_DIR / "operational_snapshot.json"
        snap = json.loads(snap_path.read_text(encoding="utf-8"))
        res = vs.verify_snapshot(snap, base_dir=FIXTURES_DIR, min_soak_hours=72.0, require_soak_target=True)
        self.assertFalse(res["overall_ok"])
        self.assertTrue(res["already_verified"]["ok"])
        self.assertFalse(res["sustained_soak_window"]["min_soak_target_met"])

    def test_03_append_soak_record_hash_chain_and_dedup(self):
        with tempfile.TemporaryDirectory() as td:
            lp = Path(td) / "soak.jsonl"
            r0 = _make_record("2026-12-20T00:00:00Z", "boot-1", "round-1")
            r1 = _make_record("2026-12-23T00:05:00Z", "boot-2", "round-2")
            st0, rec0 = vs.append_soak_record(lp, r0)
            st_dup, _ = vs.append_soak_record(lp, r0)
            st1, rec1 = vs.append_soak_record(lp, r1)
            self.assertEqual(st0, "appended")
            self.assertEqual(st_dup, "duplicate")
            self.assertEqual(st1, "appended")
            self.assertEqual(rec0["seq"], 0)
            self.assertIsNone(rec0["prev_record_sha256"])
            self.assertEqual(rec1["seq"], 1)
            self.assertEqual(rec1["prev_record_sha256"], vs.sha256_hex(vs.canonical(rec0)))

            ver = vs.verify_ledger(lp, min_soak_hours=72.0)
            self.assertTrue(ver["ok"])
            self.assertEqual(ver["records"], 2)
            self.assertTrue(ver["min_soak_target_met"])
            self.assertTrue(ver["target_72h_met"])
            self.assertFalse(ver["target_7d_met"])

    def test_04_end_to_end_reproduce_offline_deterministic_hash(self):
        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td) / "out"
            rc = rp.main(["--mode", "offline", "--out-dir", str(out_dir)])
            self.assertEqual(rc, 0)
            jpath = out_dir / "reproduction-report.json"
            mpath = out_dir / "reproduction-report.md"
            self.assertTrue(jpath.is_file())
            self.assertTrue(mpath.is_file())
            rep = json.loads(jpath.read_text(encoding="utf-8"))
            self.assertTrue(rep["overall_pass"])
            declared_sha = rep.pop("report_sha256")
            recomputed_sha = rp.sha256_bytes(rp.canonical(rep))
            self.assertEqual(declared_sha, recomputed_sha)
            md = mpath.read_text(encoding="utf-8")
            self.assertIn(declared_sha, md)
            self.assertIn("PASS", md)


class TestNegativeTamperCases(unittest.TestCase):
    def setUp(self):
        self.snap = json.loads((FIXTURES_DIR / "operational_snapshot.json").read_text(encoding="utf-8"))

    def test_05_broken_hash_chain_detected(self):
        with tempfile.TemporaryDirectory() as td:
            lp = Path(td) / "tampered.jsonl"
            lines = (FIXTURES_DIR / "soak_ledger_sample.jsonl").read_text(encoding="utf-8").splitlines()
            recs = [json.loads(x) for x in lines]
            recs[2]["prev_record_sha256"] = "0" * 64
            lp.write_text("\n".join(json.dumps(r, sort_keys=True) for r in recs) + "\n", encoding="utf-8")
            ver = vs.verify_ledger(lp)
            self.assertFalse(ver["ok"])
            self.assertFalse(ver["hash_chain_ok"])
            self.assertIn("broken_hash_chain", ver["reasons"])

    def test_06_non_contiguous_seq_detected(self):
        with tempfile.TemporaryDirectory() as td:
            lp = Path(td) / "seq_gap.jsonl"
            lines = (FIXTURES_DIR / "soak_ledger_sample.jsonl").read_text(encoding="utf-8").splitlines()
            recs = [json.loads(x) for x in lines]
            recs[1]["seq"] = 99
            lp.write_text("\n".join(json.dumps(r, sort_keys=True) for r in recs) + "\n", encoding="utf-8")
            ver = vs.verify_ledger(lp)
            self.assertFalse(ver["ok"])
            self.assertFalse(ver["seq_ok"])
            self.assertIn("non_contiguous_seq", ver["reasons"])

    def test_07_corrupt_jsonl_line_detected(self):
        with tempfile.TemporaryDirectory() as td:
            lp = Path(td) / "corrupt.jsonl"
            raw = (FIXTURES_DIR / "soak_ledger_sample.jsonl").read_text(encoding="utf-8")
            lp.write_text(raw + "{not valid json\n", encoding="utf-8")
            ver = vs.verify_ledger(lp)
            self.assertFalse(ver["ok"])
            self.assertEqual(ver["corrupt_lines"], 1)
            self.assertIn("corrupt_lines:1", ver["reasons"])

    def test_08_forged_timestamp_rollback_detected(self):
        with tempfile.TemporaryDirectory() as td:
            lp = Path(td) / "rollback.jsonl"
            vs.append_soak_record(lp, _make_record("2026-12-20T10:00:00Z", "boot-1", "r1"))
            vs.append_soak_record(lp, _make_record("2026-12-20T09:00:00Z", "boot-1", "r2"))
            ver = vs.verify_ledger(lp)
            self.assertFalse(ver["ok"])
            self.assertFalse(ver["timestamps_monotonic"])
            self.assertIn("timestamp_rollback", ver["reasons"])

    def test_09_service_restart_breach_detected(self):
        bad = copy.deepcopy(self.snap)
        bad["services"]["arda-ring0.service"]["n_restarts"] = 2
        res = vs.verify_services(bad["services"])
        self.assertFalse(res["ok"])
        self.assertTrue(any("service_restart_breach:arda-ring0.service" in r for r in res["reasons"]))

    def test_10_service_inactive_detected(self):
        bad = copy.deepcopy(self.snap)
        bad["services"]["arda-sophia.service"]["active_state"] = "failed"
        res = vs.verify_services(bad["services"])
        self.assertFalse(res["ok"])
        self.assertTrue(any("service_not_active:arda-sophia.service" in r for r in res["reasons"]))

    def test_11_timer_inactive_detected(self):
        bad = copy.deepcopy(self.snap)
        bad["services"]["arda-soak-recorder.timer"]["active_state"] = "inactive"
        res = vs.verify_services(bad["services"])
        self.assertFalse(res["ok"])
        self.assertTrue(any("timer_not_active:arda-soak-recorder.timer" in r for r in res["reasons"]))

    def test_12_insufficient_cold_boots_detected(self):
        bad_boots = copy.deepcopy(self.snap["boots"][:2])
        res = vs.verify_multi_boot(bad_boots)
        self.assertFalse(res["ok"])
        self.assertTrue(any("insufficient_rekor_boots" in r for r in res["reasons"]))
        self.assertTrue(any("insufficient_total_boots" in r for r in res["reasons"]))

    def test_13_pcr11_drift_across_boots_detected(self):
        bad_boots = copy.deepcopy(self.snap["boots"])
        bad_boots[1]["commitment"]["pcr11"] = "f" * 64
        bad_boots[1]["commitment_sha256"] = vs.sha256_hex(vs.canonical(bad_boots[1]["commitment"]))
        res = vs.verify_multi_boot(bad_boots)
        self.assertFalse(res["ok"])
        self.assertTrue(any("pcr11_drift" in r for r in res["reasons"]))

    def test_14_tampered_rekor_commitment_hash_detected(self):
        bad_boots = copy.deepcopy(self.snap["boots"])
        bad_boots[0]["commitment_sha256"] = "a" * 64
        res = vs.verify_multi_boot(bad_boots)
        self.assertFalse(res["ok"])
        self.assertTrue(any("commitment_sha256_mismatch" in r for r in res["reasons"]))

    def test_15_non_monotonic_rekor_log_index_detected(self):
        bad_boots = copy.deepcopy(self.snap["boots"])
        bad_boots[1]["rekor_log_index"] = bad_boots[0]["rekor_log_index"] - 10
        res = vs.verify_multi_boot(bad_boots)
        self.assertFalse(res["ok"])
        self.assertTrue(any("non_monotonic_rekor_log_index" in r for r in res["reasons"]))

    def test_16_quorum_drift_and_unrecovered_failure_detected(self):
        with tempfile.TemporaryDirectory() as td:
            lp = Path(td) / "drift.jsonl"
            vs.append_soak_record(lp, _make_record("2026-12-20T01:00:00Z", "boot-1", "r1", green=True))
            vs.append_soak_record(lp, _make_record("2026-12-20T01:10:00Z", "boot-1", "r2", green=False, failures=["quorum_stale"]))
            ver = vs.verify_ledger(lp)
            self.assertFalse(ver["ok"])
            self.assertFalse(ver["latest_green"])
            self.assertGreater(ver["drift_count"], 0)
            self.assertIn("latest_record_not_green", ver["reasons"])

    def test_17_cli_exit_code_nonzero_on_require_soak_target_unmet(self):
        proc = subprocess.run(
            [
                sys.executable,
                str(PACK_DIR / "verify_soak.py"),
                "--snapshot",
                str(FIXTURES_DIR / "operational_snapshot.json"),
                "--min-soak-hours",
                "72",
                "--require-soak-target",
            ],
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(proc.returncode, 1)
        out = json.loads(proc.stdout)
        self.assertFalse(out["overall_ok"])
        self.assertTrue(out["already_verified"]["ok"])


if __name__ == "__main__":
    unittest.main()
