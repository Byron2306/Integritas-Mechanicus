#!/usr/bin/env python3
"""Comprehensive test suite for AETERNITAS Requalification R1 (verify_soak_r1.py).

Covers all 6 original synthetic experiments (with side-by-side assertions against the legacy
verify_soak_legacy_ref.py verifier) plus 8 targeted negative/runtime tests.
"""
from __future__ import annotations

import datetime as dt
import json
import tempfile
import unittest
from pathlib import Path

import verify_soak_legacy_ref as legacy
import verify_soak_r1 as r1


def make_record(
    ts: dt.datetime,
    *,
    seq: int = 0,
    prev_hash: str | None = None,
    boot_id: str = "82ca22e1-f55d-47fd-9453-5b3adf60b1c6",
    green: bool = True,
    grade_ok: bool = True,
    hw_rooted: bool = True,
    failures: list[str] | None = None,
    hw_passed: int = 12,
    hw_total: int = 12,
    sw_passed: int = 18,
    sw_total: int = 18,
    generation: int = 17,
    manifest_id: str = "measured-6524e9b6e6264525a57af8a4636cdda9",
    quorum_outcome: str = "green",
    quorum_mode: str = "live",
    policy_sha256: str = "8daeb859375a105b36423ab4b152c03a84fa54ece65ab14239445c19b54ddeff",
    enforcement_mode: str = "mandatory",
    rejects: list[str] | None = None,
) -> dict:
    rec = {
        "schema": r1.LEDGER_SCHEMA,
        "recorded_at": r1.iso_utc(ts),
        "source": "synthetic_r1_test",
        "hostname": "debian",
        "boot_id": boot_id,
        "boot_time": "2026-12-20T05:00:00Z",
        "grade": {
            "rc": 0 if grade_ok else 1,
            "ok": grade_ok,
            "hardware_rooted_os_grade": hw_rooted,
            "failures": list(failures or []),
            "active_generation": generation,
            "active_manifest_id": manifest_id,
            "hardware_checks": {"passed": hw_passed, "total": hw_total},
            "software_checks": {"passed": sw_passed, "total": sw_total},
        },
        "quorum": {
            "source": "quorum-shadow/latest.json",
            "round_id": f"r{generation}-{seq:06d}",
            "outcome": quorum_outcome,
            "status": quorum_outcome,
            "mode": quorum_mode,
            "tier": "routine",
            "k": 2,
            "policy_sha256": policy_sha256,
            "enforcement_mode": enforcement_mode,
            "approvals": ["acer:debian-1", "hf:Byron230686.arda-pq-policy-witness"] if quorum_outcome == "green" else ["acer:debian-1"],
            "rejects": list(rejects or []),
            "witness_votes": {"acer:debian-1": "approve", "hf:Byron230686.arda-pq-policy-witness": "approve"},
        },
        "transparency": {
            "status": "anchored",
            "verified": True,
            "rekor_log_index": 323164322,
            "commitment_sha256": "3643f6b0fcab7fbc8d36ce8ff711b8762b70db354d070f6728a23e8f55951a66",
        },
        "green": green,
        "verdict_age_seconds": 30.0,
        "seq": seq,
        "prev_record_sha256": prev_hash,
    }
    fp_src = {k: rec[k] for k in ("boot_id", "grade", "quorum", "transparency")}
    fp = r1.sha256_hex(r1.canonical(fp_src))
    rec["fingerprint"] = fp
    rec["dedup_key"] = r1.sha256_hex(r1.canonical([boot_id, rec["quorum"]["round_id"], fp]))
    return rec


def write_chained_ledger(path: Path, specs: list[tuple[dt.datetime, dict]]) -> list[dict]:
    recs: list[dict] = []
    prev_hash: str | None = None
    with path.open("w", encoding="utf-8") as f:
        for i, (ts, kw) in enumerate(specs):
            rec = make_record(ts, seq=i, prev_hash=prev_hash, **kw)
            prev_hash = r1.sha256_hex(r1.canonical(rec))
            recs.append(rec)
            f.write(json.dumps(rec, sort_keys=True, separators=(",", ":")) + "\n")
    return recs


def passing_runtime_checks() -> tuple[dict, dict, dict]:
    return (
        {"status": "PASS", "ok": True, "rekor_anchored_boots": 3, "reasons": []},
        {"status": "PASS", "ok": True, "checked_units": 10, "reasons": []},
        {"status": "PASS", "ok": True, "free_rows": 243, "max_entries": 256, "reasons": []},
    )


class TestVerifySoakR1(unittest.TestCase):
    def setUp(self) -> None:
        self.td = tempfile.TemporaryDirectory()
        self.tmp = Path(self.td.name)
        self.t0 = dt.datetime(2026, 12, 20, 6, 0, 0, tzinfo=dt.timezone.utc)

    def tearDown(self) -> None:
        self.td.cleanup()

    def _eval(self, ledger: Path, **kw) -> dict:
        mb, sv, bp = passing_runtime_checks()
        defaults = dict(
            ledger_path=ledger,
            min_soak_hours=72.0,
            max_gap_seconds=1800,
            policy_accepted=True,
            policy_accepted_by="Byron Bunt",
            policy_accepted_at="2026-12-21T07:03:00Z",
            multi_boot=mb,
            services=sv,
            bpf_capacity=bp,
            require_runtime_checks=True,
        )
        defaults.update(kw)
        return r1.evaluate_r1(**defaults)

    # --- Original 6 synthetic experiments (side-by-side legacy vs R1) ---

    def test_01_completely_green_7d_passes_both(self) -> None:
        # 169 hours at 20-min cadence (508 records)
        specs = [(self.t0 + dt.timedelta(minutes=20 * i), {}) for i in range(508)]
        p = self.tmp / "exp1_green_7d.jsonl"
        write_chained_ledger(p, specs)

        leg = legacy.verify_ledger(p, min_soak_hours=168.0)
        self.assertTrue(leg["ok"])
        self.assertTrue(leg["target_7d_met"])

        rep = self._eval(p, min_soak_hours=168.0, deployment_boundary=r1.iso_utc(self.t0))
        self.assertTrue(rep["rollout_eligible"], rep["blocking_reasons"])
        self.assertEqual(rep["ledger"]["historical_drift_count"], 0)

    def test_02_four_transitions_then_72h_recovery(self) -> None:
        # Replicate Sunday 08:34/08:54 + AETERNITAS 15:59 + 17:18/17:48:56 + 73h clean recovery
        specs: list[tuple[dt.datetime, dict]] = []
        # 06:00..06:30 UTC green
        for m in (0, 10, 20):
            specs.append((self.t0 + dt.timedelta(minutes=m), {}))
        # Transition 1: degraded at 06:34 UTC (08:34 SAST)
        specs.append((dt.datetime(2026, 12, 20, 6, 34, 0, tzinfo=dt.timezone.utc), {"green": False, "grade_ok": False, "failures": ["degraded_probe"]}))
        # Transition 2: recovered at 06:54 UTC (08:54 SAST)
        specs.append((dt.datetime(2026, 12, 20, 6, 54, 0, tzinfo=dt.timezone.utc), {}))
        # AETERNITAS deploy at 13:59:15 UTC (15:59:15 SAST)
        dep_utc = dt.datetime(2026, 12, 20, 13, 59, 15, tzinfo=dt.timezone.utc)
        specs.append((dep_utc + dt.timedelta(minutes=10), {}))
        # Transition 3: INCIDENTIA I insufficient quorum at 15:18 UTC (17:18 SAST)
        specs.append((dt.datetime(2026, 12, 20, 15, 18, 0, tzinfo=dt.timezone.utc), {"green": False, "quorum_outcome": "insufficient_quorum"}))
        # Transition 4: recovered at 15:48:56 UTC (17:48:56 SAST) -> start of clean 73h epoch
        recov_utc = dt.datetime(2026, 12, 20, 15, 48, 56, tzinfo=dt.timezone.utc)
        for i in range(440):  # 440 * 10 min = 73.17h
            specs.append((recov_utc + dt.timedelta(minutes=10 * i), {}))

        p = self.tmp / "exp2_four_transitions.jsonl"
        write_chained_ledger(p, specs)

        # Legacy FAILS permanently with unexpected_drift:4
        leg = legacy.verify_ledger(p, min_soak_hours=72.0)
        self.assertFalse(leg["ok"])
        self.assertIn("unexpected_drift:4", leg["reasons"])

        # R1 preserves all 4 historical transitions and PASSES the clean post-remediation epoch
        rep = self._eval(
            p,
            deployment_boundary=r1.iso_utc(dep_utc),
            epoch_start=r1.iso_utc(recov_utc),
            min_soak_hours=72.0,
            pinned_generation=17,
            pinned_manifest_id="measured-6524e9b6e6264525a57af8a4636cdda9",
            pinned_quorum_mode="live",
            pinned_enforcement_mode="mandatory",
        )
        self.assertTrue(rep["rollout_eligible"], rep["blocking_reasons"])
        self.assertEqual(rep["ledger"]["historical_drift_count"], 4)
        self.assertEqual(rep["ledger"]["epoch_drift_count"], 0)
        self.assertGreaterEqual(rep["ledger"]["epoch_observed_hours"], 72.0)

    def test_03_quorum_mode_change_alone_legacy_passes_r1_catches(self) -> None:
        specs = []
        for i in range(450):
            mode = "shadow" if i < 200 else "live"
            specs.append((self.t0 + dt.timedelta(minutes=10 * i), {"quorum_mode": mode}))
        p = self.tmp / "exp3_quorum_mode_change.jsonl"
        write_chained_ledger(p, specs)

        # Legacy loophole: passes!
        leg = legacy.verify_ledger(p, min_soak_hours=72.0)
        self.assertTrue(leg["ok"])

        # R1 closes loophole: FAILS!
        rep = self._eval(p, min_soak_hours=72.0)
        self.assertFalse(rep["rollout_eligible"])
        self.assertIn("unpinned_config_drift:quorum_mode", rep["ledger"]["epoch_reasons"])

    def test_04_generation_change_alone_legacy_passes_r1_catches(self) -> None:
        specs = []
        for i in range(450):
            gen = 16 if i < 200 else 17
            specs.append((self.t0 + dt.timedelta(minutes=10 * i), {"generation": gen}))
        p = self.tmp / "exp4_generation_change.jsonl"
        write_chained_ledger(p, specs)

        # Legacy loophole: passes!
        leg = legacy.verify_ledger(p, min_soak_hours=72.0)
        self.assertTrue(leg["ok"])

        # R1 closes loophole: FAILS!
        rep = self._eval(p, min_soak_hours=72.0)
        self.assertFalse(rep["rollout_eligible"])
        self.assertIn("unpinned_config_drift:active_generation", rep["ledger"]["epoch_reasons"])

    def test_05_manifest_identity_change_fails_both(self) -> None:
        specs = []
        for i in range(450):
            mid = "measured-aaa" if i < 200 else "measured-bbb"
            specs.append((self.t0 + dt.timedelta(minutes=10 * i), {"manifest_id": mid}))
        p = self.tmp / "exp5_manifest_change.jsonl"
        write_chained_ledger(p, specs)

        leg = legacy.verify_ledger(p, min_soak_hours=72.0)
        self.assertFalse(leg["ok"])

        rep = self._eval(p, min_soak_hours=72.0)
        self.assertFalse(rep["rollout_eligible"])
        self.assertIn("unpinned_config_drift:active_manifest_id", rep["ledger"]["epoch_reasons"])

    def test_06_two_observations_7d_apart_legacy_passes_r1_catches(self) -> None:
        specs = [
            (self.t0, {}),
            (self.t0 + dt.timedelta(days=7), {}),
        ]
        p = self.tmp / "exp6_two_obs_7d.jsonl"
        write_chained_ledger(p, specs)

        # Legacy loophole: passes!
        leg = legacy.verify_ledger(p, min_soak_hours=168.0)
        self.assertTrue(leg["ok"])
        self.assertTrue(leg["target_7d_met"])

        # R1 closes loophole: FAILS on both max_gap_exceeded and insufficient_observations!
        rep = self._eval(p, min_soak_hours=168.0)
        self.assertFalse(rep["rollout_eligible"])
        reasons = rep["ledger"]["epoch_reasons"]
        self.assertTrue(any(x.startswith("max_gap_exceeded:") for x in reasons), reasons)
        self.assertTrue(any(x.startswith("insufficient_observations:") for x in reasons), reasons)

    # --- Additional Negative & Runtime Tests ---

    def test_07_post_epoch_degradation_fails(self) -> None:
        specs = [(self.t0 + dt.timedelta(minutes=10 * i), {}) for i in range(440)]
        specs[300] = (specs[300][0], {"green": False, "quorum_outcome": "insufficient_quorum"})
        p = self.tmp / "neg_post_epoch_degrade.jsonl"
        write_chained_ledger(p, specs)

        rep = self._eval(p, min_soak_hours=72.0)
        self.assertFalse(rep["rollout_eligible"])
        self.assertGreater(rep["ledger"]["epoch_non_green_count"], 0)
        self.assertGreater(rep["ledger"]["epoch_drift_count"], 0)

    def test_08_missing_policy_acceptance_fails(self) -> None:
        specs = [(self.t0 + dt.timedelta(minutes=10 * i), {}) for i in range(440)]
        p = self.tmp / "neg_no_policy_accept.jsonl"
        write_chained_ledger(p, specs)

        rep = self._eval(p, min_soak_hours=72.0, policy_accepted=False)
        self.assertTrue(rep["epoch_technical_ok"])
        self.assertFalse(rep["rollout_eligible"])
        self.assertIn("policy_not_explicitly_accepted", rep["blocking_reasons"])

    def test_09_broken_hash_chain_fails(self) -> None:
        specs = [(self.t0 + dt.timedelta(minutes=10 * i), {}) for i in range(440)]
        p = self.tmp / "neg_broken_chain.jsonl"
        write_chained_ledger(p, specs)
        lines = p.read_text(encoding="utf-8").splitlines()
        tampered = json.loads(lines[5])
        tampered["prev_record_sha256"] = "0" * 64
        lines[5] = json.dumps(tampered, sort_keys=True, separators=(",", ":"))
        p.write_text("\n".join(lines) + "\n", encoding="utf-8")

        rep = self._eval(p, min_soak_hours=72.0)
        self.assertFalse(rep["rollout_eligible"])
        self.assertFalse(rep["ledger"]["hash_chain_ok"])
        self.assertIn("broken_hash_chain", rep["ledger"]["chain_reasons"])

    def test_10_hardware_grade_failure_fails(self) -> None:
        specs = [(self.t0 + dt.timedelta(minutes=10 * i), {}) for i in range(440)]
        specs[100] = (specs[100][0], {"hw_rooted": False, "hw_passed": 11, "hw_total": 12})
        p = self.tmp / "neg_hw_grade.jsonl"
        write_chained_ledger(p, specs)

        rep = self._eval(p, min_soak_hours=72.0)
        self.assertFalse(rep["rollout_eligible"])
        self.assertGreater(rep["ledger"]["epoch_non_green_count"], 0)

    def test_11_max_gap_violation_fails(self) -> None:
        specs = []
        t = self.t0
        for i in range(440):
            specs.append((t, {}))
            # Inject a single 45-minute gap at step 50 (> 30 min max_gap_seconds)
            t += dt.timedelta(minutes=45 if i == 50 else 10)
        p = self.tmp / "neg_max_gap.jsonl"
        write_chained_ledger(p, specs)

        rep = self._eval(p, min_soak_hours=72.0, max_gap_seconds=1800)
        self.assertFalse(rep["rollout_eligible"])
        self.assertEqual(rep["ledger"]["gap_violations_count"], 1)
        self.assertEqual(rep["ledger"]["max_observed_gap_seconds"], 2700)

    def test_12_epoch_before_deployment_boundary_fails(self) -> None:
        specs = [(self.t0 + dt.timedelta(minutes=10 * i), {}) for i in range(440)]
        p = self.tmp / "neg_epoch_before_dep.jsonl"
        write_chained_ledger(p, specs)

        rep = self._eval(
            p,
            deployment_boundary=r1.iso_utc(self.t0 + dt.timedelta(hours=2)),
            epoch_start=r1.iso_utc(self.t0),
        )
        self.assertFalse(rep["rollout_eligible"])
        self.assertIn("epoch_start_before_deployment_boundary", rep["ledger"]["epoch_reasons"])

    def test_13_missing_runtime_checks_report_unknown_and_fail(self) -> None:
        specs = [(self.t0 + dt.timedelta(minutes=10 * i), {}) for i in range(440)]
        p = self.tmp / "neg_missing_runtime.jsonl"
        write_chained_ledger(p, specs)

        rep = r1.evaluate_r1(
            ledger_path=p,
            min_soak_hours=72.0,
            policy_accepted=True,
            policy_accepted_by="Byron Bunt",
            policy_accepted_at="2026-12-21T07:03:00Z",
            require_runtime_checks=True,
        )
        self.assertTrue(rep["epoch_technical_ok"])
        self.assertFalse(rep["rollout_eligible"])
        self.assertEqual(rep["multi_boot"]["status"], "UNKNOWN")
        self.assertEqual(rep["services"]["status"], "UNKNOWN")
        self.assertEqual(rep["bpf_capacity"]["status"], "UNKNOWN")

    def test_14_bpf_capacity_reconcile_receipt_and_bpftool_dump(self) -> None:
        rec_ok = self.tmp / "reconcile_ok.json"
        rec_ok.write_text(json.dumps({"free_rows": 243, "max_entries": 256, "resident_after": 13}), encoding="utf-8")
        res_ok = r1.verify_bpf_capacity(rec_ok, min_free_rows=64)
        self.assertTrue(res_ok["ok"])
        self.assertEqual(res_ok["status"], "PASS")

        rec_low = self.tmp / "reconcile_low.json"
        rec_low.write_text(json.dumps({"free_rows": 10, "max_entries": 256, "resident_after": 246}), encoding="utf-8")
        res_low = r1.verify_bpf_capacity(rec_low, min_free_rows=64)
        self.assertFalse(res_low["ok"])
        self.assertEqual(res_low["status"], "FAIL")

        dump_ok = self.tmp / "bpftool_dump.json"
        dump_ok.write_text(json.dumps([{"key": i} for i in range(13)]), encoding="utf-8")
        res_dump = r1.verify_bpf_capacity(dump_ok, min_free_rows=64)
        self.assertTrue(res_dump["ok"])
        self.assertEqual(res_dump["free_rows"], 243)


if __name__ == "__main__":
    unittest.main(verbosity=2)
