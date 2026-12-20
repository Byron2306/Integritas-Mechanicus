"""Unit tests for q-40-soak-recorder.py (offline; uses temporary files only)."""
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
QUAL = os.path.dirname(HERE)
REC = os.path.join(QUAL, "q-40-soak-recorder.py")
spec = importlib.util.spec_from_file_location("q40", REC)
q40 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(q40)

BOOT = "c936fe08-7699-44ab-958e-26989d7c0979"


def grade(ok=True, round_id="r16-20261220T033622Z-1893763d5378", outcome="green", failures=None, manifest="m1"):
    return {
        "ok": ok, "hardware_rooted_os_grade": ok, "failures": failures or [], "active_generation": 16,
        "active_manifest_id": manifest, "verdict_age_seconds": 73.5,
        "hardware_checks": {"a": True, "b": True, "c": ok},
        "software_checks": {"x": ok, "y": True},
        "boot_transparency": {"status": "anchored", "verified": True, "rekor_log_index": 319617239,
                              "commitment_sha256": "36" * 32, "boot_id": BOOT},
        "quorum_shadow": {"round_id": round_id, "outcome": outcome, "status": "evaluated", "mode": "live",
                          "tier": "routine", "k": 2, "approvals": ["acer:debian-1", "hf:w"], "rejects": [],
                          "witnesses": {"acer:debian-1": {"decision": "approve", "status": "counted"},
                                        "hf:w": {"decision": "approve", "status": "counted"},
                                        "github:w": {"decision": None, "status": "missing"}}},
    }


class Recorder(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.mkdtemp()
        self.hist = os.path.join(self.t, "qual", "soak-history.jsonl")
        self.tdir = os.path.join(self.t, "transparency")
        os.makedirs(self.tdir)
        json.dump({"receipt": {"log_index": 319617239}, "commitment_sha256": "36" * 32},
                  open(os.path.join(self.tdir, "boot-%s.json" % BOOT), "w"))

    def tearDown(self):
        shutil.rmtree(self.t)

    def run_rec(self, g, *extra):
        gp = os.path.join(self.t, "grade.json")
        json.dump(g, open(gp, "w"))
        p = subprocess.run([sys.executable, REC, "--history", self.hist, "--grade-json", gp, "--boot-id", BOOT,
                            "--shadow", os.path.join(self.t, "no-shadow.json"), "--transparency-dir", self.tdir]
                           + list(extra), capture_output=True, text=True)
        return p.returncode, json.loads(p.stdout)

    def lines(self):
        if not os.path.exists(self.hist):
            return []
        return [json.loads(x) for x in open(self.hist) if x.strip()]

    def test_append_and_fields(self):
        rc, out = self.run_rec(grade())
        self.assertEqual(rc, 0, out)
        self.assertEqual(out["status"], "appended")
        rec = self.lines()[0]
        self.assertEqual(rec["boot_id"], BOOT)
        self.assertEqual(rec["quorum"]["round_id"], "r16-20261220T033622Z-1893763d5378")
        self.assertEqual(rec["quorum"]["outcome"], "green")
        self.assertEqual(rec["quorum"]["witness_votes"]["acer:debian-1"], "approve")
        self.assertEqual(rec["quorum"]["witness_votes"]["github:w"], "missing")
        self.assertEqual(rec["verdict_age_seconds"], 73.5)
        self.assertEqual(rec["transparency"]["rekor_log_index"], 319617239)
        self.assertEqual(rec["grade"]["hardware_checks"], {"passed": 3, "total": 3})
        self.assertEqual(rec["grade"]["software_checks"], {"passed": 2, "total": 2})
        self.assertTrue(rec["green"])
        self.assertEqual(rec["seq"], 0)
        self.assertIsNone(rec["prev_record_sha256"])

    def test_deduplicates_same_round_same_state(self):
        self.run_rec(grade())
        rc, out = self.run_rec(grade())
        self.assertEqual(out["status"], "duplicate")
        self.assertEqual(len(self.lines()), 1)

    def test_new_round_or_changed_state_appends_and_chains(self):
        self.run_rec(grade())
        self.run_rec(grade(round_id="r16-20261220T034622Z-aaaaaaaaaaaa"))
        self.run_rec(grade(round_id="r16-20261220T034622Z-aaaaaaaaaaaa", ok=False, outcome="insufficient",
                           failures=["software:x"]))
        recs = self.lines()
        self.assertEqual(len(recs), 3)
        self.assertEqual([r["seq"] for r in recs], [0, 1, 2])
        self.assertEqual(recs[1]["prev_record_sha256"], q40.sha256(q40.canonical(recs[0])))
        self.assertFalse(recs[2]["green"])

    def test_dry_run_writes_nothing(self):
        rc, out = self.run_rec(grade(), "--dry-run")
        self.assertEqual(rc, 0)
        self.assertEqual(out["status"], "dry_run")
        self.assertFalse(os.path.exists(self.hist))

    def test_unprivileged_grade_refused(self):
        g = grade(ok=False)
        g["quorum_shadow"] = {"status": "shadow_error", "mode": "shadow",
                              "error": "PermissionError: [Errno 13] Permission denied: '/var/lib/arda/quorum-shadow/latest-request.json'"}
        rc, out = self.run_rec(g)
        self.assertEqual(rc, 3)
        self.assertEqual(out["status"], "not_recorded")
        self.assertFalse(os.path.exists(self.hist))

    def test_shadow_file_preferred_when_readable(self):
        sp = os.path.join(self.t, "shadow.json")
        json.dump({"round_id": "r16-shadow-round", "outcome": "green", "approvals": ["acer:debian-1"]}, open(sp, "w"))
        gp = os.path.join(self.t, "grade.json")
        json.dump(grade(), open(gp, "w"))
        p = subprocess.run([sys.executable, REC, "--history", self.hist, "--grade-json", gp, "--boot-id", BOOT,
                            "--shadow", sp, "--transparency-dir", self.tdir], capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        rec = self.lines()[0]
        self.assertEqual(rec["quorum"]["round_id"], "r16-shadow-round")
        self.assertEqual(rec["quorum"]["source"], "quorum-shadow/latest.json")

    def test_summary(self):
        self.run_rec(grade())
        self.run_rec(grade(round_id="r2"))
        self.run_rec(grade(round_id="r3", ok=False, outcome="insufficient", failures=["hardware:x"]))
        p = subprocess.run([sys.executable, REC, "--history", self.hist, "--summarize"], capture_output=True, text=True)
        s = json.loads(p.stdout)
        self.assertEqual(s["records"], 3)
        self.assertEqual(s["boot_count"], 1)
        self.assertEqual(s["total_rounds"], 3)
        self.assertEqual(s["green_records"], 2)
        self.assertAlmostEqual(s["green_rate"], 2 / 3, places=3)
        self.assertEqual(s["drift_count"], 1)
        self.assertTrue(s["hash_chain_ok"])
        self.assertIn("soak_duration_seconds", s)

    def test_summary_detects_tampering(self):
        self.run_rec(grade())
        self.run_rec(grade(round_id="r2"))
        recs = self.lines()
        recs[0]["green"] = False
        with open(self.hist, "w") as f:
            for r in recs:
                f.write(json.dumps(r, sort_keys=True, separators=(",", ":")) + "\n")
        s = q40.summarize(self.hist)
        self.assertFalse(s["hash_chain_ok"])

    def test_empty_summary(self):
        s = q40.summarize(self.hist)
        self.assertEqual(s["records"], 0)


if __name__ == "__main__":
    unittest.main()
