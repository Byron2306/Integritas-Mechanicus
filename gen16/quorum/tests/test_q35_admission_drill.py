"""Offline tests for q-35 admission-tier collector + controlled failure-mode drill (0 network, 0 spend).

Uses ephemeral Ed25519 TEST keys for all four admission witnesses (policy v2 shape, test keys), so no provider,
TPM or network is touched.
Run: python3 -m unittest discover -s gen16/quorum/tests -p 'test_q35_admission_drill.py' -v
"""
from __future__ import annotations

import base64
import copy
import hashlib
import importlib.util
import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
QUORUM = HERE.parent
sys.path.insert(0, str(QUORUM))
import verdict_quorum as vq  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402

spec = importlib.util.spec_from_file_location("q35", QUORUM / "q-35-admission-quorum-drill.py")
q35 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(q35)

NOW = datetime(2026, 12, 20, 7, 0, 0, tzinfo=timezone.utc)
V2 = QUORUM / "policies" / "policy-admission-v2-acer0502.json"
V1 = QUORUM / "policies" / "quorum-policy-admission.json"
PINS = QUORUM / "pins" / "pins-admission-v2.json"
GH_PINS = QUORUM / "pins" / "github-quorum-pins-admission-v2.json"
ACER_0502 = "0502d6595e9b17d69ef8c49f246f089c252f8634336a3696fd11721c1a5428a2"


def raw_pub(sk):
    return sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


class Keys:
    def __init__(self):
        self.sk = {}
        self.policy = json.loads(V2.read_text())
        for w in self.policy["witnesses"]:
            sk = Ed25519PrivateKey.generate()
            self.sk[w["witness_id"]] = sk
            pub = raw_pub(sk)
            w["public_key_b64"] = base64.b64encode(pub).decode()
            w["key_id"] = hashlib.sha256(pub).hexdigest()
            w["sig_scheme"] = "ed25519"
        self.psha = vq.policy_sha256(self.policy)
        self.round = vq.new_round(self.policy, NOW, rand=lambda n: bytes(range(n)))
        self.request = make_request(self.round, self.psha)

    def vote(self, wid, decision="approve", **over):
        w = [x for x in self.policy["witnesses"] if x["witness_id"] == wid][0]
        v = {"schema": vq.VOTE_SCHEMA, "witness_id": wid, "witness_class": w["witness_class"], "key_id": w["key_id"],
             "sig_scheme": "ed25519", "round_id": self.round["round_id"], "nonce": self.round["nonce"],
             "request_digest": vq.request_digest(self.request), "quorum_policy_sha256": self.psha, "tier": "admission",
             "decision": decision, "checks": [{"name": "quote_signature", "result": "pass" if decision != "reject" else "fail"}],
             "issued_at": vq.fmt_time(NOW + timedelta(seconds=5)), "expires_at": vq.fmt_time(NOW + timedelta(seconds=605)),
             "seq": 1, "signature": ""}
        v.update(over)
        v["signature"] = base64.b64encode(self.sk[wid].sign(vq.vote_signing_bytes(v))).decode()
        return v


def make_request(rnd, psha):
    pcrs = {p: hashlib.sha256(("pcr" + p).encode()).hexdigest() for p in vq.REQUIRED_PCRS}
    return {"schema": vq.REQUEST_SCHEMA, "generation": 16, "boot_id": "test-boot",
            "host": {"ek_pub_sha256": "11" * 32, "ak_pub_sha256": "22" * 32,
                     "ak_pub_pem": "-----BEGIN PUBLIC KEY-----\nTEST\n-----END PUBLIC KEY-----\n"},
            "round": rnd, "manifest": {"manifest_id": "gen16-test", "manifest_digest": "33" * 32},
            "attestation_timestamp": "2026-12-20T06:59:00Z",
            "quote": {"attest_b64": "AA==", "signature_b64": "AA==", "sig_alg": "rsassa-sha256",
                      "qualifying_data": vq.quote_qualifying_data(rnd["nonce"])},
            "pcrs": {"bank": "sha256", "values": pcrs, "pcr_digest": "44" * 32},
            "event_log_sha256": "55" * 32, "chain_hash": "66" * 32, "boot_measurement": "77" * 32,
            "software_binding": {"release_id": "gen16-boot-r1", "boot_deployment_fields_sha256": "bdfa8f79" + "0" * 56},
            "ek_chain": {"result": "verified", "ek_cert_sha256": "99" * 32},
            "local_verdict": {"ok": True, "production_ready": True, "failures": []},
            "policy": {"baseline_sha256": "aa" * 32, "enrollment_sha256": "bb" * 32,
                       "quorum_policy_sha256": psha, "tier": "admission"}}


class PolicyAndPins(unittest.TestCase):
    def test_v2_policy_shape_and_pin(self):
        pol = json.loads(V2.read_text())
        vq.validate_policy(pol)
        sha = vq.policy_sha256(pol)
        self.assertEqual(V2.with_suffix(".sha256").read_text().strip(), sha)
        self.assertEqual(pol["policy_id"], "arda-gen16-quorum-admission-v2-acer0502")
        self.assertEqual((pol["k"], len(pol["witnesses"]), pol["min_distinct_domains"]), (3, 4, 3))
        self.assertTrue(pol["reject_veto"] and pol["require_rekor"] and pol["tier"] == "admission")
        acer = [w for w in pol["witnesses"] if w["witness_id"] == q35.ACER][0]
        self.assertEqual(acer["key_id"], ACER_0502)
        self.assertTrue(acer["required"])
        v1 = json.loads(V1.read_text())
        self.assertTrue([w for w in v1["witnesses"] if w["witness_id"] == q35.ACER][0]["key_id"].startswith("a86aa33f"))
        # only policy_id and the Acer key differ from v1
        a, b = copy.deepcopy(v1), copy.deepcopy(pol)
        for d in (a, b):
            d.pop("policy_id")
            d["witnesses"] = [w for w in d["witnesses"] if w["witness_id"] != q35.ACER]
        self.assertEqual(a, b)

    def test_pins_bound_to_v2_and_gen17(self):
        sha = vq.policy_sha256(json.loads(V2.read_text()))
        p = json.loads(PINS.read_text())
        self.assertEqual(p["quorum_policy_sha256"], sha)
        self.assertEqual(p["boot_deployment_fields_sha256"], "bdfa8f79f0c294796b6dec65341dc368283e5019a6282f3acdd9de4ef6cbe8b0")
        self.assertEqual(p["release_id"], "gen16-boot-r1")
        self.assertEqual(p["enrollment_sha256"], "8325bd6dd20d712c25741b378128b6169a7a60d841382460c5ff3b6249afe674")
        self.assertEqual(p["baseline_sha256"], "6b0ed921823b36bf43a442cfe3990689ccb03acc51f7cf8593060d6f9ee71533")
        self.assertEqual(hashlib.sha256(p["ak_pub_pem"].encode()).hexdigest(),
                         "ad851dd777012ddc45aeaba546132bca2d17b68ddea80ab92090058e5bcb1aea")
        g = json.loads(GH_PINS.read_text())
        self.assertEqual(g["pins"], p)
        self.assertEqual(g["witness"]["witness_id"], q35.GH)
        self.assertEqual(g["witness"]["key_id"], "a90a972bf04f38b05504b913e2603da682bcf55b7c8ac0b84d47660ea032074a")


class Drill(unittest.TestCase):
    def setUp(self):
        self.k = Keys()
        self.now = NOW + timedelta(seconds=30)
        self.votes = [self.k.vote(q35.ACER), self.k.vote(q35.HF), self.k.vote(q35.GH)]

    def drill(self, votes):
        return q35.run_drill(self.k.request, votes, self.k.policy, json.loads(V1.read_text()), now=self.now)

    def test_three_of_four_cf_absent_all_scenarios_pass(self):
        rep = self.drill(self.votes)
        failed = [r["id"] for r in rep["scenarios"] if not r["pass"]]
        self.assertEqual(failed, [], json.dumps(rep["scenarios"], indent=1))
        self.assertTrue(rep["all_pass"])
        d1 = [r for r in rep["scenarios"] if r["id"] == "D1"][0]
        self.assertEqual(d1["outcome"], "green")
        self.assertEqual(d1["activation"], "blocked")
        self.assertEqual(rep["spend"], {"cf_leaves": 0, "rekor_entries": 0})

    def test_missing_github_is_not_green(self):
        rep = self.drill(self.votes[:2])
        d1 = [r for r in rep["scenarios"] if r["id"] == "D1"][0]
        self.assertEqual(d1["outcome"], "insufficient")
        self.assertFalse(rep["all_pass"])

    def test_signed_reject_vetoes(self):
        votes = [self.k.vote(q35.ACER), self.k.vote(q35.HF, decision="reject"), self.k.vote(q35.GH)]
        c = q35.grade(self.k.request, votes, self.k.policy, self.now)
        self.assertEqual(c["outcome"], "contested")
        self.assertTrue(any(r.startswith("reject_veto:") for r in c["reasons"]))

    def test_signed_equivocation_discards_witness(self):
        votes = self.votes + [self.k.vote(q35.HF, seq=2)]
        c = q35.grade(self.k.request, votes, self.k.policy, self.now)
        self.assertIn(q35.HF, c["equivocating"])
        self.assertEqual(c["outcome"], "insufficient")

    def test_markdown_report(self):
        md = q35.drill_markdown(self.drill(self.votes))
        self.assertIn("| D1 |", md)
        self.assertIn("0 CF leaves", md)


class Guards(unittest.TestCase):
    def test_protected_output_dir_refused(self):
        for d in ("/var/lib/arda/quorum-shadow", "/etc/arda/quorum", "/usr/local/libexec/arda/x"):
            with self.assertRaises(SystemExit):
                q35.guard_out(Path(d))
        with tempfile.TemporaryDirectory() as t:
            q35.guard_out(Path(t))

    def test_policy_pin_mismatch_refused(self):
        with tempfile.TemporaryDirectory() as t:
            p = Path(t) / "p.json"
            p.write_text(V2.read_text())
            (Path(t) / "p.sha256").write_text("00" * 32 + "\n")
            with self.assertRaises(SystemExit):
                q35.load_policy_v2(p)
        pol, sha = q35.load_policy_v2()
        self.assertEqual(sha, V2.with_suffix(".sha256").read_text().strip())

    def test_no_cloudflare_contact_in_source(self):
        src = (QUORUM / "q-35-admission-quorum-drill.py").read_text()
        self.assertIn("collect_http(q30, cfg, req, [ACER, HF])", src)
        self.assertNotIn("workers.dev", src)


if __name__ == "__main__":
    unittest.main()
