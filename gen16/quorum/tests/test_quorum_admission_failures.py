"""Admission-tier quorum controlled failure matrix (offline, 0 spend).

Exercises gen16/quorum/verdict_quorum.grade_quorum under the admission policy shape
(3-of-4, Acer required, min_distinct_domains=3, require_rekor=true, reject veto) with REAL test keys:
  * acer, github: Ed25519 (cryptography)
  * hf: SLH-DSA-SHA2-192s (OpenSSL >= 3.5 CLI, ephemeral key generated in a temp dir)
  * cloudflare: HSS/LMS SHA256 H10 W8, signed by the disposable in-RAM test signer built from the
    vendored Cisco hash-sigs sources, verified by the bounded native verifier (also vendored).
The Cloudflare unsigned-refusal and leaf-budget-refusal paths run the reference route
gen16/quorum/witnesses/cloudflare/quorum-vote.mjs under node with a signer stub that fails the test if called.

The admission activation gate (admission_activation) additionally enforces the Rekor anchor that the
design requires before activation; grade_quorum itself only reports anchor_required.

Nothing here contacts a network, spends a CF leaf, writes a Rekor entry or dispatches a workflow.
Optional: ARDA_MATRIX_REPORT_DIR=/path writes admission-failure-matrix.json/.md.
Run: python3 -m unittest discover -s gen16/quorum/tests -p 'test_quorum_admission_failures.py' -v
"""
from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
QUORUM = os.path.dirname(HERE)
GEN16 = os.path.dirname(QUORUM)
sys.path.insert(0, QUORUM)
sys.path.insert(0, os.path.join(GEN16, "qualification"))
import verdict_quorum as vq  # noqa: E402
import admission_activation as aa  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402

NOW = datetime(2026, 12, 20, 6, 0, 0, tzinfo=timezone.utc)
POLICY_PATH = os.path.join(QUORUM, "policies", "quorum-policy-admission.json")
VENDOR = os.path.join(GEN16, "qualification", "vendor")
RESULTS = []  # scenario rows for the report


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


class Keys:
    """Ephemeral test keys, created once per process."""
    tmp = None

    @classmethod
    def setup(cls):
        if cls.tmp:
            return
        cls.tmp = tempfile.mkdtemp(prefix="arda-admission-keys-")
        cls.ed = {}
        for wid in ("acer", "github"):
            sk = Ed25519PrivateKey.generate()
            cls.ed[wid] = sk
        # SLH-DSA-SHA2-192s
        cls.slh_priv = os.path.join(cls.tmp, "slh-priv.pem")
        cls.slh_pub = os.path.join(cls.tmp, "slh-pub.pem")
        subprocess.run(["openssl", "genpkey", "-algorithm", "SLH-DSA-SHA2-192s", "-out", cls.slh_priv], check=True,
                       capture_output=True)
        subprocess.run(["openssl", "pkey", "-in", cls.slh_priv, "-pubout", "-out", cls.slh_pub], check=True,
                       capture_output=True)
        der = os.path.join(cls.tmp, "slh-pub.der")
        subprocess.run(["openssl", "pkey", "-pubin", "-in", cls.slh_pub, "-outform", "DER", "-out", der], check=True,
                       capture_output=True)
        cls.slh_pub_der = open(der, "rb").read()
        # HSS
        hs = os.path.join(VENDOR, "hash-sigs")
        cls.hss_fixture = os.path.join(cls.tmp, "hss_fixture")
        cls.hss_verify = os.path.join(cls.tmp, "hss_verify")
        lib = ["hss", "hss_alloc", "hss_aux", "hss_common", "hss_compute", "hss_generate", "hss_keygen", "hss_param",
               "hss_reserve", "hss_sign", "hss_sign_inc", "hss_thread_single", "hss_verify", "hss_verify_inc",
               "hss_derive", "hss_zeroize", "lm_common", "lm_ots_common", "lm_ots_sign", "lm_ots_verify", "lm_verify",
               "endian", "hash", "sha256"]
        subprocess.run(["gcc", "-O2", "-w", "-I", hs, "-o", cls.hss_fixture, os.path.join(VENDOR, "hss_fixture.c")] +
                       [os.path.join(hs, f + ".c") for f in lib] + ["-lcrypto"], check=True, capture_output=True)
        vl = ["hss_verify", "hss_verify_inc", "hss_common", "hss_thread_single", "hss_zeroize", "lm_common",
              "lm_ots_common", "lm_ots_verify", "lm_verify", "endian", "hash", "sha256"]
        subprocess.run(["gcc", "-O2", "-w", "-I", hs, "-o", cls.hss_verify, os.path.join(VENDOR, "hss_verify.c")] +
                       [os.path.join(hs, f + ".c") for f in vl] + ["-lcrypto"], check=True, capture_output=True)
        cls.hss_proc = subprocess.Popen([cls.hss_fixture], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        cls.hss_pub = bytes.fromhex(cls.hss_proc.stdout.readline().strip())
        cls.hss_sigs = 0

    @classmethod
    def hss_sign(cls, msg: bytes) -> bytes:
        cls.hss_proc.stdin.write(msg.hex() + "\n")
        cls.hss_proc.stdin.flush()
        cls.hss_sigs += 1
        return bytes.fromhex(cls.hss_proc.stdout.readline().strip())

    @classmethod
    def slh_sign(cls, msg: bytes) -> bytes:
        m = os.path.join(cls.tmp, "m.bin"); s = os.path.join(cls.tmp, "s.bin")
        open(m, "wb").write(msg)
        subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", cls.slh_priv, "-rawin", "-in", m, "-out", s],
                       check=True, capture_output=True)
        return open(s, "rb").read()


def slh_verify(pub: bytes, msg: bytes, sig: bytes) -> bool:
    with tempfile.TemporaryDirectory() as t:
        p = os.path.join(t, "p.der"); m = os.path.join(t, "m"); s = os.path.join(t, "s"); pem = os.path.join(t, "p.pem")
        open(p, "wb").write(pub); open(m, "wb").write(msg); open(s, "wb").write(sig)
        r = subprocess.run(["openssl", "pkey", "-pubin", "-inform", "DER", "-in", p, "-out", pem], capture_output=True)
        if r.returncode:
            return False
        r = subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", pem, "-rawin", "-in", m, "-sigfile", s],
                           capture_output=True)
        return r.returncode == 0


def hss_verify(pub: bytes, msg: bytes, sig: bytes) -> bool:
    with tempfile.TemporaryDirectory() as t:
        p = os.path.join(t, "p"); m = os.path.join(t, "m"); s = os.path.join(t, "s")
        open(p, "wb").write(pub); open(m, "wb").write(msg or b"\x00"); open(s, "wb").write(sig)
        r = subprocess.run([Keys.hss_verify, p, m, s], capture_output=True)
        return r.returncode == 0


VERIFIERS = {"slh-dsa-sha2-192s": slh_verify, "hss-lms-sha256-h10": hss_verify}
SHORT = {"acer:debian-1": "acer", "hf:Byron230686.arda-pq-policy-witness": "hf",
         "github:Byron2306.arda-pq-witnesses.admission": "github", "cloudflare:arda-pq-release-witness": "cf"}


class Admission:
    def __init__(self, domains=None):
        Keys.setup()
        pol = json.load(open(POLICY_PATH))
        pubs = {
            "acer": Ed25519_pub(Keys.ed["acer"]),
            "github": Ed25519_pub(Keys.ed["github"]),
            "hf": Keys.slh_pub_der,
            "cf": Keys.hss_pub,
        }
        for w in pol["witnesses"]:
            pub = pubs[SHORT[w["witness_id"]]]
            w["public_key_b64"] = base64.b64encode(pub).decode()
            w["key_id"] = sha(pub)
            if domains and SHORT[w["witness_id"]] in domains:
                w["failure_domain"] = domains[SHORT[w["witness_id"]]]
        self.policy = pol
        self.psha = vq.policy_sha256(pol)
        self.round = vq.new_round(pol, NOW, rand=lambda n: bytes(range(n)))
        self.request = make_request(self.round, self.psha)
        self.ids = {SHORT[w["witness_id"]]: w for w in pol["witnesses"]}

    def vote(self, who, decision="approve", **over):
        w = self.ids[who]
        v = {"schema": "arda.quorum.vote.v1", "witness_id": w["witness_id"], "witness_class": w["witness_class"],
             "key_id": w["key_id"], "sig_scheme": w["sig_scheme"], "round_id": self.round["round_id"],
             "nonce": self.round["nonce"], "request_digest": vq.request_digest(self.request),
             "quorum_policy_sha256": self.psha, "tier": "admission", "decision": decision,
             "checks": [{"name": "quote_signature", "result": "pass" if decision != "reject" else "fail"}],
             "issued_at": vq.fmt_time(NOW + timedelta(seconds=30)),
             "expires_at": vq.fmt_time(NOW + timedelta(seconds=630)), "seq": 1, "signature": ""}
        resign = over.pop("resign", True)
        v.update(over)
        if resign:
            msg = vq.vote_signing_bytes(v)
            if who in ("acer", "github"):
                sig = Keys.ed[who].sign(msg)
            elif who == "hf":
                sig = Keys.slh_sign(msg)
            else:
                sig = Keys.hss_sign(msg)
            v["signature"] = base64.b64encode(sig).decode()
        return v


def Ed25519_pub(sk):
    return sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def make_request(rnd, psha, tier="admission"):
    pcrs = {p: hashlib.sha256(("pcr" + p).encode()).hexdigest() for p in vq.REQUIRED_PCRS}
    return {"schema": "arda.verdict_request.v16", "generation": 16,
            "host": {"ek_pub_sha256": "11" * 32, "ak_pub_sha256": "22" * 32,
                     "ak_pub_pem": "-----BEGIN PUBLIC KEY-----\nTEST\n-----END PUBLIC KEY-----\n"},
            "round": rnd, "manifest": {"manifest_id": "gen16-test", "manifest_digest": "33" * 32},
            "attestation_timestamp": "2026-12-20T05:59:00Z",
            "quote": {"attest_b64": "AA==", "signature_b64": "AA==", "sig_alg": "rsassa-sha256",
                      "qualifying_data": vq.quote_qualifying_data(rnd["nonce"])},
            "pcrs": {"bank": "sha256", "values": pcrs, "pcr_digest": "44" * 32},
            "event_log_sha256": "55" * 32, "chain_hash": "66" * 32, "boot_measurement": "77" * 32,
            "software_binding": {"release_id": "gen16-boot-r1", "boot_deployment_fields_sha256": "88" * 32},
            "ek_chain": {"result": "verified", "ek_cert_sha256": "99" * 32},
            "local_verdict": {"ok": True, "production_ready": True, "failures": []},
            "policy": {"baseline_sha256": "aa" * 32, "enrollment_sha256": "bb" * 32,
                       "quorum_policy_sha256": psha, "tier": tier}}


def grade(fx, votes, now=None, cache=None, request=None, policy=None):
    return vq.grade_quorum(request or fx.request, votes, policy or fx.policy, now or NOW + timedelta(seconds=60),
                           cache=cache, verifiers=VERIFIERS)


def row(scenario, cert, expected_outcome, activation=None, note=""):
    RESULTS.append({"scenario": scenario, "outcome": cert["outcome"], "expected_outcome": expected_outcome,
                    "reasons": cert["reasons"], "approvals": [SHORT.get(x, x) for x in cert["approvals"]],
                    "rejects": [SHORT.get(x, x) for x in cert["rejects"]],
                    "invalid": [{"witness": SHORT.get(i["witness_id"], i["witness_id"]), "reason": i["reason"]}
                                for i in cert["invalid"]],
                    "equivocating": [SHORT.get(x, x) for x in cert["equivocating"]],
                    "missing_required": [SHORT.get(x, x) for x in cert["missing_required"]],
                    "distinct_domains": cert["distinct_domains"], "anchor_required": cert["anchor_required"],
                    "activation": activation, "note": note, "pass": cert["outcome"] == expected_outcome})


class Matrix(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fx = Admission()

    def check(self, scenario, cert, outcome, reasons_contain=(), activation=None, note=""):
        row(scenario, cert, outcome, activation, note)
        self.assertEqual(cert["outcome"], outcome, (scenario, cert["reasons"], cert["invalid"]))
        for r in reasons_contain:
            self.assertTrue(any(x.startswith(r) for x in cert["reasons"]) or
                            any(i["reason"].startswith(r) for i in cert["invalid"]),
                            (scenario, r, cert["reasons"], cert["invalid"]))

    # ---------------- policy shape
    def test_00_policy_shape(self):
        p = self.fx.policy
        self.assertEqual((p["k"], p["min_distinct_domains"], p["require_rekor"], p["reject_veto"], p["tier"]),
                         (3, 3, True, True, "admission"))
        self.assertEqual([SHORT[w["witness_id"]] for w in p["witnesses"] if w["required"]], ["acer"])
        self.assertEqual({SHORT[w["witness_id"]]: w["sig_scheme"] for w in p["witnesses"]},
                         {"acer": "ed25519", "hf": "slh-dsa-sha2-192s", "github": "ed25519", "cf": "hss-lms-sha256-h10"})
        live_sha = vq.policy_sha256(json.load(open(POLICY_PATH)))
        self.assertEqual(live_sha, open(POLICY_PATH.replace(".json", ".sha256")).read().strip())
        RESULTS.append({"scenario": "policy_shape", "outcome": "n/a", "expected_outcome": "n/a",
                        "reasons": [], "note": "admission policy %s canonical sha %s; test policy re-keys every witness "
                        "with ephemeral test keys (same schemes/domains/k/required flags), test policy sha %s"
                        % (p["policy_id"], live_sha, self.fx.psha), "pass": True,
                        "live_policy_sha256": live_sha, "test_policy_sha256": self.fx.psha})

    def test_01_real_signature_schemes_verify_and_reject(self):
        fx = self.fx
        for who in ("acer", "hf", "github", "cf"):
            v = fx.vote(who)
            w = fx.ids[who]
            fn = VERIFIERS.get(w["sig_scheme"], vq.default_verifiers()["ed25519"])
            pub = base64.b64decode(w["public_key_b64"])
            self.assertTrue(fn(pub, vq.vote_signing_bytes(v), base64.b64decode(v["signature"])), who)
            bad = bytearray(base64.b64decode(v["signature"])); bad[-1] ^= 1
            self.assertFalse(fn(pub, vq.vote_signing_bytes(v), bytes(bad)), who)
        RESULTS.append({"scenario": "real_test_key_signatures", "outcome": "n/a", "expected_outcome": "n/a",
                        "reasons": [], "note": "Ed25519 (acer, github), SLH-DSA-SHA2-192s (hf, OpenSSL CLI) and "
                        "HSS/LMS H10 (cf, native Cisco verifier) test signatures verify; a flipped signature byte "
                        "is rejected for each scheme", "pass": True})

    # ---------------- happy paths
    def test_10_happy_acer_hf_github(self):
        fx = self.fx
        c = grade(fx, [fx.vote(w) for w in ("acer", "hf", "github")])
        a = aa.evaluate_activation(c, anchor=None)
        self.check("happy_acer_hf_github", c, "green", activation=a,
                   note="grader green; activation blocked until a verified Rekor anchor exists")
        self.assertEqual(a["activation"], "blocked")
        self.assertIn("anchor_required", a["reasons"])
        a2 = aa.evaluate_activation(c, anchor=aa.test_anchor_for(c))
        RESULTS[-1]["activation_with_verified_anchor"] = a2
        self.assertEqual(a2["activation"], "activate")

    def test_11_happy_acer_hf_cf(self):
        fx = self.fx
        c = grade(fx, [fx.vote(w) for w in ("acer", "hf", "cf")])
        a = aa.evaluate_activation(c, anchor=aa.test_anchor_for(c))
        self.check("happy_acer_hf_cf", c, "green", activation=a)
        self.assertEqual(a["activation"], "activate")

    def test_12_happy_all_four(self):
        fx = self.fx
        c = grade(fx, [fx.vote(w) for w in ("acer", "hf", "github", "cf")])
        a = aa.evaluate_activation(c, anchor=aa.test_anchor_for(c))
        self.check("happy_acer_hf_github_cf", c, "green", activation=a)
        self.assertEqual(a["activation"], "activate")

    # ---------------- missing / insufficient
    def test_20_missing_required_acer(self):
        fx = self.fx
        c = grade(fx, [fx.vote(w) for w in ("hf", "github", "cf")])
        self.check("missing_required_acer_hf_github_cf", c, "insufficient", ["missing_required:acer"])
        self.assertEqual(c["missing_required"], ["acer:debian-1"])
        self.assertEqual(aa.evaluate_activation(c, anchor=aa.test_anchor_for(c))["activation"], "blocked")

    def test_21_acer_plus_one_witness(self):
        fx = self.fx
        for other in ("hf", "github", "cf"):
            c = grade(fx, [fx.vote("acer"), fx.vote(other)])
            self.check("acer_plus_only_" + other, c, "insufficient", ["approvals 2 < k 3"])

    def test_22_cf_outage(self):
        fx = self.fx
        c = grade(fx, [fx.vote(w) for w in ("acer", "hf", "github")])
        self.check("cf_outage_acer_hf_github", c, "green", note="CF absent; remaining 3 satisfy 3-of-4")
        c = grade(fx, [fx.vote("acer"), fx.vote("github")])
        self.check("cf_outage_acer_github_only", c, "insufficient", ["approvals 2 < k 3"])

    def test_23_acer_down(self):
        fx = self.fx
        c = grade(fx, [fx.vote(w) for w in ("hf", "github", "cf")])
        self.check("acer_down_hf_github_cf", c, "insufficient", ["missing_required"],
                   note="fail-closed: admission waits for Acer, k is not lowered")
        c = grade(fx, [])
        self.check("acer_down_no_votes", c, "insufficient", ["approvals 0 < k 3"])

    # ---------------- vetoes
    def test_30_reject_veto_each_witness(self):
        fx = self.fx
        allw = ("acer", "hf", "github", "cf")
        for who in allw:
            votes = [fx.vote(w, "reject" if w == who else "approve") for w in allw]
            c = grade(fx, votes)
            self.check("reject_veto_from_" + who, c, "contested", ["reject_veto:"])
            self.assertEqual(aa.evaluate_activation(c, anchor=aa.test_anchor_for(c))["activation"], "blocked")

    # ---------------- equivocation
    def test_40_equivocation_same_round(self):
        fx = self.fx
        a1 = fx.vote("hf"); a2 = fx.vote("hf", seq=2)
        c = grade(fx, [a1, a2, fx.vote("acer"), fx.vote("github"), fx.vote("cf")])
        self.check("equivocation_hf_conflicting_votes", c, "green", ["equivocation:hf"],
                   note="equivocating hf discarded; acer+github+cf still satisfy 3-of-4")
        self.assertEqual(c["equivocating"], ["hf:Byron230686.arda-pq-policy-witness"])
        c = grade(fx, [a1, a2, fx.vote("acer"), fx.vote("github")])
        self.check("equivocation_hf_leaves_only_two", c, "insufficient", ["equivocation:hf"])
        b1 = fx.vote("acer"); b2 = fx.vote("acer", "reject")
        c = grade(fx, [b1, b2, fx.vote("hf"), fx.vote("github"), fx.vote("cf")])
        self.check("equivocation_acer_approve_and_reject", c, "insufficient", ["equivocation:acer", "missing_required"])

    def test_41_equivocation_across_gradings_via_cache(self):
        fx = self.fx
        cache = vq.ReplayCache()
        c1 = grade(fx, [fx.vote("acer"), fx.vote("hf"), fx.vote("github")], cache=cache)
        self.assertEqual(c1["outcome"], "green")
        c2 = grade(fx, [fx.vote("acer"), fx.vote("hf", seq=9), fx.vote("github"), fx.vote("cf")], cache=cache)
        self.check("equivocation_hf_across_gradings_replay_cache", c2, "green", ["equivocation:hf"])
        self.assertEqual(c2["equivocating"], ["hf:Byron230686.arda-pq-policy-witness"])

    # ---------------- time / round / replay
    def test_50_stale_expired_vote(self):
        fx = self.fx
        stale = fx.vote("github", issued_at=vq.fmt_time(NOW + timedelta(seconds=10)),
                        expires_at=vq.fmt_time(NOW + timedelta(seconds=100)))
        c = grade(fx, [fx.vote("acer"), fx.vote("hf"), stale], now=NOW + timedelta(seconds=400))
        self.check("stale_expired_github_vote", c, "insufficient", ["vote_expired"])

    def test_51_wrong_round_or_nonce(self):
        fx = self.fx
        c = grade(fx, [fx.vote("acer"), fx.vote("hf"), fx.vote("github", round_id="r16-20261220T060000Z-ffffffffffff")])
        self.check("wrong_round_id_github", c, "insufficient", ["round_mismatch"])
        c = grade(fx, [fx.vote("acer"), fx.vote("hf"), fx.vote("github", nonce="ab" * 32)])
        self.check("wrong_nonce_github", c, "insufficient", ["round_mismatch"])

    def test_52_replayed_round_nonce(self):
        fx = self.fx
        cache = vq.ReplayCache()
        cache.record_nonce(fx.round["nonce"], "r16-20261219T000000Z-000000000000", NOW - timedelta(days=1))
        c = grade(fx, [fx.vote(w) for w in ("acer", "hf", "github")], cache=cache)
        self.check("replayed_round_nonce_from_earlier_round", c, "invalid_request", ["round_nonce_reused"])

    def test_53_bad_signature(self):
        fx = self.fx
        for who in ("acer", "hf", "github", "cf"):
            v = fx.vote(who)
            s = bytearray(base64.b64decode(v["signature"])); s[5] ^= 0x01
            v["signature"] = base64.b64encode(bytes(s)).decode()
            others = [fx.vote(w) for w in ("acer", "hf", "github", "cf") if w != who][:2]
            if who == "acer":
                others = [fx.vote("hf"), fx.vote("github"), fx.vote("cf")]
            c = grade(fx, others + [v])
            self.check("bad_signature_" + who, c, "insufficient", ["bad_signature"])

    def test_54_wrong_key_id(self):
        fx = self.fx
        c = grade(fx, [fx.vote("acer"), fx.vote("hf"), fx.vote("github", key_id="00" * 32)])
        self.check("wrong_key_id_github", c, "insufficient", ["key_id_mismatch"])

    def test_55_policy_sha_mismatch(self):
        fx = self.fx
        c = grade(fx, [fx.vote("acer"), fx.vote("hf"), fx.vote("github", quorum_policy_sha256="ff" * 32)])
        self.check("vote_policy_sha_mismatch_github", c, "insufficient", ["policy_mismatch"])
        req = copy.deepcopy(fx.request); req["policy"]["quorum_policy_sha256"] = "ff" * 32
        c = grade(fx, [fx.vote(w) for w in ("acer", "hf", "github")], request=req)
        self.check("request_policy_sha_mismatch", c, "invalid_request", ["request_policy_sha_mismatch"])

    def test_56_wrong_tier_vote(self):
        fx = self.fx
        c = grade(fx, [fx.vote("acer"), fx.vote("hf"), fx.vote("github", tier="routine")])
        self.check("routine_tier_vote_in_admission_round", c, "insufficient", ["policy_mismatch"])

    # ---------------- domains
    def test_60_too_few_distinct_domains(self):
        fx = Admission(domains={"github": "cloud-hf"})
        c = grade(fx, [fx.vote(w) for w in ("acer", "hf", "github")])
        self.check("fewer_than_3_distinct_failure_domains", c, "insufficient", ["too_few_domains"],
                   note="test policy puts github in the hf failure domain; 3 approvals span 2 domains")
        self.assertEqual(len(c["distinct_domains"]), 2)

    # ---------------- anchor
    def test_70_missing_rekor_anchor(self):
        fx = self.fx
        c = grade(fx, [fx.vote(w) for w in ("acer", "hf", "github")])
        self.assertTrue(c["anchor_required"])
        a = aa.evaluate_activation(c, anchor=None)
        row("missing_rekor_anchor", c, "green", a,
            note="grade_quorum reports anchor_required=true but still returns green; the activation gate blocks "
                 "with anchor_required")
        self.assertEqual(a["activation"], "blocked")
        self.assertEqual(a["reasons"], ["anchor_required"])
        bad = aa.test_anchor_for(c); bad["certificate_digest"] = "00" * 32
        a2 = aa.evaluate_activation(c, anchor=bad)
        row("rekor_anchor_for_different_certificate", c, "green", a2)
        self.assertEqual(a2["activation"], "blocked")
        self.assertIn("anchor_certificate_mismatch", a2["reasons"])
        unv = aa.test_anchor_for(c); unv["verified"] = False
        a3 = aa.evaluate_activation(c, anchor=unv)
        row("rekor_anchor_not_cryptographically_verified", c, "green", a3)
        self.assertEqual(a3["activation"], "blocked")
        self.assertIn("anchor_unverified", a3["reasons"])

    # ---------------- cloudflare refusals
    def cf_route(self, mode):
        node = shutil.which("node")
        if not node:
            self.skipTest("node not available")
        script = os.path.join(HERE, "cf_refusal_probe.mjs")
        r = subprocess.run([node, script, mode], capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout)

    def test_80_cf_unsigned_refusal(self):
        fx = self.fx
        res = self.cf_route("unsigned_refusal")
        self.assertEqual(res["status"], 422)
        self.assertTrue(res["body"]["unsigned"])
        self.assertFalse(res["body"]["leaf_spent"])
        self.assertEqual(res["signer_calls"], 0)
        self.assertNotIn("signature", res["body"])
        c = grade(fx, [fx.vote("acer"), fx.vote("github")])
        self.check("cf_unsigned_refusal_acer_github_only", c, "insufficient", ["approvals 2 < k 3"],
                   note="CF route returned HTTP 422 checks_failed unsigned=true leaf_spent=false, signer calls 0; "
                        "no cf vote reaches the grader")
        c = grade(fx, [fx.vote(w) for w in ("acer", "hf", "github")])
        self.check("cf_unsigned_refusal_acer_hf_github", c, "green",
                   note="CF refusal is not a reject vote, so it does not veto; 3 other approvals suffice")

    def test_81_cf_leaf_budget_refusal(self):
        fx = self.fx
        for mode, reason in (("reserved_leaf", "reserved_leaf"), ("epoch_quota", "epoch_quota"),
                             ("emergency_reserve", "emergency_reserve")):
            res = self.cf_route(mode)
            self.assertEqual(res["status"], 429, mode)
            self.assertEqual(res["body"]["reason"], reason)
            self.assertFalse(res["body"]["leaf_spent"])
            self.assertEqual(res["signer_calls"], 0)
            c = grade(fx, [fx.vote("acer"), fx.vote("hf")])
            self.check("cf_leaf_budget_refusal_" + reason + "_acer_hf_only", c, "insufficient", ["approvals 2 < k 3"],
                       note="CF route returned HTTP 429 leaf_budget reason=%s leaf_spent=false, signer calls 0" % reason)
        c = grade(fx, [fx.vote(w) for w in ("acer", "hf", "github")])
        self.check("cf_leaf_budget_refusal_acer_hf_github", c, "green",
                   note="budget refusal yields no cf vote; acer+hf+github still green")


def tearDownModule():
    out = os.environ.get("ARDA_MATRIX_REPORT_DIR")
    if not out:
        return
    os.makedirs(out, exist_ok=True)
    rep = {"schema": "arda.gen16.admission_failure_matrix.v1",
           "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
           "policy": "admission: 3-of-4, acer required, min_distinct_domains=3, require_rekor=true, reject_veto=true",
           "spend": {"cloudflare_leaves": 0, "rekor_entries": 0, "workflow_dispatches": 0},
           "hss_test_signatures": Keys.hss_sigs, "scenarios": RESULTS,
           "all_expectations_met": all(r.get("pass") for r in RESULTS)}
    json.dump(rep, open(os.path.join(out, "admission-failure-matrix.json"), "w"), indent=2, sort_keys=True)
    L = ["# ARDA gen16 admission-tier quorum controlled failure matrix", "",
         "- Generated: %s (UTC)" % rep["generated_at"], "- Policy: " + rep["policy"],
         "- Keys: real ephemeral test keys (Ed25519 acer/github, SLH-DSA-SHA2-192s hf via OpenSSL, HSS/LMS H10 cf)",
         "- Spend: 0 CF leaves, 0 Rekor entries, 0 workflow dispatches",
         "- All expectations met: %s" % rep["all_expectations_met"], "",
         "| Scenario | Grader outcome | Reasons | Invalid votes | Activation | Note |", "|---|---|---|---|---|---|"]
    for r in RESULTS:
        act = r.get("activation")
        acts = "" if not act else "%s (%s)" % (act["activation"], ",".join(act["reasons"]) or "-")
        L.append("| %s | %s | %s | %s | %s | %s |" % (
            r["scenario"], r["outcome"], "; ".join(r.get("reasons", [])) or "-",
            "; ".join("%s:%s" % (i["witness"], i["reason"]) for i in r.get("invalid", [])) or "-", acts,
            r.get("note", "").replace("|", "/")))
    open(os.path.join(out, "admission-failure-matrix.md"), "w").write("\n".join(L) + "\n")


if __name__ == "__main__":
    unittest.main()
