"""Offline tests for verdict_quorum (python3 -m unittest discover -s gen16/quorum/tests)."""
import base64, copy, hashlib, hmac, json, os, sys, tempfile, unittest
from datetime import datetime, timedelta, timezone
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import verdict_quorum as vq  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402

NOW = datetime(2026, 12, 15, 15, 0, 0, tzinfo=timezone.utc)


def raw_pub(sk):
    return sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


class Fixture:
    def __init__(self, tier="routine", k=2, required=(), domains=None, reject_veto=True):
        self.keys = {}
        ws = []
        domains = domains or {"acer": "lan", "hf": "huggingface", "gh": "github", "cf": "cloudflare"}
        classes = {"acer": "hardware-verifier", "hf": "cloud-space", "gh": "ci-workflow", "cf": "edge-worker"}
        ids = ["acer", "hf", "gh"] + (["cf"] if tier == "admission" else [])
        for wid in ids:
            if wid == "gh":  # exercise the test-only scheme path for one witness
                key = hashlib.sha256(b"unit-test-only-" + wid.encode()).digest()
                pub, scheme = key, "test-hmac-sha256"
            else:
                sk = Ed25519PrivateKey.generate(); key = sk; pub = raw_pub(sk); scheme = "ed25519"
            self.keys[wid] = (key, scheme)
            ws.append({"witness_id": wid, "witness_class": classes[wid], "failure_domain": domains[wid], "sig_scheme": scheme,
                       "key_id": hashlib.sha256(pub).hexdigest(), "public_key_b64": base64.b64encode(pub).decode(),
                       "required": wid in required, "not_after": "2027-01-13T00:00:00Z"})
        self.policy = {"schema": "arda.quorum.policy.v1", "policy_id": f"test-{tier}", "tier": tier, "k": k,
                       "min_distinct_domains": 2, "reject_veto": reject_veto, "require_rekor": tier == "admission",
                       "round_ttl_s": 900, "max_clock_skew_s": 120, "max_vote_ttl_s": 900, "witnesses": ws}
        self.round = vq.new_round(self.policy, NOW, rand=lambda n: bytes(range(n)))
        self.request = make_request(self.round, vq.policy_sha256(self.policy), tier)

    def vote(self, wid, decision="approve", request=None, **over):
        key, scheme = self.keys[wid]
        w = next(x for x in self.policy["witnesses"] if x["witness_id"] == wid)
        req = request or self.request
        v = {"schema": "arda.quorum.vote.v1", "witness_id": wid, "witness_class": w["witness_class"], "key_id": w["key_id"],
             "sig_scheme": scheme, "round_id": self.round["round_id"], "nonce": self.round["nonce"],
             "request_digest": vq.request_digest(req), "quorum_policy_sha256": vq.policy_sha256(self.policy),
             "tier": self.policy["tier"], "decision": decision,
             "checks": [{"name": "quote_signature", "result": "pass" if decision != "reject" else "fail"}],
             "issued_at": vq.fmt_time(NOW + timedelta(seconds=30)), "expires_at": vq.fmt_time(NOW + timedelta(seconds=630)),
             "seq": 1, "signature": ""}
        v.update(over)
        return sign(v, key, scheme)


def sign(v, key, scheme):
    v = dict(v); v["signature"] = ""
    msg = vq.vote_signing_bytes(v)
    sig = hmac.new(key, msg, hashlib.sha256).digest() if scheme == "test-hmac-sha256" else key.sign(msg)
    v["signature"] = base64.b64encode(sig).decode()
    return v


def make_request(rnd, psha, tier):
    pcrs = {p: hashlib.sha256(f"pcr{p}".encode()).hexdigest() for p in vq.REQUIRED_PCRS}
    return {"schema": "arda.verdict_request.v16", "generation": 16,
            "host": {"ek_pub_sha256": "11" * 32, "ak_pub_sha256": "22" * 32, "ak_pub_pem": "-----BEGIN PUBLIC KEY-----\nTEST\n-----END PUBLIC KEY-----\n"},
            "round": rnd, "manifest": {"manifest_id": "gen16-test", "manifest_digest": "33" * 32},
            "attestation_timestamp": "2026-12-15T14:59:00Z",
            "quote": {"attest_b64": "AA==", "signature_b64": "AA==", "sig_alg": "ecdsa-p256-sha256",
                      "qualifying_data": vq.quote_qualifying_data(rnd["nonce"])},
            "pcrs": {"bank": "sha256", "values": pcrs, "pcr_digest": "44" * 32},
            "event_log_sha256": "55" * 32, "chain_hash": "66" * 32, "boot_measurement": "77" * 32,
            "software_binding": {"release_id": "gen16-boot-r1", "boot_deployment_fields_sha256": "88" * 32},
            "ek_chain": {"result": "verified", "ek_cert_sha256": "99" * 32},
            "local_verdict": {"ok": True, "production_ready": True, "failures": []},
            "policy": {"baseline_sha256": "aa" * 32, "enrollment_sha256": "bb" * 32, "quorum_policy_sha256": psha, "tier": tier}}


def grade(fx, votes, **kw):
    kw.setdefault("allow_test_schemes", True)
    return vq.grade_quorum(fx.request, votes, fx.policy, NOW + timedelta(seconds=60), **kw)


class Routine(unittest.TestCase):
    def setUp(self):
        self.fx = Fixture()

    def test_two_of_three_green(self):
        c = grade(self.fx, [self.fx.vote("acer"), self.fx.vote("hf")])
        self.assertEqual(c["outcome"], "green", c["reasons"])
        self.assertEqual(c["approvals"], ["acer", "hf"])
        self.assertEqual(len(c["certificate_digest"]), 64)

    def test_three_of_three_green(self):
        c = grade(self.fx, [self.fx.vote(w) for w in ("acer", "hf", "gh")])
        self.assertEqual(c["outcome"], "green")

    def test_one_vote_insufficient(self):
        self.assertEqual(grade(self.fx, [self.fx.vote("hf")])["outcome"], "insufficient")

    def test_reject_vetoes(self):
        c = grade(self.fx, [self.fx.vote("acer"), self.fx.vote("hf"), self.fx.vote("gh", "reject")])
        self.assertEqual(c["outcome"], "contested")

    def test_abstain_neither_counts_nor_vetoes(self):
        c = grade(self.fx, [self.fx.vote("acer"), self.fx.vote("gh", "abstain")])
        self.assertEqual(c["outcome"], "insufficient"); self.assertEqual(c["abstains"], ["gh"])

    def test_duplicate_identical_vote_counts_once(self):
        v = self.fx.vote("acer")
        c = grade(self.fx, [v, v])
        self.assertEqual(c["outcome"], "insufficient"); self.assertEqual(c["approvals"], ["acer"])

    def test_equivocation_discards_witness(self):
        a = self.fx.vote("acer"); b = self.fx.vote("acer", seq=2)
        c = grade(self.fx, [a, b, self.fx.vote("hf")])
        self.assertEqual(c["equivocating"], ["acer"]); self.assertEqual(c["outcome"], "insufficient")

    def test_equivocation_across_gradings_via_cache(self):
        cache = vq.ReplayCache()
        grade(self.fx, [self.fx.vote("acer"), self.fx.vote("hf")], cache=cache)
        c = grade(self.fx, [self.fx.vote("acer", seq=9), self.fx.vote("hf")], cache=cache)
        self.assertIn("acer", c["equivocating"]); self.assertEqual(c["outcome"], "insufficient")

    def test_bad_signature(self):
        v = self.fx.vote("acer"); v["decision"] = "approve"; v["seq"] = 5  # mutate after signing
        c = grade(self.fx, [v, self.fx.vote("hf")])
        self.assertEqual(c["invalid"][0]["reason"], "bad_signature"); self.assertEqual(c["outcome"], "insufficient")

    def test_request_digest_mismatch_on_tampered_pcr(self):
        tampered = copy.deepcopy(self.fx.request); tampered["pcrs"]["values"]["7"] = "00" * 32
        c = grade(self.fx, [self.fx.vote("acer", request=tampered), self.fx.vote("hf", request=tampered)])
        self.assertEqual({i["reason"] for i in c["invalid"]}, {"request_digest_mismatch"})
        self.assertEqual(c["outcome"], "insufficient")

    def test_wrong_round_nonce(self):
        c = grade(self.fx, [self.fx.vote("acer", nonce="ff" * 32), self.fx.vote("hf")])
        self.assertEqual(c["invalid"][0]["reason"], "round_mismatch")

    def test_expired_vote(self):
        c = vq.grade_quorum(self.fx.request, [self.fx.vote("acer"), self.fx.vote("hf")], self.fx.policy,
                            NOW + timedelta(seconds=630 + 121), allow_test_schemes=True)
        self.assertEqual({i["reason"] for i in c["invalid"]}, {"vote_expired"})

    def test_vote_ttl_too_long(self):
        c = grade(self.fx, [self.fx.vote("acer", expires_at=vq.fmt_time(NOW + timedelta(hours=2))), self.fx.vote("hf")])
        self.assertEqual(c["invalid"][0]["reason"], "vote_ttl")

    def test_issued_before_round(self):
        c = grade(self.fx, [self.fx.vote("acer", issued_at=vq.fmt_time(NOW - timedelta(seconds=600)),
                                         expires_at=vq.fmt_time(NOW + timedelta(seconds=200))), self.fx.vote("hf")])
        self.assertEqual(c["invalid"][0]["reason"], "issued_outside_round")

    def test_unknown_witness_and_wrong_key(self):
        v = self.fx.vote("acer", witness_id="mallory")
        w = self.fx.vote("hf", key_id="00" * 32)
        c = grade(self.fx, [v, w])
        self.assertEqual(sorted(i["reason"] for i in c["invalid"]), ["key_id_mismatch", "unknown_witness"])

    def test_policy_mismatch(self):
        c = grade(self.fx, [self.fx.vote("acer", quorum_policy_sha256="00" * 32), self.fx.vote("hf")])
        self.assertEqual(c["invalid"][0]["reason"], "policy_mismatch")

    def test_test_scheme_refused_by_default(self):
        c = grade(self.fx, [self.fx.vote("acer"), self.fx.vote("gh")], allow_test_schemes=False)
        self.assertEqual(c["invalid"][0]["reason"], "scheme_unavailable:test-hmac-sha256")
        self.assertEqual(c["outcome"], "insufficient")

    def test_approve_with_failed_check_invalid(self):
        c = grade(self.fx, [self.fx.vote("acer", checks=[{"name": "x", "result": "fail"}]), self.fx.vote("hf")])
        self.assertEqual(c["invalid"][0]["reason"], "approve_with_failed_check")

    def test_unknown_vote_field_invalid(self):
        c = grade(self.fx, [self.fx.vote("acer", extra=1), self.fx.vote("hf")])
        self.assertTrue(c["invalid"][0]["reason"].startswith("vote_unknown_fields"))

    def test_witness_key_expired(self):
        for w in self.fx.policy["witnesses"]:
            if w["witness_id"] == "acer":
                w["not_after"] = "2026-12-01T00:00:00Z"
        self.fx.request["policy"]["quorum_policy_sha256"] = vq.policy_sha256(self.fx.policy)
        c = grade(self.fx, [self.fx.vote("acer"), self.fx.vote("hf")])
        self.assertEqual(c["invalid"][0]["reason"], "witness_key_expired")

    def test_same_domain_not_enough(self):
        fx = Fixture(domains={"acer": "lan", "hf": "lan", "gh": "github"})
        self.assertEqual(grade(fx, [fx.vote("acer"), fx.vote("hf")])["reasons"], ["too_few_domains"])


class RequestChecks(unittest.TestCase):
    def setUp(self):
        self.fx = Fixture()

    def test_v15_request_rejected(self):
        r = copy.deepcopy(self.fx.request); r["schema"] = "arda.verdict_request.v15"; self.fx.request = r
        self.assertEqual(grade(self.fx, [])["outcome"], "invalid_request")

    def test_quote_not_bound_to_nonce(self):
        self.fx.request["quote"]["qualifying_data"] = "00" * 32
        self.assertIn("quote_not_bound_to_round_nonce", grade(self.fx, [])["reasons"])

    def test_missing_pcr(self):
        del self.fx.request["pcrs"]["values"]["9"]
        self.assertIn("pcrs_missing:9", grade(self.fx, [])["reasons"])

    def test_request_pins_other_policy(self):
        self.fx.request["policy"]["quorum_policy_sha256"] = "00" * 32
        self.assertIn("request_policy_sha_mismatch", grade(self.fx, [])["reasons"])

    def test_nonce_reuse_across_rounds(self):
        cache = vq.ReplayCache(); cache.record_nonce(self.fx.round["nonce"], "r16-other-round", NOW)
        self.assertEqual(grade(self.fx, [], cache=cache)["reasons"], ["round_nonce_reused"])

    def test_floats_rejected(self):
        with self.assertRaises(vq.QuorumError):
            vq.canonical({"a": 1.5})

    def test_gen15_projection_subset(self):
        p = vq.gen15_projection(self.fx.request)
        self.assertEqual(set(p), {"manifest_id", "manifest_digest", "attestation_timestamp", "ok", "production_ready", "failures"})

    def test_canonical_is_order_independent(self):
        a = {"b": 1, "a": {"y": 2, "x": [1, "z"]}}
        b = json.loads(json.dumps(a)); b = {"a": {"x": [1, "z"], "y": 2}, "b": 1}
        self.assertEqual(vq.canonical(a), vq.canonical(b))


class Admission(unittest.TestCase):
    def setUp(self):
        self.fx = Fixture(tier="admission", k=3, required=("acer",))
        self.fx.policy["min_distinct_domains"] = 3
        self.fx.request["policy"]["quorum_policy_sha256"] = vq.policy_sha256(self.fx.policy)

    def test_three_of_four_with_acer_green(self):
        c = grade(self.fx, [self.fx.vote(w) for w in ("acer", "hf", "cf")])
        self.assertEqual(c["outcome"], "green", c["reasons"]); self.assertTrue(c["anchor_required"])

    def test_without_required_acer_insufficient(self):
        c = grade(self.fx, [self.fx.vote(w) for w in ("hf", "gh", "cf")])
        self.assertEqual(c["outcome"], "insufficient"); self.assertEqual(c["missing_required"], ["acer"])

    def test_hss_scheme_injected_verifier(self):
        # cf uses ed25519 in this fixture; prove injected verifiers override and are consulted
        calls = []
        def fake(pub, msg, sig):
            calls.append(1); return False
        c = grade(self.fx, [self.fx.vote(w) for w in ("acer", "hf", "cf")], verifiers={"ed25519": fake})
        self.assertEqual(c["outcome"], "insufficient"); self.assertEqual(len(calls), 3)


class PolicyAndCache(unittest.TestCase):
    def test_policy_k_bounds(self):
        fx = Fixture(); fx.policy["k"] = 1
        with self.assertRaises(vq.QuorumError):
            vq.validate_policy(fx.policy)

    def test_policy_key_id_must_match(self):
        fx = Fixture(); fx.policy["witnesses"][0]["key_id"] = "00" * 32
        with self.assertRaises(vq.QuorumError):
            vq.validate_policy(fx.policy)

    def test_cache_persists(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "replay.json")
            c = vq.ReplayCache(p); c.record_vote("acer", "r16-x-round", "ab" * 32, NOW); c.save(NOW)
            self.assertEqual(vq.ReplayCache(p).seen_vote("acer", "r16-x-round"), "ab" * 32)
            c2 = vq.ReplayCache(p); c2.save(NOW + timedelta(days=31))
            self.assertIsNone(vq.ReplayCache(p).seen_vote("acer", "r16-x-round"))


if __name__ == "__main__":
    unittest.main()
