"""Offline tests for the reference witness core: synthetic TPM quote signed by a throwaway P-256 key."""
import base64, copy, hashlib, os, struct, sys, unittest
from datetime import datetime, timedelta, timezone
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "witnesses", "common"))
import witness_core as wc  # noqa: E402
vq = wc.vq
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

NOW = datetime(2026, 12, 15, 15, 0, 0, tzinfo=timezone.utc)
PCRS = [0, 1, 4, 7, 8, 9, 11]


def build_attest(extra: bytes, pcrs, digest: bytes) -> bytes:
    bits = bytearray(3)
    for p in pcrs:
        bits[p // 8] |= 1 << (p % 8)
    b = struct.pack(">IH", wc.TPM_GENERATED_VALUE, wc.TPM_ST_ATTEST_QUOTE)
    b += struct.pack(">H", 4) + b"\x00\x0b\xaa\xbb"
    b += struct.pack(">H", len(extra)) + extra
    b += struct.pack(">QIIB", 123, 1, 0, 1) + struct.pack(">Q", 7)
    b += struct.pack(">I", 1) + struct.pack(">HB", wc.TPM_ALG_SHA256, 3) + bytes(bits)
    b += struct.pack(">H", len(digest)) + digest
    return b


class Core(unittest.TestCase):
    def setUp(self):
        self.ak = ec.generate_private_key(ec.SECP256R1())
        pem = self.ak.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
        vals = {str(p): hashlib.sha256(f"pcr{p}".encode()).hexdigest() for p in PCRS}
        nonce = "ab" * 32
        rnd = {"round_id": "r16-test-round-01", "nonce": nonce, "issued_at": vq.fmt_time(NOW), "expires_at": vq.fmt_time(NOW + timedelta(seconds=900))}
        digest = bytes.fromhex(wc.pcr_digest(vals, PCRS))
        attest = build_attest(bytes.fromhex(vq.quote_qualifying_data(nonce)), PCRS, digest)
        sig = self.ak.sign(attest, ec.ECDSA(hashes.SHA256()))
        self.pins = wc.Pins(ak_pub_pem=pem, baseline=dict(vals), baseline_sha256="aa" * 32, release_id="gen16-boot-r1",
                            boot_deployment_fields_sha256="88" * 32, enrollment_sha256="bb" * 32,
                            quorum_policy_sha256="cc" * 32, ek_pub_sha256="11" * 32)
        self.req = {"schema": "arda.verdict_request.v16", "generation": 16,
                    "host": {"ek_pub_sha256": "11" * 32, "ak_pub_sha256": hashlib.sha256(pem.encode()).hexdigest(), "ak_pub_pem": pem},
                    "round": rnd, "manifest": {"manifest_id": "m", "manifest_digest": "33" * 32},
                    "attestation_timestamp": vq.fmt_time(NOW),
                    "quote": {"attest_b64": base64.b64encode(attest).decode(), "signature_b64": base64.b64encode(sig).decode(),
                              "sig_alg": "ecdsa-p256-sha256", "qualifying_data": vq.quote_qualifying_data(nonce)},
                    "pcrs": {"bank": "sha256", "values": vals, "pcr_digest": digest.hex()},
                    "event_log_sha256": "55" * 32, "chain_hash": "66" * 32, "boot_measurement": "77" * 32,
                    "software_binding": {"release_id": "gen16-boot-r1", "boot_deployment_fields_sha256": "88" * 32},
                    "ek_chain": {"result": "verified", "ek_cert_sha256": "99" * 32},
                    "local_verdict": {"ok": True, "production_ready": True, "failures": []},
                    "policy": {"baseline_sha256": "aa" * 32, "enrollment_sha256": "bb" * 32, "quorum_policy_sha256": "cc" * 32, "tier": "routine"}}

    def failed(self, req=None, **kw):
        return [c["name"] for c in wc.check_request(req or self.req, self.pins, NOW + timedelta(seconds=10), **kw) if c["result"] != "pass"]

    def test_all_pass(self):
        self.assertEqual(self.failed(), [])

    def test_parse_quote(self):
        info = wc.parse_quote(base64.b64decode(self.req["quote"]["attest_b64"]))
        self.assertEqual(info["selection"][wc.TPM_ALG_SHA256], PCRS)

    def test_raw_rs_signature_accepted(self):
        from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
        r, s = decode_dss_signature(base64.b64decode(self.req["quote"]["signature_b64"]))
        self.req["quote"]["signature_b64"] = base64.b64encode(r.to_bytes(32, "big") + s.to_bytes(32, "big")).decode()
        self.assertEqual(self.failed(), [])

    def test_wrong_ak_fails(self):
        other = ec.generate_private_key(ec.SECP256R1())
        attest = base64.b64decode(self.req["quote"]["attest_b64"])
        self.req["quote"]["signature_b64"] = base64.b64encode(other.sign(attest, ec.ECDSA(hashes.SHA256()))).decode()
        self.assertEqual(self.failed(), ["quote_signature"])

    def test_pcr_value_tamper(self):
        self.req["pcrs"]["values"]["7"] = "00" * 32
        self.assertEqual(sorted(self.failed()), ["pcr_baseline", "quote_pcr_digest"])

    def test_baseline_drift(self):
        self.pins.baseline["11"] = "ff" * 32
        self.assertEqual(self.failed(), ["pcr_baseline"])

    def test_quote_from_other_round(self):
        self.req["round"]["nonce"] = "cd" * 32
        self.req["quote"]["qualifying_data"] = vq.quote_qualifying_data("cd" * 32)
        self.assertEqual(self.failed(), ["quote_nonce_bound"])

    def test_stale_round(self):
        out = [c["name"] for c in wc.check_request(self.req, self.pins, NOW + timedelta(hours=1)) if c["result"] != "pass"]
        self.assertEqual(out, ["round_fresh"])

    def test_replayed_round(self):
        seen = {(self.req["round"]["round_id"], self.req["round"]["nonce"])}
        self.assertEqual(self.failed(seen_rounds=seen), ["round_not_replayed"])

    def test_policy_and_release_pins(self):
        self.req["software_binding"]["release_id"] = "evil"
        self.req["policy"]["enrollment_sha256"] = "00" * 32
        self.assertEqual(sorted(self.failed()), ["enrollment_pinned", "software_binding"])

    def test_vote_round_trip_through_grader(self):
        sk = Ed25519PrivateKey.generate()
        pub = sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        sk2 = Ed25519PrivateKey.generate()
        pub2 = sk2.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        mk = lambda wid, cls, dom, p: {"witness_id": wid, "witness_class": cls, "failure_domain": dom, "sig_scheme": "ed25519",
                                       "key_id": hashlib.sha256(p).hexdigest(), "public_key_b64": base64.b64encode(p).decode(),
                                       "required": False, "not_after": "2027-01-13T00:00:00Z"}
        policy = {"schema": "arda.quorum.policy.v1", "policy_id": "t", "tier": "routine", "k": 2, "min_distinct_domains": 2,
                  "reject_veto": True, "require_rekor": False, "round_ttl_s": 900, "max_clock_skew_s": 120, "max_vote_ttl_s": 900,
                  "witnesses": [mk("hf", "cloud-space", "huggingface", pub), mk("gh", "ci-workflow", "github", pub2)]}
        psha = vq.policy_sha256(policy)
        self.req["policy"]["quorum_policy_sha256"] = psha; self.pins.quorum_policy_sha256 = psha
        t = NOW + timedelta(seconds=10)
        votes = [wc.build_vote(self.req, wc.check_request(self.req, self.pins, t), witness_id="hf", witness_class="cloud-space",
                               key_id=policy["witnesses"][0]["key_id"], sig_scheme="ed25519", seq=1, now=t, sign=sk.sign),
                 wc.build_vote(self.req, wc.check_request(self.req, self.pins, t), witness_id="gh", witness_class="ci-workflow",
                               key_id=policy["witnesses"][1]["key_id"], sig_scheme="ed25519", seq=1, now=t, sign=sk2.sign)]
        cert = vq.grade_quorum(self.req, votes, policy, t + timedelta(seconds=5))
        self.assertEqual(cert["outcome"], "green", cert)
        # a tampered PCR makes the witness reject -> veto
        bad = copy.deepcopy(self.req); bad["pcrs"]["values"]["0"] = "00" * 32
        v = wc.build_vote(bad, wc.check_request(bad, self.pins, t), witness_id="hf", witness_class="cloud-space",
                          key_id=policy["witnesses"][0]["key_id"], sig_scheme="ed25519", seq=2, now=t, sign=sk.sign)
        self.assertEqual(v["decision"], "reject")


if __name__ == "__main__":
    unittest.main()
