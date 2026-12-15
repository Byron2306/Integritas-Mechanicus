"""Pieces 3 + 5: Acer-side nonce, own quote check (real Lenovo quote), own EK chain (real Pluton chain), own
baseline, AK MakeCredential/ActivateCredential proof, and the patched verifier service end to end."""
import base64
import hashlib
import json
import os
import shutil
import struct
import tempfile
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import _harness as H

H.support_modules()
Q = H.load("tpm_quote_verify", H.PATCHED / "tpm_quote_verify.py")
S = H.load("verifier_session", H.PATCHED / "verifier_session.py")
REAL = json.loads((H.HERE / "fixtures" / "lenovo-real-quote-20261215.json").read_text())
EKFIX = H.ROOT.parent.parent / "gen15" / "gradefix" / "tests" / "fixtures" / "lenovo-ek"


def b(x):
    return base64.b64decode(x)


# ------------------------------------------------------------------ synthetic TPM objects (for gen16 selections)
def tpm2b_rsa_public(key, *, signing=True):
    n = key.public_key().public_numbers().n.to_bytes(256, "big")
    if signing:
        params = struct.pack(">H", 0x0010) + struct.pack(">HH", 0x0014, 0x000B)  # sym NULL, RSASSA-SHA256
    else:
        params = struct.pack(">HHH", 0x0006, 128, 0x0043) + struct.pack(">H", 0x0010)  # AES-128-CFB, scheme NULL
    tpmt = struct.pack(">HHI", 0x0001, 0x000B, 0x00050072) + struct.pack(">H", 0) + params + struct.pack(">HI", 2048, 0) + struct.pack(">H", len(n)) + n
    return struct.pack(">H", len(tpmt)) + tpmt


def make_attest(selection, pcr_values, nonce_hex, qualified_signer=b"\x00\x0b" + b"\x11" * 32, reset_count=124):
    sel = []
    for bank, idx in Q.selection_from_string(selection):
        bitmap = bytearray(3)
        for i in idx:
            bitmap[i // 8] |= 1 << (i % 8)
        sel.append(struct.pack(">HB", Q._BANK_IDS[bank], 3) + bytes(bitmap))
    digest = bytes.fromhex(Q.expected_pcr_digest(selection, pcr_values))
    extra = bytes.fromhex(nonce_hex)
    return (struct.pack(">IH", Q.TPM_GENERATED_VALUE, Q.TPM_ST_ATTEST_QUOTE)
            + struct.pack(">H", len(qualified_signer)) + qualified_signer
            + struct.pack(">H", len(extra)) + extra
            + struct.pack(">QIIB", 42, reset_count, 0, 1) + struct.pack(">Q", 0x20240101)
            + struct.pack(">I", len(sel)) + b"".join(sel)
            + struct.pack(">H", len(digest)) + digest)


def sign_attest(key, attest):
    sig = key.sign(attest, padding.PKCS1v15(), hashes.SHA256())
    return struct.pack(">HH", 0x0014, 0x000B) + struct.pack(">H", len(sig)) + sig


class RealLenovoQuote(unittest.TestCase):
    def check(self, **over):
        args = dict(attest=b(REAL["quote_blob_b64"]), signature=b(REAL["signature_blob_b64"]), ak_public=b(REAL["ak_public_b64"]),
                    expected_nonce_hex=REAL["nonce"], expected_selection=REAL["pcr_selection"], pcr_values=REAL["pcr_values"],
                    ek_public_tpm2b=b(REAL["ek_public_b64"]))
        args.update(over)
        return Q.verify_quote(**args)

    def test_real_quote_verifies_in_python(self):
        r = self.check()
        self.assertTrue(r["ok"], r["reasons"])
        self.assertTrue(r["signature_valid"])
        self.assertTrue(r["qualified_signer_matches_ek_parent"])
        self.assertTrue(r["ak_name"].startswith("000b"))
        self.assertGreater(r["attest"]["clock_info"]["reset_count"], 0)

    def test_real_quote_rejects_tampering(self):
        self.assertIn("pcr_digest_mismatch", self.check(pcr_values=dict(REAL["pcr_values"], **{"7": "00" * 32}))["reasons"])
        self.assertIn("nonce_mismatch", self.check(expected_nonce_hex="00" * 16)["reasons"])
        self.assertIn("pcr_selection_mismatch", self.check(expected_selection="sha256:0,1,4,7,8,9,11")["reasons"])
        sig = bytearray(b(REAL["signature_blob_b64"]))
        sig[-1] ^= 1
        self.assertIn("signature_invalid:InvalidSignature", self.check(signature=bytes(sig))["reasons"])
        other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.assertFalse(self.check(ak_public=tpm2b_rsa_public(other))["ok"])


@unittest.skipUnless(EKFIX.is_dir(), "gen15 Lenovo EK fixtures not present")
class RealEkChain(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        for src, dst in (("microsoft-pluton-root-ca-2021.crt", "microsoft-pluton-root-ca-2021.pem"),
                         ("microsoft-pluton-policy-ca-a.crt", "microsoft-pluton-policy-ca-a.pem"),
                         ("pluton-factory-device.crt", "pluton-factory-device.pem")):
            shutil.copy(EKFIX / "trust" / src, os.path.join(self.tmp.name, dst))

    def tearDown(self):
        self.tmp.cleanup()

    def test_verifier_checks_chain_with_its_own_anchors(self):
        r = S.check_ek_chain((EKFIX / "ek-cert-0x01c00002.der").read_bytes(), [(EKFIX / "device-ekica.der").read_bytes()],
                             (EKFIX / "ek-public.tpm2b").read_bytes(), self.tmp.name)
        self.assertTrue(r["ok"], r)
        self.assertTrue(r["spki_match"])

    def test_wrong_ek_public_fails_spki(self):
        other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        r = S.check_ek_chain((EKFIX / "ek-cert-0x01c00002.der").read_bytes(), [(EKFIX / "device-ekica.der").read_bytes()],
                             tpm2b_rsa_public(other, signing=False), self.tmp.name)
        self.assertFalse(r["ok"])

    def test_missing_anchor_fails(self):
        os.unlink(os.path.join(self.tmp.name, "microsoft-pluton-root-ca-2021.pem"))
        r = S.check_ek_chain((EKFIX / "ek-cert-0x01c00002.der").read_bytes(), [(EKFIX / "device-ekica.der").read_bytes()],
                             (EKFIX / "ek-public.tpm2b").read_bytes(), self.tmp.name)
        self.assertFalse(r["ok"])


def config(tmp, **over):
    raw = {"verifier_id": "arda-acer-r15-20261016", "pcr_policy_path": os.path.join(tmp, "policy.json"),
           "pcr_baseline_path": os.path.join(tmp, "baseline.json"), "ek_trust_dir": tmp,
           "require_session": True, "require_ak_credential": True}
    raw.update(over)
    path = os.path.join(tmp, "verifier.json")
    Path(path).write_text(json.dumps(raw))
    return S.load_verifier_config(path)


class SessionProtocol(unittest.TestCase):
    """Full challenge -> activate (simulated) -> quote -> verify, with a synthetic AK/EK and gen16 PCR selection."""

    SEL = "sha256:0,1,2,3,4,5,6,7,8,9,11,14"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cfg = config(self.tmp.name)
        self.store = S.SessionStore(ttl=300)
        self.ak = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.ek = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.ak_pub = tpm2b_rsa_public(self.ak)
        self.ek_pub = tpm2b_rsa_public(self.ek, signing=False)
        self.made = {}

        def fake_makecredential(ek, name, secret):
            self.made.update(ek=ek, name=name, secret=secret)  # what activatecredential would recover on the TPM
            return b"credential-blob"

        self.challenge = S.issue_challenge(
            self.store, self.cfg,
            {"ak_public_tpm2b_b64": base64.b64encode(self.ak_pub).decode(), "ek_public_tpm2b_b64": base64.b64encode(self.ek_pub).decode()},
            makecredential=fake_makecredential, ek_chain_checker=lambda *a: {"ok": True, "anchor": "pinned"})

    def tearDown(self):
        self.tmp.cleanup()

    def evidence(self, nonce=None, pcrs=None, signer=None):
        nonce = nonce or self.challenge["nonce"]
        pcrs = pcrs or H.GEN16_PCRS
        qn = Q.ak_qualified_name_under_ek(self.ek_pub[2:], self.ak_pub[2:])
        attest = make_attest(self.SEL, pcrs, nonce, qualified_signer=qn)
        sig = sign_attest(signer or self.ak, attest)
        ev = H.evidence(self.SEL, pcrs)
        ev["tpm_pcr_quote"].update(nonce=nonce, quote_blob_b64=base64.b64encode(attest).decode(),
                                   signature_blob_b64=base64.b64encode(sig).decode(),
                                   ak_public_b64=base64.b64encode(self.ak_pub).decode(),
                                   ak_public_tpm2b_b64=base64.b64encode(self.ak_pub).decode(),
                                   ek_public_b64=base64.b64encode(self.ek_pub).decode())
        ev["file_hashes"].update({"04_tpm_quote.bin": hashlib.sha256(attest).hexdigest(), "04_tpm_quote_sig.bin": hashlib.sha256(sig).hexdigest()})
        ev["chain_hash"] = hashlib.sha256("".join(v for _, v in sorted(ev["file_hashes"].items())).encode()).hexdigest()
        return ev, attest

    def proof(self, attest, nonce=None):
        return S.credential_proof(self.made["secret"], nonce or self.challenge["nonce"], hashlib.sha256(attest).hexdigest())

    def verify(self, ev, proof, session_id=None):
        return S.verify_with_session(self.store, self.cfg, session_id=session_id or self.challenge["session_id"],
                                     credential_proof_hex=proof, evidence_bundle=ev, pcr_policy_selection=self.SEL)

    def test_challenge_shape(self):
        self.assertEqual(len(self.challenge["nonce"]), 32)
        self.assertEqual(self.made["name"], Q.tpm_name(self.ak_pub[2:]).hex())
        self.assertEqual(self.challenge["credential_blob_b64"], base64.b64encode(b"credential-blob").decode())
        self.assertNotIn("secret", json.dumps(self.challenge))

    def test_happy_path(self):
        ev, attest = self.evidence()
        out = self.verify(ev, self.proof(attest))
        self.assertEqual(out["failures"], [])
        self.assertTrue(out["quote_check"]["ok"])
        self.assertTrue(out["quote_check"]["qualified_signer_matches_ek_parent"])
        self.assertTrue(out["ak_credential"]["ok"])

    def test_session_single_use_and_expiry(self):
        ev, attest = self.evidence()
        self.verify(ev, self.proof(attest))
        self.assertIn("verifier_session_unknown_or_used", self.verify(ev, self.proof(attest))["failures"])
        self.assertIn("verifier_session_missing", S.verify_with_session(self.store, self.cfg, session_id=None, credential_proof_hex=None,
                                                                          evidence_bundle=ev, pcr_policy_selection=self.SEL)["failures"])
        clock = [time.time()]
        store = S.SessionStore(ttl=1, clock=lambda: clock[0])
        cfg = config(self.tmp.name, session_ttl_seconds=1)
        ch = S.issue_challenge(store, cfg, {"ak_public_tpm2b_b64": base64.b64encode(self.ak_pub).decode(),
                                            "ek_public_tpm2b_b64": base64.b64encode(self.ek_pub).decode()},
                               makecredential=lambda *a: b"x", ek_chain_checker=lambda *a: {"ok": True})
        clock[0] += 5
        self.assertEqual(store.pop(ch["session_id"])[1], "verifier_session_expired")

    def test_attester_nonce_rejected(self):
        ev, attest = self.evidence(nonce="ab" * 16)
        out = self.verify(ev, self.proof(attest, nonce="ab" * 16))
        self.assertIn("verifier_nonce_mismatch", out["failures"])
        self.assertIn("verifier_quote_check_failed", out["failures"])

    def test_wrong_proof_or_other_tpm_rejected(self):
        ev, attest = self.evidence()
        self.assertIn("verifier_ak_credential_unproven", self.verify(ev, "00" * 32)["failures"])

    def test_quote_signed_by_other_key_rejected(self):
        other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        ev, attest = self.evidence(signer=other)
        out = self.verify(ev, self.proof(attest))
        self.assertIn("verifier_quote_check_failed", out["failures"])

    def test_swapped_ak_in_evidence_rejected(self):
        ev, attest = self.evidence()
        other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        ev["tpm_pcr_quote"]["ak_public_tpm2b_b64"] = base64.b64encode(tpm2b_rsa_public(other)).decode()
        self.assertIn("verifier_ak_differs_from_challenge", self.verify(ev, self.proof(attest))["failures"])

    def test_ek_chain_failure_propagates(self):
        store = S.SessionStore()
        ch = S.issue_challenge(store, self.cfg, {"ak_public_tpm2b_b64": base64.b64encode(self.ak_pub).decode(),
                                                 "ek_public_tpm2b_b64": base64.b64encode(self.ek_pub).decode()},
                               makecredential=lambda *a: b"x", ek_chain_checker=lambda *a: {"ok": False, "reason": "anchor_pin_mismatch"})
        ev, attest = self.evidence(nonce=ch["nonce"])
        out = S.verify_with_session(store, self.cfg, session_id=ch["session_id"], credential_proof_hex=None,
                                    evidence_bundle=ev, pcr_policy_selection=self.SEL)
        self.assertIn("verifier_ek_chain_unverified", out["failures"])

    def test_broken_config_fails_closed(self):
        path = os.path.join(self.tmp.name, "bad.json")
        Path(path).write_text(json.dumps({"verifier_id": "x"}))
        with self.assertRaises(S.VerifierConfigError):
            S.load_verifier_config(path)


@unittest.skipUnless(shutil.which("tpm2_makecredential") or shutil.which("tpm2"), "tpm2-tools not installed")
class RealMakeCredential(unittest.TestCase):
    def test_makecredential_without_tpm(self):
        ak_name = Q.tpm_name(b(REAL["ak_public_b64"])[2:]).hex()
        blob = S.make_credential(b(REAL["ek_public_b64"]), ak_name, os.urandom(32))
        self.assertGreater(len(blob), 256)


class VerifierServiceEndToEnd(unittest.TestCase):
    """The patched FastAPI handlers called directly: own baseline/policy, ignored attester inputs, signed v2 verdict."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = self.tmp.name
        Path(t, "policy.json").write_text(json.dumps(H.gen16_policy_dict()))
        Path(t, "baseline.json").write_text(json.dumps({"pcrs": H.GEN16_PCRS}))
        config(t)
        G = H.gate()
        gate_obj = G.Phase4AttestationGate()
        self.now = datetime.now(timezone.utc)

        def gate_factory(manifest, envelope, witness, evidence, baseline, rq, aao, amb, rvn, rsig):
            return gate_obj.evaluate(manifest, envelope, witness, evidence, baseline, rq, aao, amb, rvn, False)

        self.V = H.verifier_service(gate_factory)
        key = Ed25519PrivateKey.generate()
        kp = os.path.join(t, "acer-test.key")  # throwaway test key in a temp dir
        Path(kp).write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        self.env = {"ARDA_VERIFIER_CONFIG": os.path.join(t, "verifier.json"), "ARDA_VERIFIER_PRIVATE_KEY": kp,
                    "ARDA_VERIFIER_KEY_ID": "arda-acer-r15-20261016", "ARDA_VERIFIER_ID": "arda-acer-r15-20261016"}
        self.old = {k: os.environ.get(k) for k in list(self.env) + ["ARDA_PCR_POLICY_PATH"]}
        os.environ.update(self.env)
        self.proto = SessionProtocol("test_happy_path")
        self.proto.setUp()
        self.V.SESSIONS = self.proto.store
        self.proto.cfg = S.load_verifier_config()

    def tearDown(self):
        for k, v in self.old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self.proto.tearDown()
        self.tmp.cleanup()

    def request(self, ev, proof, **extra):
        return self.V.Phase4VerifyRequest(
            manifest={"manifest_id": "m"}, attestation_envelope={"payload": {"timestamp": self.now.isoformat(), "boot_context": {}}},
            evidence_bundle=ev, session_id=self.proto.challenge["session_id"], credential_proof=proof,
            require_verifier_nonce=True, require_tpm_quote_verification=True, require_sigstore=False,
            allow_attested_only_boot=False, allow_missing_boot_measurement_for_live_proof=False,
            manifest_path=None, attestation_envelope_path=None, evidence_bundle_path=None, quote_verification=None,
            quote_verification_path=None, pcr_baseline=extra.get("pcr_baseline"), pcr_baseline_path=None)

    def test_end_to_end_signed_v2_with_own_baseline(self):
        ev, attest = self.proto.evidence()
        ev["quote_verification"] = {"ok": True, "source": "attester-claims-ok"}
        bogus_baseline = {"pcrs": {k: "00" * 32 for k in H.GEN16_PCRS}}
        resp = self.V.verify_phase4(self.request(ev, self.proto.proof(attest), pcr_baseline=bogus_baseline))
        gate = resp["gate"]
        self.assertEqual(gate["failures"], [], gate["failures"])
        self.assertEqual(sorted(gate["verifier_checks"]["ignored_attester_inputs"]), ["pcr_baseline", "quote_verification"])
        verdict = resp["signed_verdict"]
        self.assertEqual(verdict["verification_material"]["key_id"], "arda-acer-r15-20261016")
        es = verdict["evidence_summary"]
        self.assertEqual(es["quote"]["verified_by"], "verifier")
        self.assertEqual(es["quote"]["nonce_issuer"], "arda-acer-r15-20261016")
        self.assertEqual(es["quote"]["tpm_reset_count"], 124)
        self.assertTrue(es["ak"]["credential_activated"])
        self.assertTrue(es["ek"]["chain_verified"])
        VE = H.support_modules()
        pins = {"arda-acer-r15-20261016": verdict["verification_material"]["public_key"]}
        self.assertTrue(VE.verify_signed_verdict(verdict, pins)["ok"])

    def test_pcr_drift_against_acer_baseline_fails_even_if_attester_sends_matching_baseline(self):
        drift = dict(H.GEN16_PCRS, **{"9": H.hexval("new-initrd")})
        ev, attest = self.proto.evidence(pcrs=drift)
        resp = self.V.verify_phase4(self.request(ev, self.proto.proof(attest), pcr_baseline={"pcrs": drift}))
        self.assertIn("local_evidence_pcr_mismatch", resp["gate"]["failures"])
        self.assertFalse(resp["signed_verdict"]["ok"])

    def test_missing_session_fails(self):
        ev, attest = self.proto.evidence()
        req = self.request(ev, self.proto.proof(attest))
        req.session_id = None
        resp = self.V.verify_phase4(req)
        self.assertIn("verifier_session_missing", resp["gate"]["failures"])
        self.assertFalse(resp["gate"]["ok"])


if __name__ == "__main__":
    unittest.main()
