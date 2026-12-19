"""Piece 2: the signed verdict covers PCR values, quote, nonce, AK name, EK SPKI hash and boot id."""
import base64
import copy
import os
import tempfile
import unittest
from datetime import datetime, timezone

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import _harness as H

GEN16_SEL = "sha256:0,1,2,3,4,5,6,7,8,9,11,14"
NOW = datetime(2026, 12, 15, 12, 0, tzinfo=timezone.utc)


def gate_result(ev):
    G = H.gate()
    P = H.pcr_policy()
    g = G.Phase4AttestationGate()
    summary, failures = g._evaluate_local_evidence(ev, {"pcrs": H.GEN16_PCRS}, policy=P.parse_policy(H.gen16_policy_dict()), now=NOW)
    return {"ok": not failures, "manifest_id": "manifest-gen16", "manifest_digest": "sha256:" + "ab" * 32,
            "attestation_timestamp": NOW.isoformat(), "production_ready": False, "failures": failures,
            "local_evidence": summary, "pcr_policy": summary["pcr_evaluation"]["policy"]}


class RequestDigestV2(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.V = H.verifier_service()
        cls.VE = H.support_modules()
        cls.tmp = tempfile.TemporaryDirectory()
        key = Ed25519PrivateKey.generate()
        path = os.path.join(cls.tmp.name, "verifier.key")
        with open(path, "wb") as handle:  # test-only key in a temp dir, never committed
            handle.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        cls.signer = cls.V._Ed25519VerdictSigner(path, key_id="arda-acer-r15-20261016")
        cls.pins = {"arda-acer-r15-20261016": cls.signer.public_key_b64}

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def evidence(self):
        ev = H.evidence(GEN16_SEL, H.GEN16_PCRS)
        ev["tpm_pcr_quote"]["boot_id"] = "e2553048-0000-4000-8000-000000000001"
        ev["tpm_pcr_quote"]["ak_name"] = "000b" + "cd" * 32
        ev["chain_hash"] = ev["chain_hash"]
        return ev

    def signed(self, ev=None):
        ev = ev or self.evidence()
        return self.V._build_signed_verdict(gate_result(ev), self.signer, ev, nonce_issuer="arda-acer-r15-20261016")

    def test_payload_contains_all_bound_fields(self):
        verdict = self.signed()
        self.assertEqual(verdict["schema_version"], "arda.phase4.verifier_result.v2")
        summary = verdict["evidence_summary"]
        self.assertEqual(summary["pcr"]["values"]["8"], H.GEN16_PCRS["8"])
        self.assertEqual(summary["pcr"]["selection"], GEN16_SEL)
        self.assertEqual(summary["pcr"]["policy_id"], "gen16-pcr-0-1-4-7-8-9-11")
        self.assertEqual(summary["quote"]["nonce"], "ab" * 16)
        self.assertEqual(summary["quote"]["nonce_issuer"], "arda-acer-r15-20261016")
        self.assertTrue(summary["quote"]["attest_sha256"])
        self.assertEqual(summary["ak"]["name"], "000b" + "cd" * 32)
        self.assertEqual(summary["boot"]["boot_id"], "e2553048-0000-4000-8000-000000000001")
        self.assertIn("spki_sha256", summary["ek"])
        result = self.VE.verify_signed_verdict(verdict, self.pins)
        self.assertTrue(result["ok"], result["reasons"])

    def test_digest_changes_with_each_bound_field(self):
        base = self.signed()["request_digest"]
        mutations = {
            "pcr8": lambda ev: ev["tpm_pcr_quote"]["pcr_values"].__setitem__("8", H.hexval("x")),
            "nonce": lambda ev: ev["tpm_pcr_quote"].__setitem__("nonce", "cd" * 16),
            "quote": lambda ev: ev["tpm_pcr_quote"].__setitem__("quote_blob_b64", base64.b64encode(b"other").decode()),
            "ak_name": lambda ev: ev["tpm_pcr_quote"].__setitem__("ak_name", "000b" + "ee" * 32),
            "boot_id": lambda ev: ev["tpm_pcr_quote"].__setitem__("boot_id", "other-boot"),
            "chain_hash": lambda ev: ev.__setitem__("chain_hash", "00" * 32),
        }
        for name, mutate in mutations.items():
            ev = self.evidence()
            mutate(ev)
            self.assertNotEqual(self.signed(ev)["request_digest"], base, name)

    def test_tampering_with_signed_evidence_is_detected(self):
        verdict = self.signed()
        forged = copy.deepcopy(verdict)
        forged["evidence_summary"]["pcr"]["values"]["4"] = H.hexval("evil")
        self.assertIn("signature_invalid", self.VE.verify_signed_verdict(forged, self.pins)["reasons"])
        forged = copy.deepcopy(verdict)
        forged["verification_material"]["key_id"] = "arda-lenovo-r13-20261015"
        self.assertIn("verifier_key_not_pinned", self.VE.verify_signed_verdict(forged, self.pins)["reasons"])

    def test_v1_verdict_rejected_by_v2_checker(self):
        verdict = self.signed()
        verdict["schema_version"] = "arda.phase4.verifier_result.v1"
        self.assertFalse(self.VE.verify_signed_verdict(verdict, self.pins)["ok"])


if __name__ == "__main__":
    unittest.main()
