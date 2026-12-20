"""Comprehensive positive + negative/tamper unittest suite for ARDA clean-room crypto validation."""
from __future__ import annotations

import ast
import base64
import copy
import datetime
import json
import sys
import unittest
from pathlib import Path

CV_DIR = Path(__file__).resolve().parent.parent
FIX_DIR = CV_DIR / "fixtures"
if str(CV_DIR) not in sys.path:
    sys.path.insert(0, str(CV_DIR))

from cleanroom_hss_lms import HssLmsValidationError, parse_hss_public_key, verify_hss_signature
from cleanroom_quorum import (
    QuorumValidationError,
    canonical_json,
    compute_policy_sha256,
    openssl_version_tuple,
    parse_utc,
    verify_policy,
    verify_quorum_round,
    verify_slh_dsa_sha2_192s,
)
from cleanroom_rekor import (
    RekorValidationError,
    verify_boot_transparency_receipt,
    verify_rfc6962_inclusion_proof,
)
from cleanroom_tpm import (
    TpmValidationError,
    parse_tpms_attest,
    verify_admission_request_quote,
    verify_ek_certificate_chain,
)
from verify_all import run_bundle


def _flip_bit(b: bytes, idx: int = 0) -> bytes:
    ba = bytearray(b)
    ba[idx] ^= 0x01
    return bytes(ba)


def _flip_b64_bit(s: str, idx: int = 0) -> str:
    return base64.b64encode(_flip_bit(base64.b64decode(s), idx)).decode("ascii")


class TestCleanRoomIndependence(unittest.TestCase):
    """Assert zero imports of any ARDA runtime or verifier module across all clean-room files."""

    FORBIDDEN_PREFIXES = (
        "arda",
        "quorum",
        "verdict_quorum",
        "vendor_foedus",
        "foedus",
        "tpm_quote_verify",
        "tpm_ek_chain",
        "admission_activation",
        "pcr_policy",
        "attestation_service",
    )

    def test_ast_zero_arda_imports(self) -> None:
        py_files = sorted(CV_DIR.glob("*.py"))
        self.assertGreaterEqual(len(py_files), 5)
        for path in py_files:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        for bad in self.FORBIDDEN_PREFIXES:
                            self.assertFalse(
                                alias.name.startswith(bad),
                                f"{path.name} imports forbidden ARDA module {alias.name}",
                            )
                elif isinstance(node, ast.ImportFrom) and node.module:
                    for bad in self.FORBIDDEN_PREFIXES:
                        self.assertFalse(
                            node.module.startswith(bad),
                            f"{path.name} imports from forbidden ARDA module {node.module}",
                        )


class TestPositiveBundle(unittest.TestCase):
    def test_full_fixture_bundle_passes(self) -> None:
        ver = openssl_version_tuple()
        allow_skip = ver is None or ver < (3, 5, 0)
        res = run_bundle(FIX_DIR, allow_skip_old_openssl=allow_skip)
        self.assertTrue(res["ok"])
        self.assertEqual(res["checks"]["quorum_green_round"]["outcome"], "green")
        self.assertEqual(res["checks"]["quorum_replay_veto_round"]["outcome"], "contested")
        self.assertEqual(res["checks"]["rekor_transparency"]["receipts_verified"], 3)
        self.assertEqual(res["checks"]["hss_lms"]["kats_verified"], 3)


class TestTpmNegative(unittest.TestCase):
    def setUp(self) -> None:
        self.req = json.loads((FIX_DIR / "quorum" / "green-round-request.json").read_text())
        self.ak_meta = json.loads((FIX_DIR / "quorum" / "quorum-ak.meta.json").read_text())
        self.ek_leaf = (FIX_DIR / "ek" / "ek-leaf.der").read_bytes()
        self.ek_ints = [
            (FIX_DIR / "ek" / "ek-device-ica.crt").read_bytes(),
            (FIX_DIR / "ek" / "ek-factory-ca.crt").read_bytes(),
            (FIX_DIR / "ek" / "ek-policy-ca.crt").read_bytes(),
        ]
        self.ek_root = (FIX_DIR / "ek" / "ek-root-ca.crt").read_bytes()

    def test_quote_signature_1bit_flip(self) -> None:
        bad = copy.deepcopy(self.req)
        bad["quote"]["signature_b64"] = _flip_b64_bit(bad["quote"]["signature_b64"], 10)
        with self.assertRaises(TpmValidationError):
            verify_admission_request_quote(bad, pinned_ak_pem_sha256=self.ak_meta["ak_pem_sha256"])

    def test_tpms_attest_bad_magic(self) -> None:
        raw = base64.b64decode(self.req["quote"]["attest_b64"])
        with self.assertRaises(TpmValidationError):
            parse_tpms_attest(_flip_bit(raw, 0))

    def test_tpms_attest_bad_type(self) -> None:
        raw = base64.b64decode(self.req["quote"]["attest_b64"])
        with self.assertRaises(TpmValidationError):
            parse_tpms_attest(_flip_bit(raw, 5))

    def test_quote_tampered_nonce(self) -> None:
        bad = copy.deepcopy(self.req)
        bad["round"]["nonce"] = "00" * 32
        with self.assertRaises(TpmValidationError):
            verify_admission_request_quote(bad)

    def test_quote_tampered_pcr11(self) -> None:
        bad = copy.deepcopy(self.req)
        p11 = bytes.fromhex(bad["pcrs"]["values"]["11"])
        bad["pcrs"]["values"]["11"] = _flip_bit(p11, 0).hex()
        with self.assertRaises(TpmValidationError):
            verify_admission_request_quote(bad)

    def test_quote_wrong_pinned_ak(self) -> None:
        with self.assertRaises(TpmValidationError):
            verify_admission_request_quote(self.req, pinned_ak_pem_sha256="0" * 64)

    def test_ek_chain_missing_intermediate(self) -> None:
        with self.assertRaises(TpmValidationError):
            verify_ek_certificate_chain(
                self.ek_leaf, self.ek_ints[1:], self.ek_root, run_openssl=False
            )

    def test_ek_chain_tampered_leaf_signature(self) -> None:
        # Flip last byte of DER leaf cert (inside signature bitstring)
        bad_leaf = _flip_bit(self.ek_leaf, len(self.ek_leaf) - 1)
        with self.assertRaises(TpmValidationError):
            verify_ek_certificate_chain(bad_leaf, self.ek_ints, self.ek_root, run_openssl=False)

    def test_ek_chain_wrong_spki_pin(self) -> None:
        with self.assertRaises(TpmValidationError):
            verify_ek_certificate_chain(
                self.ek_leaf, self.ek_ints, self.ek_root, expected_spki_sha256="f" * 64, run_openssl=False
            )


class TestQuorumNegative(unittest.TestCase):
    def setUp(self) -> None:
        self.pol = json.loads((FIX_DIR / "quorum" / "policy-admission.json").read_text())
        self.req = json.loads((FIX_DIR / "quorum" / "green-round-request.json").read_text())
        self.votes = json.loads((FIX_DIR / "quorum" / "green-round-votes.json").read_text())["votes"]
        self.cert = json.loads((FIX_DIR / "quorum" / "green-round-certificate.json").read_text())
        self.now = parse_utc(self.cert["graded_at"])
        ver = openssl_version_tuple()
        self.allow_skip = ver is None or ver < (3, 5, 0)

    def test_canonical_json_rejects_floats_and_normalizes_order(self) -> None:
        with self.assertRaises(QuorumValidationError):
            canonical_json({"a": 1.5})
        self.assertEqual(canonical_json({"b": 2, "a": 1}), canonical_json({"a": 1, "b": 2}))

    def test_policy_wrong_sha256_pin(self) -> None:
        with self.assertRaises(QuorumValidationError):
            verify_policy(self.pol, expected_sha256="0" * 64)

    def test_ed25519_vote_1bit_sig_flip(self) -> None:
        votes = copy.deepcopy(self.votes)
        for v in votes:
            if v["sig_scheme"] == "ed25519" and v["witness_id"].startswith("acer:"):
                v["signature"] = _flip_b64_bit(v["signature"], 0)
        res = verify_quorum_round(
            self.req, votes, self.pol, now_utc=self.now, allow_skip_old_openssl=self.allow_skip
        )
        self.assertEqual(res["outcome"], "insufficient")
        self.assertTrue(any(i["witness_id"] == "acer:debian-1" for i in res["invalid"]))

    def test_vote_tampered_decision_without_resign(self) -> None:
        votes = copy.deepcopy(self.votes)
        for v in votes:
            if v["witness_id"].startswith("github:"):
                v["decision"] = "reject"
        res = verify_quorum_round(
            self.req, votes, self.pol, now_utc=self.now, allow_skip_old_openssl=self.allow_skip
        )
        self.assertEqual(res["outcome"], "insufficient")
        self.assertTrue(any(i["witness_id"].startswith("github:") for i in res["invalid"]))

    def test_vote_cross_round_replay(self) -> None:
        votes = copy.deepcopy(self.votes)
        votes[0]["round_id"] = "r16-20261220T000000Z-000000000000"
        res = verify_quorum_round(
            self.req, votes, self.pol, now_utc=self.now, allow_skip_old_openssl=self.allow_skip
        )
        self.assertEqual(res["outcome"], "insufficient")
        self.assertTrue(any(i["reason"] == "round_or_nonce_mismatch" for i in res["invalid"]))

    def test_vote_wrong_key_id(self) -> None:
        votes = copy.deepcopy(self.votes)
        votes[0]["key_id"] = "a86aa33f" + "0" * 56
        res = verify_quorum_round(
            self.req, votes, self.pol, now_utc=self.now, allow_skip_old_openssl=self.allow_skip
        )
        self.assertEqual(res["outcome"], "insufficient")
        self.assertTrue(any(i["reason"] == "key_id_or_scheme_mismatch" for i in res["invalid"]))

    def test_round_expired_rejected(self) -> None:
        expired_now = parse_utc(self.req["round"]["expires_at"]) + datetime.timedelta(seconds=300)
        res = verify_quorum_round(
            self.req, self.votes, self.pol, now_utc=expired_now, allow_skip_old_openssl=self.allow_skip
        )
        self.assertEqual(res["outcome"], "insufficient")
        self.assertEqual(len(res["approvals"]), 0)

    def test_slh_dsa_truncated_and_flipped_sig(self) -> None:
        hf_w = [w for w in self.pol["witnesses"] if w["sig_scheme"] == "slh-dsa-sha2-192s"][0]
        hf_v = [v for v in self.votes if v["sig_scheme"] == "slh-dsa-sha2-192s"][0]
        pub = base64.b64decode(hf_w["public_key_b64"])
        sig = base64.b64decode(hf_v["signature"])
        # Length check always fires regardless of OpenSSL version
        with self.assertRaises(QuorumValidationError):
            verify_slh_dsa_sha2_192s(pub, b"msg", sig[:-1], allow_skip_old_openssl=True)
        # Cryptographic 1-bit flip check when OpenSSL >= 3.5
        ver = openssl_version_tuple()
        if ver is not None and ver >= (3, 5, 0):
            votes = copy.deepcopy(self.votes)
            for v in votes:
                if v["sig_scheme"] == "slh-dsa-sha2-192s":
                    v["signature"] = _flip_b64_bit(v["signature"], 100)
            res = verify_quorum_round(self.req, votes, self.pol, now_utc=self.now)
            self.assertEqual(res["outcome"], "insufficient")
            self.assertTrue(any("hf:" in i["witness_id"] for i in res["invalid"]))


class TestHssLmsNegative(unittest.TestCase):
    def setUp(self) -> None:
        kats = json.loads((FIX_DIR / "hss_lms_kats.json").read_text())["vectors"]
        self.l1 = kats[0]
        self.l2 = [k for k in kats if k["levels"] == 2][0]

    def test_l1_ots_signature_1bit_flip(self) -> None:
        pub = bytes.fromhex(self.l1["public_key_hex"])
        msg = self.l1["message_ascii"].encode("ascii")
        sig = bytes.fromhex(self.l1["signature_hex"])
        # Byte 60 is inside LM-OTS C / y_0
        with self.assertRaises(HssLmsValidationError):
            verify_hss_signature(pub, msg, _flip_bit(sig, 60))

    def test_l1_merkle_sibling_1bit_flip(self) -> None:
        pub = bytes.fromhex(self.l1["public_key_hex"])
        msg = self.l1["message_ascii"].encode("ascii")
        sig = bytes.fromhex(self.l1["signature_hex"])
        # Last byte is inside LMS Merkle authentication path
        with self.assertRaises(HssLmsValidationError):
            verify_hss_signature(pub, msg, _flip_bit(sig, len(sig) - 1))

    def test_l1_message_1bit_flip(self) -> None:
        pub = bytes.fromhex(self.l1["public_key_hex"])
        msg = self.l1["message_ascii"].encode("ascii")
        sig = bytes.fromhex(self.l1["signature_hex"])
        with self.assertRaises(HssLmsValidationError):
            verify_hss_signature(pub, _flip_bit(msg, 0), sig)

    def test_l1_out_of_range_leaf_index(self) -> None:
        pub = bytes.fromhex(self.l1["public_key_hex"])
        msg = self.l1["message_ascii"].encode("ascii")
        sig = bytearray(bytes.fromhex(self.l1["signature_hex"]))
        # q is at bytes 4..8; set q = 1024 (out of range for H=10)
        sig[4:8] = (1024).to_bytes(4, "big")
        with self.assertRaises(HssLmsValidationError):
            verify_hss_signature(pub, msg, bytes(sig))

    def test_l2_multilevel_tampered_intermediate_pubkey(self) -> None:
        pub = bytes.fromhex(self.l2["public_key_hex"])
        msg = self.l2["message_ascii"].encode("ascii")
        sig = bytes.fromhex(self.l2["signature_hex"])
        # Flip a byte inside the top-level signature / intermediate pubkey region
        with self.assertRaises(HssLmsValidationError):
            verify_hss_signature(pub, msg, _flip_bit(sig, 200))

    def test_truncated_hss_public_key_rejected(self) -> None:
        with self.assertRaises(HssLmsValidationError):
            parse_hss_public_key(b"\x00\x00\x00\x01\x00\x00")


class TestRekorNegative(unittest.TestCase):
    def setUp(self) -> None:
        self.trust = json.loads((FIX_DIR / "rekor" / "sigstore-trust.json").read_text())
        self.rpol = json.loads((FIX_DIR / "rekor" / "rekor-policy.json").read_text())
        self.rec = json.loads(
            (FIX_DIR / "rekor" / "boot-9e545504-f5e6-484c-b2a0-eff558427943.json").read_text()
        )

    def test_rfc6962_wrong_domain_separator(self) -> None:
        # Leaf hash with 0x01 instead of 0x00 must not equal expected root
        leaf = b"test-leaf"
        wrong_root = __import__("hashlib").sha256(b"\x01" + leaf).digest()
        with self.assertRaises(RekorValidationError):
            verify_rfc6962_inclusion_proof(leaf, 0, 1, [], wrong_root)

    def test_rekor_merkle_sibling_1bit_flip(self) -> None:
        bad = copy.deepcopy(self.rec)
        hashes = bad["sigstore_bundle"]["verificationMaterial"]["tlogEntries"][0]["inclusionProof"]["hashes"]
        hashes[0] = _flip_b64_bit(hashes[0], 0)
        with self.assertRaises(RekorValidationError):
            verify_boot_transparency_receipt(bad, self.trust, rekor_policy=self.rpol)

    def test_rekor_checkpoint_signature_1bit_flip(self) -> None:
        bad = copy.deepcopy(self.rec)
        ip = bad["sigstore_bundle"]["verificationMaterial"]["tlogEntries"][0]["inclusionProof"]
        env = ip["checkpoint"]["envelope"]
        lines = env.splitlines()
        for i, line in enumerate(lines):
            if line.startswith("\u2014 log2025-1.rekor.sigstore.dev "):
                prefix, sig_b64 = line.rsplit(" ", 1)
                # Flip bit inside Ed25519 signature (after 4-byte key hint)
                lines[i] = prefix + " " + _flip_b64_bit(sig_b64, 10)
        ip["checkpoint"]["envelope"] = "\n".join(lines) + "\n"
        with self.assertRaises(RekorValidationError):
            verify_boot_transparency_receipt(bad, self.trust, rekor_policy=self.rpol)

    def test_rekor_tampered_commitment(self) -> None:
        bad = copy.deepcopy(self.rec)
        bad["commitment"]["pcr11"] = "0" * 64
        with self.assertRaises(RekorValidationError):
            verify_boot_transparency_receipt(bad, self.trust, rekor_policy=self.rpol)

    def test_rekor_tampered_fulcio_message_signature(self) -> None:
        bad = copy.deepcopy(self.rec)
        ms = bad["sigstore_bundle"]["messageSignature"]
        ms["signature"] = _flip_b64_bit(ms["signature"], 12)
        with self.assertRaises(RekorValidationError):
            verify_boot_transparency_receipt(bad, self.trust, rekor_policy=self.rpol)

    def test_rekor_wrong_oidc_identity_policy(self) -> None:
        bad_pol = dict(self.rpol, certificate_identity="https://github.com/evil/repo/.github/workflows/x.yml@refs/heads/main")
        with self.assertRaises(RekorValidationError):
            verify_boot_transparency_receipt(self.rec, self.trust, rekor_policy=bad_pol)


if __name__ == "__main__":
    unittest.main()
