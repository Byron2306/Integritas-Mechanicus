"""Tests for the clean-room independent verifier.

Live-artifact tests run against ARDA_ARTIFACT_ROOT (a directory laid out like /, default /) when the
artifacts are readable; otherwise they are skipped. Primitive, parser and negative tests always run.
Run: python3 -m unittest discover -s gen16/qualification/tests -v
"""
import ast
import base64
import copy
import json
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
QUAL = os.path.dirname(HERE)
sys.path.insert(0, QUAL)
import independent_verifier as iv  # noqa: E402

ROOT = os.environ.get("ARDA_ARTIFACT_ROOT") or None
BOOT = os.environ.get("ARDA_BOOT_ID") or None
try:
    PATHS = iv.discover_paths(ROOT, BOOT)
except Exception:  # noqa: BLE001
    PATHS = None


def live_available() -> bool:
    if not PATHS:
        return False
    need = [PATHS["verdict"], PATHS["verifier_pub"], PATHS["transparency"],
            os.path.join(PATHS["attestation_dir"], "07_sovereign_attestation.json")]
    return all(os.path.isfile(p) and os.access(p, os.R_OK) for p in need)


LIVE = live_available()
TRUST = os.path.join(QUAL, "trust")


class CleanRoom(unittest.TestCase):
    def test_no_arda_imports(self):
        tree = ast.parse(open(os.path.join(QUAL, "independent_verifier.py"), encoding="utf-8").read())
        mods = set()
        for n in ast.walk(tree):
            if isinstance(n, ast.Import):
                mods |= {a.name.split(".")[0] for a in n.names}
            elif isinstance(n, ast.ImportFrom) and n.module:
                mods.add(n.module.split(".")[0])
        allowed = set(sys.stdlib_module_names) | {"cryptography"}
        self.assertEqual(sorted(mods - allowed), [], mods)
        self.assertNotIn("arda", " ".join(mods))

    def test_pinned_trust_material(self):
        self.assertEqual(iv.sha256(open(os.path.join(TRUST, iv.TRUST_FILES["pluton_root"]), "rb").read()),
                         iv.PIN_PLUTON_ROOT_DER_SHA256)
        self.assertEqual(iv.sha256(open(os.path.join(TRUST, iv.TRUST_FILES["trusted_root"]), "rb").read()),
                         iv.PIN_SIGSTORE_TRUSTED_ROOT_SHA256)
        self.assertEqual(iv.sha256(open(os.path.join(TRUST, iv.TRUST_FILES["verifier_pub"]), "rb").read()),
                         iv.PIN_VERIFIER_PUB_PEM_SHA256)


class Primitives(unittest.TestCase):
    def test_rfc8032_and_slh_dsa(self):
        r = iv.primitive_tests()
        self.assertTrue(r["ok"], r["checks"])
        self.assertEqual(len(r["checks"]), 11)

    def test_rfc6962_reference_small_trees(self):
        import hashlib
        h = lambda b: hashlib.sha256(b).digest()
        leaves = [iv.rfc6962_leaf(bytes([i])) for i in range(4)]
        n01 = h(b"\x01" + leaves[0] + leaves[1])
        n23 = h(b"\x01" + leaves[2] + leaves[3])
        root = h(b"\x01" + n01 + n23)
        self.assertTrue(iv.rfc6962_verify_inclusion(leaves[0], 0, 4, [leaves[1], n23], root))
        self.assertTrue(iv.rfc6962_verify_inclusion(leaves[2], 2, 4, [leaves[3], n01], root))
        self.assertFalse(iv.rfc6962_verify_inclusion(leaves[1], 0, 4, [leaves[1], n23], root))
        self.assertFalse(iv.rfc6962_verify_inclusion(leaves[0], 0, 4, [leaves[1]], root))
        self.assertTrue(iv.rfc6962_verify_inclusion(leaves[0], 0, 1, [], leaves[0]))

    def test_pcr_blob_parser_and_attest_parser_reject_garbage(self):
        with self.assertRaises(Exception):
            iv.parse_tpms_attest(b"\x00" * 40)
        with self.assertRaises(Exception):
            iv.parse_tpmt_signature(b"\x00\x01\x00\x0b\x00\x01\x00")


class Tuf(unittest.TestCase):
    def test_tuf_chain(self):
        r = iv.verify_tuf_chain(TRUST)
        self.assertTrue(r["ok"], r["checks"])


@unittest.skipUnless(LIVE, "live ARDA artifacts not readable here")
class LiveArtifacts(unittest.TestCase):
    def test_signed_verdict(self):
        r = iv.verify_verdict(PATHS["verdict"], PATHS["verifier_pub"],
                              os.path.join(PATHS["attestation_dir"], "07_sovereign_attestation.json"))
        self.assertTrue(r["ok"], r)

    def test_attestation_quote_and_ek_chain(self):
        r = iv.verify_attestation(PATHS["attestation_dir"], TRUST)
        self.assertTrue(r["ok"], {k: v for k, v in r["checks"].items() if not v})
        self.assertEqual(r["details"]["pluton_root_der_sha256"], iv.PIN_PLUTON_ROOT_DER_SHA256)
        if shutil.which("tpm2_checkquote"):
            self.assertTrue(r["checks"]["tpm2_checkquote_with_nonce"])
            self.assertTrue(r["checks"]["tpm2_checkquote_rejects_wrong_nonce"])

    def test_rekor_v2_full_bundle(self):
        r = iv.verify_transparency(PATHS["transparency"], TRUST)
        self.assertTrue(r["ok"], {k: v for k, v in r["checks"].items() if not v})
        for k in ("rfc6962_merkle_inclusion_proof_verifies", "checkpoint_log_signature_ed25519_verifies",
                  "fulcio_leaf_signature_over_public_commitment", "fulcio_intermediate_issued_by_trusted_root",
                  "hashedrekord_data_digest_equals_public_commitment_sha256"):
            self.assertTrue(r["checks"][k], k)

    def test_negative_suite_all_rejected(self):
        r = iv.negative_suite(PATHS, TRUST, fuzz_rounds=12)
        bad = [c["case"] for c in r["cases"] if not c["rejected"]]
        self.assertEqual(bad, [])
        self.assertEqual(r["fuzz"]["accepted"], 0)
        names = {c["case"] for c in r["cases"]}
        for required in ("verdict_flipped_signature_byte", "quote_wrong_nonce", "quote_wrong_pcr_digest_in_pcr_blob",
                         "ek_cert_tampered_signature_byte", "rekor_tampered_merkle_proof_hash",
                         "rekor_tampered_checkpoint_root", "rekor_wrong_commitment_digest"):
            self.assertIn(required, names)

    def _mutated_transparency(self, mutate):
        d = copy.deepcopy(iv.load_json(PATHS["transparency"]))
        mutate(d)
        t = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, t, True)
        p = os.path.join(t, "r.json")
        json.dump(d, open(p, "w"))
        return iv.verify_transparency(p, TRUST)

    def test_individual_negative_merkle(self):
        def m(d):
            hs = d["sigstore_bundle"]["verificationMaterial"]["tlogEntries"][0]["inclusionProof"]["hashes"]
            b = bytearray(base64.b64decode(hs[0])); b[5] ^= 0x80; hs[0] = base64.b64encode(bytes(b)).decode()
        r = self._mutated_transparency(m)
        self.assertFalse(r["ok"])
        self.assertFalse(r["checks"]["rfc6962_merkle_inclusion_proof_verifies"])

    def test_individual_negative_commitment(self):
        r = self._mutated_transparency(lambda d: d["commitment"].__setitem__("boot_id", "x"))
        self.assertFalse(r["ok"])
        self.assertFalse(r["checks"]["commitment_canonical_sha256_matches_receipt"])


if __name__ == "__main__":
    unittest.main()
