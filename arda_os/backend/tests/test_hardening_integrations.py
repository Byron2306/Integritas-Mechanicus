"""Tests for upstream-borrowed hardening integrations.

Covers: AES-GCM sealed bundles (Keylime-style secret release),
fail-closed Sigstore verification (Cosign), measured-boot PCR replay
(Keylime MBA), continuous verifier nonce/embedded-result rules,
SPIRE SVID validation + workload selectors, Tetragon-style
TracingPolicy evaluation, fs-verity digest measurement, formation
manifest downgrade-lane removal, and launcher fail-closed unseal.
"""

import base64
import hashlib
import hmac as hmac_mod
import json
import os
import struct
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

# Make flat service imports work regardless of invocation directory.
_HERE = Path(__file__).resolve()
for _candidate in (_HERE.parents[1], _HERE.parents[2], _HERE.parents[2] / "backend" / "services"):
    if _candidate.is_dir() and str(_candidate) not in sys.path:
        sys.path.insert(0, str(_candidate))
_SERVICES = _HERE.parents[1] / "services"
if str(_SERVICES) not in sys.path:
    sys.path.insert(0, str(_SERVICES))

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402


def _synthetic_tcg2_log(events, with_header=False):
    """Build a single-bank (sha256) TPM2 event log blob."""
    out = b""
    if with_header:
        out += b"TCG_PCClientRequiredSignature\x00"  # 32 bytes signature field (16) padded by builder below
        out = out[:16]
        out += struct.pack("<I", 0)  # platformClass
        out += bytes([0, 2, 0, 0])  # minor, major, errata, uintnSize
        out += struct.pack("<I", 1)  # numberOfAlgorithms
        out += struct.pack("<HH", 0x000B, 32)  # sha256
        out += b"\x00"  # vendorInfoSize
    for pcr, ev_type, payload in events:
        digest = hashlib.sha256(payload).digest()
        out += struct.pack("<IIH", pcr, ev_type, len(digest)) + digest
        out += struct.pack("<I", len(payload)) + payload
    return out


def _expected_pcrs(events):
    state = {}
    for pcr, _t, payload in events:
        cur = state.get(pcr, b"\x00" * 32)
        state[pcr] = hashlib.sha256(cur + hashlib.sha256(payload).digest()).digest()
    return {pcr: v.hex() for pcr, v in state.items()}


class TestSealedSecrets(unittest.TestCase):
    def setUp(self):
        os.environ["ARDA_PHASE4_SEAL_KEY"] = "test-seal-key"
        os.environ.pop("ARDA_ALLOW_LEGACY_SEALED_BUNDLES", None)
        from phase4_secret_release import Phase4SecretReleaseService

        self.svc = Phase4SecretReleaseService()
        self.gate = {"manifest_id": "m1", "manifest_digest": "sha256:abc"}

    def test_v2_roundtrip_and_tamper_denied(self):
        bundle = self.svc.build_sealed_bundle(
            purpose="policy_signing", manifest_id="m1", manifest_digest="sha256:abc",
            secret_value="s3cr3t-value", seal_key="test-seal-key",
        )
        self.assertEqual(bundle["schema"], "arda.phase4.sealed_secret.v2")
        self.assertEqual(self.svc._unseal_bundle(bundle, self.gate), "s3cr3t-value")
        tampered = dict(bundle)
        raw = bytearray(base64.b64decode(tampered["ciphertext_b64"]))
        raw[0] ^= 1
        tampered["ciphertext_b64"] = base64.b64encode(bytes(raw)).decode()
        with self.assertRaises(Exception):
            self.svc._unseal_bundle(tampered, self.gate)
        # wrong manifest binding (AAD) also denied
        with self.assertRaises(Exception):
            self.svc._unseal_bundle(bundle, {"manifest_id": "m2", "manifest_digest": "sha256:abc"})

    def test_legacy_v1_denied_by_default_allowed_for_migration(self):
        seal_key, key_id = "test-seal-key", "k1"
        aad = json.dumps({"purpose": "policy_signing", "manifest_id": "m1", "manifest_digest": "sha256:abc"},
                         sort_keys=True, separators=(",", ":")).encode()
        keystream = hashlib.sha256(f"{seal_key}|{key_id}".encode()).digest()
        ct = bytes(b ^ keystream[i % 32] for i, b in enumerate(b"legacy-secret"))
        bundle = {
            "schema": "arda.phase4.sealed_secret.v1", "purpose": "policy_signing", "key_id": key_id,
            "ciphertext_b64": base64.b64encode(ct).decode(),
            "mac_sha256": hmac_mod.new(seal_key.encode(), aad + b"." + ct, hashlib.sha256).hexdigest(),
            "secret_fingerprint": "sha256:" + hashlib.sha256(b"legacy-secret").hexdigest(),
        }
        with self.assertRaises(Exception):
            self.svc._unseal_bundle(bundle, self.gate)
        os.environ["ARDA_ALLOW_LEGACY_SEALED_BUNDLES"] = "1"
        try:
            self.assertEqual(self.svc._unseal_bundle(bundle, self.gate), "legacy-secret")
        finally:
            os.environ.pop("ARDA_ALLOW_LEGACY_SEALED_BUNDLES", None)


class TestMeasuredBootReplay(unittest.TestCase):
    def test_parse_and_replay_matches_quote(self):
        from measured_boot_replay import parse_tcg2_event_log, verify_replay

        events = [(0, 3, b"CRTM"), (7, 0x80000001, b"secureboot"), (11, 0x80000003, b"uki")]
        for header in (False, True):
            log = _synthetic_tcg2_log(events, with_header=header)
            parsed = parse_tcg2_event_log(log)
            self.assertEqual(len(parsed), 3)
            result = verify_replay(parsed, _expected_pcrs(events), banks=["sha256"])
            self.assertEqual(result.mismatches, {}, f"header={header}")
            self.assertEqual(result.events_replayed, 3)

    def test_tampered_quote_detected(self):
        from measured_boot_replay import parse_tcg2_event_log, verify_replay

        events = [(0, 3, b"CRTM"), (11, 0x80000003, b"uki")]
        parsed = parse_tcg2_event_log(_synthetic_tcg2_log(events))
        quoted = _expected_pcrs(events)
        quoted[11] = "ff" * 32
        result = verify_replay(parsed, quoted, banks=["sha256"])
        self.assertIn(11, result.mismatches)

    def test_truncated_log_rejected(self):
        from measured_boot_replay import EventLogParseError, parse_tcg2_event_log

        with self.assertRaises(EventLogParseError):
            parse_tcg2_event_log(_synthetic_tcg2_log([(0, 3, b"x")])[:10])


class TestContinuousVerifier(unittest.TestCase):
    def test_embedded_ok_and_wrong_nonce_fail(self):
        from continuous_verifier import ContinuousVerifier

        verifier = ContinuousVerifier(baseline_pcrs={0: "00" * 32, 1: "11" * 32, 7: "22" * 32, 11: "33" * 32})
        nonce = verifier.challenge()
        evidence = {
            "node_id": "node-1",
            "quote_verification": {"ok": True},  # prover claim: must be ignored
            "tpm_pcr_quote": {
                "nonce": "attacker-chosen",
                "nonce_source": "locally_generated",
                "pcr_values": {"0": "00" * 32, "1": "11" * 32, "7": "22" * 32, "11": "33" * 32},
                "ak_public_b64": base64.b64encode(b"ak").decode(),
                "quote_blob_b64": base64.b64encode(b"q").decode(),
                "signature_blob_b64": base64.b64encode(b"s").decode(),
                "silicon_signed": True,
            },
        }
        verdict = verifier.verify_evidence(evidence, expected_nonce=nonce)
        self.assertFalse(verdict.ok)
        self.assertIn("evidence_nonce_mismatch", verdict.failures)
        self.assertIn("locally_generated_nonce", verdict.failures)
        self.assertTrue(any(f.startswith("quote_verification:") for f in verdict.failures))


def _make_ca_and_svid(spiffe_id="spiffe://arda.local/workload/sophia", not_after=None):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test-ca")])
    now = datetime.now(timezone.utc)
    ca = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "leaf")]))
        .issuer_name(name).public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(hours=1))
        .not_valid_after(not_after or (now + timedelta(hours=1)))
        .add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier(spiffe_id)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    pem = lambda c: c.public_bytes(serialization.Encoding.PEM)  # noqa: E731
    return pem(ca), pem(leaf)


class TestSpireIdentity(unittest.TestCase):
    def test_svid_validates_and_expired_fails(self):
        from spire_identity import SvidError, extract_spiffe_id, load_pem_certificates, validate_x509_svid

        ca_pem, leaf_pem = _make_ca_and_svid()
        self.assertEqual(extract_spiffe_id(load_pem_certificates(leaf_pem)[0]), "spiffe://arda.local/workload/sophia")
        self.assertEqual(validate_x509_svid(leaf_pem, [ca_pem]), "spiffe://arda.local/workload/sophia")
        with self.assertRaises(SvidError):
            validate_x509_svid(leaf_pem, [ca_pem], at_time=datetime.now(timezone.utc) + timedelta(days=2))
        _other_ca, _ = _make_ca_and_svid()
        with self.assertRaises(SvidError):
            validate_x509_svid(leaf_pem, [_other_ca])

    def test_workload_selectors_and_registration_match(self):
        from spire_identity import RegistrationEntry, match_registration_entry, workload_selectors

        selectors = workload_selectors(os.getpid())
        self.assertTrue(any(s.startswith("unix:uid:") for s in selectors), selectors)
        self.assertTrue(any(s.startswith("unix:path:") for s in selectors), selectors)
        entry = RegistrationEntry(
            spiffe_id="spiffe://arda.local/workload/self",
            selectors=[next(s for s in selectors if s.startswith("unix:uid:"))],
        )
        self.assertIs(match_registration_entry(selectors, [entry]), entry)
        self.assertIsNone(match_registration_entry([], [entry]))


class TestTracingPolicy(unittest.TestCase):
    def _engine(self):
        from tracing_policy import TracingPolicy, TracingPolicyEngine

        policy = TracingPolicy.from_dict({
            "metadata": {"name": "protect"},
            "kprobes": [{"call": "security_file_permission", "selectors": [
                {"matchArgs": [{"index": 0, "operator": "Equal", "values": ["/etc/shadow"]},
                               {"index": 1, "operator": "Equal", "values": ["4"]}],
                 "matchActions": [{"action": "Sigkill"}]},
                {"matchBinaries": [{"operator": "In", "values": ["/usr/sbin/sshd"]}],
                 "matchArgs": [{"index": 0, "operator": "Postfix", "values": ["liblzma.so.5.6.0"]}],
                 "matchActions": [{"action": "Post", "rateLimit": "1m"}]},
            ]}],
        })
        return TracingPolicyEngine([policy])

    def test_sigkill_and_post_and_rate_limit(self):
        engine = self._engine()
        d = engine.evaluate({"binary": "/bin/cat", "args": ["/etc/shadow", "4"], "pid": 10})
        self.assertEqual((d.action, d.matched), ("Sigkill", True))
        d1 = engine.evaluate({"binary": "/usr/sbin/sshd", "args": ["/usr/lib/liblzma.so.5.6.0"], "pid": 11})
        self.assertEqual(d1.action, "Post")
        d2 = engine.evaluate({"binary": "/usr/sbin/sshd", "args": ["/usr/lib/liblzma.so.5.6.0"], "pid": 11})
        self.assertTrue(d2.rate_limited)
        self.assertIsInstance(d2, object)
        d3 = engine.evaluate({"binary": "/bin/ls", "args": ["/tmp", "4"], "pid": 12})
        self.assertFalse(d3.matched)


class TestCosignAndFsverity(unittest.TestCase):
    def test_cosign_missing_tool_fails_closed(self):
        from cosign_verification import verify_blob_with_bundle

        with patch("cosign_verification.shutil.which", return_value=None):
            result = verify_blob_with_bundle("artifact.bin", "artifact.bundle", key_path="k.pub")
            self.assertFalse(result.ok)
            self.assertEqual(result.reason, "cosign_tool_unavailable")
            half = verify_blob_with_bundle("a", "b", certificate_identity="only-identity")
            self.assertFalse(half.ok)
            self.assertEqual(half.reason, "identity_and_issuer_must_be_pinned_together")

    def test_fsverity_parse(self):
        from fsverity_measurer import FsverityCliMeasurer, FsverityMeasureError, parse_fsverity_digest_output

        alg, digest = parse_fsverity_digest_output("sha256:" + "ab" * 32 + "\n")
        self.assertEqual((alg, len(digest)), (1, 64))
        alg512, digest512 = parse_fsverity_digest_output("sha512:" + "cd" * 64)
        self.assertEqual(alg512, 2)
        with self.assertRaises(FsverityMeasureError):
            parse_fsverity_digest_output("sha256:abcd")
        with self.assertRaises(FsverityMeasureError):
            FsverityCliMeasurer(fsverity_path="/nonexistent/fsverity").measure("/bin/true")


class TestFailClosedLegacyPaths(unittest.TestCase):
    def test_forged_sigstore_envelope_denied(self):
        from attestation_service import verify_envelope

        forged = {
            "payload_type": "application/vnd.arda.attestation.v1+json",
            "payload": {"command": "x"},
            "signature": base64.b64encode(b"forged").decode(),
            "signing_algorithm": "sigstore:fulcio+rekor",
            "signing_identity": "OIDC:sigstore",
            "transparency_receipt": {"log": "rekor.sigstore.dev", "log_index": 1, "integrated": True},
            "bundle": {"verificationMaterial": {"tlogEntries": [{"logIndex": 1}],
                                                "certificate": {"rawBytes": "AAAA"}}},
        }
        self.assertFalse(verify_envelope(forged))

    def test_formation_sentinel_denied(self):
        import asyncio

        from formation_manifest import FormationManifestService

        svc = FormationManifestService()
        envelope = {
            "manifest": {"manifest_id": "m"},
            "signature": "/XrTr0NXDz2fn3aIaSinJLM=eFtDReakuV5gdr/MPxLM=",
        }
        self.assertFalse(asyncio.run(svc.validate_manifest_integrity(envelope)))

    def test_launcher_unseal_fail_closed(self):
        import arda_launcher

        os.environ.pop("ARDA_INSECURE_HOST_MOCK", None)
        with patch.object(arda_launcher.subprocess, "run", side_effect=FileNotFoundError("no tpm2_pcrread")):
            self.assertFalse(arda_launcher.unseal_root_of_law())
        os.environ["ARDA_INSECURE_HOST_MOCK"] = "1"
        try:
            self.assertTrue(arda_launcher.unseal_root_of_law())
        finally:
            os.environ.pop("ARDA_INSECURE_HOST_MOCK", None)


if __name__ == "__main__":
    unittest.main()
