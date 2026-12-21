"""Regression and adversarial tests for PR #25 security & Gen18 BPF ABI fixes."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import stat
import struct
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.x509.oid import NameOID

_HERE = Path(__file__).resolve()
_SERVICES = _HERE.parents[1] / "services"
if str(_SERVICES) not in sys.path:
    sys.path.insert(0, str(_SERVICES))


def _pem(cert) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def _sign_cert(builder, signer_key):
    if isinstance(signer_key, ed25519.Ed25519PrivateKey):
        return builder.sign(signer_key, None)
    return builder.sign(signer_key, hashes.SHA256())


def _build_cert(
    subject_cn: str,
    issuer_name: x509.Name,
    pub_key,
    signer_key,
    *,
    is_ca: bool = False,
    path_length=None,
    spiffe_id: str | None = None,
    not_before: datetime | None = None,
    not_after: datetime | None = None,
):
    now = datetime.now(timezone.utc)
    b = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject_cn)]))
        .issuer_name(issuer_name)
        .public_key(pub_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before or (now - timedelta(hours=1)))
        .not_valid_after(not_after or (now + timedelta(hours=1)))
    )
    if is_ca:
        b = b.add_extension(x509.BasicConstraints(ca=True, path_length=path_length), critical=True)
    else:
        b = b.add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
    if spiffe_id is not None:
        b = b.add_extension(
            x509.SubjectAlternativeName([x509.UniformResourceIdentifier(spiffe_id)]),
            critical=False,
        )
    return _sign_cert(b, signer_key)


class TestSpireChainValidationHardening(unittest.TestCase):
    def test_valid_ecdsa_p256_chain(self):
        from spire_identity import validate_x509_svid

        root_k = ec.generate_private_key(ec.SECP256R1())
        inter_k = ec.generate_private_key(ec.SECP256R1())
        leaf_k = ec.generate_private_key(ec.SECP256R1())
        root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ecdsa-root")])
        root = _build_cert("ecdsa-root", root_name, root_k.public_key(), root_k, is_ca=True)
        inter = _build_cert("ecdsa-inter", root.subject, inter_k.public_key(), root_k, is_ca=True, path_length=0)
        leaf = _build_cert(
            "ecdsa-leaf", inter.subject, leaf_k.public_key(), inter_k,
            spiffe_id="spiffe://arda.local/workload/ecdsa",
        )
        chain_pem = _pem(leaf) + _pem(inter)
        self.assertEqual(
            validate_x509_svid(chain_pem, [_pem(root)]),
            "spiffe://arda.local/workload/ecdsa",
        )

    def test_valid_ed25519_chain(self):
        from spire_identity import validate_x509_svid

        root_k = ed25519.Ed25519PrivateKey.generate()
        leaf_k = ed25519.Ed25519PrivateKey.generate()
        root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ed25519-root")])
        root = _build_cert("ed25519-root", root_name, root_k.public_key(), root_k, is_ca=True)
        leaf = _build_cert(
            "ed25519-leaf", root.subject, leaf_k.public_key(), root_k,
            spiffe_id="spiffe://arda.local/workload/ed25519",
        )
        self.assertEqual(
            validate_x509_svid(_pem(leaf), [_pem(root)]),
            "spiffe://arda.local/workload/ed25519",
        )

    def test_forged_leaf_bundled_with_legit_intermediate_rejected(self):
        from spire_identity import SvidError, validate_x509_svid

        root_k = rsa.generate_private_key(65537, 2048)
        inter_k = rsa.generate_private_key(65537, 2048)
        attacker_k = rsa.generate_private_key(65537, 2048)
        root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "rsa-root")])
        root = _build_cert("rsa-root", root_name, root_k.public_key(), root_k, is_ca=True)
        inter = _build_cert("rsa-inter", root.subject, inter_k.public_key(), root_k, is_ca=True)
        forged_leaf = _build_cert(
            "forged", inter.subject, attacker_k.public_key(), attacker_k,
            spiffe_id="spiffe://arda/admin",
        )
        with self.assertRaises(SvidError):
            validate_x509_svid(_pem(forged_leaf) + _pem(inter), [_pem(root)])

    def test_non_ca_signer_rejected(self):
        from spire_identity import SvidError, validate_x509_svid

        root_k = rsa.generate_private_key(65537, 2048)
        non_ca_k = rsa.generate_private_key(65537, 2048)
        leaf_k = rsa.generate_private_key(65537, 2048)
        root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "rsa-root")])
        root = _build_cert("rsa-root", root_name, root_k.public_key(), root_k, is_ca=True)
        non_ca = _build_cert("non-ca", root.subject, non_ca_k.public_key(), root_k, is_ca=False)
        leaf = _build_cert(
            "leaf", non_ca.subject, leaf_k.public_key(), non_ca_k,
            spiffe_id="spiffe://arda/admin",
        )
        with self.assertRaises(SvidError):
            validate_x509_svid(_pem(leaf) + _pem(non_ca), [_pem(root)])

    def test_expired_intermediate_rejected(self):
        from spire_identity import SvidError, validate_x509_svid

        now = datetime.now(timezone.utc)
        root_k = rsa.generate_private_key(65537, 2048)
        inter_k = rsa.generate_private_key(65537, 2048)
        leaf_k = rsa.generate_private_key(65537, 2048)
        root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "rsa-root")])
        root = _build_cert("rsa-root", root_name, root_k.public_key(), root_k, is_ca=True)
        expired_inter = _build_cert(
            "expired-inter", root.subject, inter_k.public_key(), root_k,
            is_ca=True,
            not_before=now - timedelta(days=10),
            not_after=now - timedelta(days=1),
        )
        leaf = _build_cert(
            "leaf", expired_inter.subject, leaf_k.public_key(), inter_k,
            spiffe_id="spiffe://arda/admin",
        )
        with self.assertRaises(SvidError):
            validate_x509_svid(_pem(leaf) + _pem(expired_inter), [_pem(root)])

    def test_empty_registration_selectors_rejected(self):
        from spire_identity import RegistrationEntry, match_registration_entry

        empty = RegistrationEntry(spiffe_id="spiffe://arda/wildcard", selectors=[])
        self.assertFalse(empty.matches(["unix:uid:1000"]))
        self.assertIsNone(match_registration_entry(["unix:uid:1000"], [empty]))


class TestMeasuredBootSpecIdEvent03(unittest.TestCase):
    def test_spec_id_event03_crypto_agile_replay(self):
        from measured_boot_replay import EV_NO_ACTION, parse_tcg2_event_log, verify_replay

        # Build Spec ID Event03 legacy header + 2 crypto-agile TCG_PCR_EVENT2 records
        spec_body = (
            b"Spec ID Event03\x00"
            + struct.pack("<I", 0)  # platformClass
            + bytes([0, 2, 0, 2])   # specVersionMinor/Major/Errata/uintnSize
            + struct.pack("<I", 2)  # numberOfAlgorithms: SHA1 + SHA256
            + struct.pack("<HH", 0x0004, 20)
            + struct.pack("<HH", 0x000B, 32)
            + struct.pack("<B", 0)  # vendorInfoSize
        )
        header = struct.pack("<II", 0, EV_NO_ACTION) + (b"\x00" * 20) + struct.pack("<I", len(spec_body)) + spec_body

        d1_sha1 = hashlib.sha1(b"fw").digest()
        d1_sha256 = hashlib.sha256(b"fw").digest()
        ev1 = (
            struct.pack("<III", 0, 0x00000008, 2)
            + struct.pack("<H", 0x0004) + d1_sha1
            + struct.pack("<H", 0x000B) + d1_sha256
            + struct.pack("<I", 2) + b"fw"
        )
        # EV_NO_ACTION with all-zero digest (StartupLocality) must not alter PCR[0]
        ev_noaction = (
            struct.pack("<III", 0, EV_NO_ACTION, 1)
            + struct.pack("<H", 0x000B) + (b"\x00" * 32)
            + struct.pack("<I", 17) + b"StartupLocality\x00\x00"
        )
        d2_sha256 = hashlib.sha256(b"uki").digest()
        ev2 = (
            struct.pack("<III", 11, 0x80000003, 1)
            + struct.pack("<H", 0x000B) + d2_sha256
            + struct.pack("<I", 3) + b"uki"
        )

        events = parse_tcg2_event_log(header + ev1 + ev_noaction + ev2)
        self.assertEqual(len(events), 3)
        expected_pcr0 = hashlib.sha256(b"\x00" * 32 + d1_sha256).hexdigest()
        expected_pcr11 = hashlib.sha256(b"\x00" * 32 + d2_sha256).hexdigest()
        res = verify_replay(events, {0: expected_pcr0, 11: expected_pcr11}, banks=["sha256"])
        self.assertEqual(res.mismatches, {})


class TestContinuousVerifierHardening(unittest.TestCase):
    def test_mismatched_ak_and_missing_defaults_fail_closed(self):
        from continuous_verifier import ContinuousVerifier

        v = ContinuousVerifier(
            baseline_pcrs={0: "00" * 32, 1: "11" * 32, 7: "22" * 32, 11: "33" * 32},
            enrolled_ak_public_b64=base64.b64encode(b"enrolled-ak").decode(),
        )
        nonce = v.challenge()
        ev = {
            "node_id": "valinor",
            "tpm_pcr_quote": {
                "nonce": nonce,
                "pcr_values": {"0": "00" * 32, "1": "11" * 32, "7": "22" * 32, "11": "33" * 32},
                "ak_public_b64": base64.b64encode(b"attacker-ak").decode(),
                "quote_blob_b64": base64.b64encode(b"q").decode(),
                "signature_blob_b64": base64.b64encode(b"s").decode(),
            },
        }
        verdict = v.verify_evidence(ev, expected_nonce=nonce)
        self.assertFalse(verdict.ok)
        self.assertIn("ak_public_key_mismatch", verdict.failures)
        self.assertIn("event_log_missing", verdict.failures)

        # Missing enrolled AK and missing baseline PCRs both fail closed by default
        v_empty = ContinuousVerifier()
        n2 = v_empty.challenge()
        ev["tpm_pcr_quote"]["nonce"] = n2
        verdict2 = v_empty.verify_evidence(ev, expected_nonce=n2)
        self.assertFalse(verdict2.ok)
        self.assertIn("enrolled_ak_missing", verdict2.failures)
        self.assertIn("baseline_pcrs_missing", verdict2.failures)


class TestInTotoHardening(unittest.TestCase):
    def _gen_key(self):
        k = rsa.generate_private_key(65537, 2048)
        priv = k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        pub = k.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        return priv, pub

    def test_unsigned_forged_duplicate_link_and_standalone_inspection(self):
        from intoto_attestation import key_id_from_public_pem, record_link, sign_layout, verify_layout

        o_priv, o_pub = self._gen_key()
        evil_priv, _evil_pub = self._gen_key()
        f1_priv, f1_pub = self._gen_key()
        f2_priv, f2_pub = self._gen_key()
        o_id = key_id_from_public_pem(o_pub)
        f1_id = key_id_from_public_pem(f1_pub)
        f2_id = key_id_from_public_pem(f2_pub)
        fkeys = {f1_id: f1_pub, f2_id: f2_pub}
        okeys = {o_id: o_pub}

        raw_layout = {
            "steps": [
                {"name": "build", "functionaries": [f1_id, f2_id], "threshold": 2,
                 "product_rules": ["CREATE kernel.img"]},
            ],
            "inspections": [
                {"name": "final-audit", "product_rules": ["REQUIRE missing.iso"]},
            ],
            "expires": (datetime.now(timezone.utc) + timedelta(days=1)).isoformat(),
        }
        prods = {"kernel.img": {"sha256": "aa" * 32}}
        l1 = record_link("build", ["make"], f1_priv, {}, prods)
        l2 = record_link("build", ["make"], f2_priv, {}, prods)

        # 1. Unsigned layout rejected
        r_unsigned = verify_layout(raw_layout, [l1, l2], fkeys, owner_keys=okeys)
        self.assertFalse(r_unsigned["ok"])
        self.assertIn("layout signature missing", r_unsigned["failures"])

        # 2. Forged layout signature rejected
        forged_layout = sign_layout(raw_layout, evil_priv)
        r_forged = verify_layout(forged_layout, [l1, l2], fkeys, owner_keys=okeys)
        self.assertFalse(r_forged["ok"])
        self.assertIn("layout signature invalid or untrusted", r_forged["failures"])

        # 3. Duplicate link from same functionary cannot satisfy threshold: 2
        signed_layout = sign_layout(raw_layout, o_priv)
        r_dup = verify_layout(signed_layout, [l1, l1], fkeys, owner_keys=okeys)
        self.assertFalse(r_dup["ok"])
        self.assertTrue(any("duplicate link" in f for f in r_dup["failures"]), r_dup["failures"])
        self.assertTrue(any("threshold 2 not met" in f for f in r_dup["failures"]), r_dup["failures"])

        # 4. Standalone inspection (name != step name) is evaluated and rejects missing.iso
        r_insp = verify_layout(signed_layout, [l1, l2], fkeys, owner_keys=okeys)
        self.assertFalse(r_insp["ok"])
        self.assertTrue(any("REQUIRE missing missing.iso" in f for f in r_insp["failures"]), r_insp["failures"])


class TestFulcioAndCosignHardening(unittest.TestCase):
    def _make_oidc(self, key, *, iss="https://oidc.arda.local", aud="sigstore"):
        pub = key.public_key().public_numbers()
        b64u = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
        i2b = lambda n: n.to_bytes((n.bit_length() + 7) // 8, "big")
        jwks = {"keys": [{"kty": "RSA", "kid": "k1", "n": b64u(i2b(pub.n)), "e": b64u(i2b(pub.e))}]}
        hdr = b64u(json.dumps({"alg": "RS256", "kid": "k1"}).encode())
        now = int(datetime.now(timezone.utc).timestamp())
        pay = b64u(json.dumps({"iss": iss, "aud": aud, "email": "b@arda.local", "exp": now + 300}).encode())
        sig = key.sign(f"{hdr}.{pay}".encode(), padding.PKCS1v15(), hashes.SHA256())
        return f"{hdr}.{pay}.{b64u(sig)}", jwks, iss

    def test_forged_inclusion_proof_ttl_cap_and_aud(self):
        from fulcio_ca import FulcioCA, FulcioError, TransparencyLog, verify_oidc_jwt

        # TTL > 10 minutes rejected
        with self.assertRaises(FulcioError):
            FulcioCA.create_test_ca(ttl_minutes=15)

        # Forged inclusion proof with fabricated prev_hash rejected
        log = TransparencyLog()
        log.append({"identity": "a@arda.local", "issuer": "https://oidc", "cert_sha256": "11" * 32})
        fake_prev = "de" * 32
        fake_body = {
            "index": 0,
            "timestamp": "2026-12-21T00:00:00+00:00",
            "identity": "evil@attacker",
            "issuer": "https://oidc",
            "cert_sha256": "22" * 32,
            "prev_hash": fake_prev,
        }
        fake_hash = TransparencyLog._entry_hash(fake_prev, fake_body)
        fake_entry = {**fake_body, "entry_hash": fake_hash}
        forged_proof = {"index": 0, "entry_hashes": [fake_hash], "entry": fake_entry}
        self.assertFalse(log.verify_inclusion(forged_proof))

        # Missing or wrong audience rejected
        k = rsa.generate_private_key(65537, 2048)
        tok, jwks, iss = self._make_oidc(k, aud="sigstore")
        with self.assertRaises(FulcioError):
            verify_oidc_jwt(tok, jwks, issuer=iss)
        with self.assertRaises(FulcioError):
            verify_oidc_jwt(tok, jwks, issuer=iss, audience="wrong-aud")

        # Issuance always logged to default log when log=None
        ca = FulcioCA.create_test_ca(ttl_minutes=10)
        csr_k = rsa.generate_private_key(65537, 2048)
        csr = x509.CertificateSigningRequestBuilder().subject_name(x509.Name([])).sign(csr_k, hashes.SHA256())
        issued = ca.issue_certificate(csr.public_bytes(serialization.Encoding.PEM), tok, jwks, issuer=iss, audience="sigstore")
        self.assertEqual(issued["log_index"], 0)
        self.assertEqual(len(ca.log.entries), 1)

        # Cosign: unpinned call rejected, expired cert rejected
        from cosign_verification import verify_blob_with_bundle, verify_fulcio_certificate_identity

        unpinned = verify_blob_with_bundle("a.bin", "a.bundle")
        self.assertFalse(unpinned.ok)
        self.assertEqual(unpinned.reason, "no_trust_anchor_pinned")

        self.assertTrue(
            verify_fulcio_certificate_identity(issued["certificate_pem"], "b@arda.local", ca_cert_pem=ca.ca_cert_pem)
        )
        self.assertFalse(
            verify_fulcio_certificate_identity(
                issued["certificate_pem"],
                "b@arda.local",
                ca_cert_pem=ca.ca_cert_pem,
                at_time=datetime.now(timezone.utc) + timedelta(minutes=30),
            )
        )


class TestKubeArmorEmptyAllowlistPosture(unittest.TestCase):
    def test_default_posture_block_and_audit_with_empty_allowlist(self):
        from kubearmor_policy import ACTION_AUDIT, ACTION_BLOCK, KubeArmorEngine, KubeArmorPolicy

        p_block = KubeArmorPolicy.from_dict({
            "metadata": {"name": "strict-block"},
            "spec": {"defaultPosture": {"file": "block"}},
        })
        dec = KubeArmorEngine([p_block]).evaluate({"kind": "file", "path": "/tmp/anything"})
        self.assertEqual(dec.action, ACTION_BLOCK)

        p_audit = KubeArmorPolicy.from_dict({
            "metadata": {"name": "strict-audit"},
            "spec": {"defaultPosture": {"network": "audit"}},
        })
        dec2 = KubeArmorEngine([p_audit]).evaluate({"kind": "network", "protocol": "tcp"})
        self.assertEqual(dec2.action, ACTION_AUDIT)


class TestBpfAbiAndHygiene(unittest.TestCase):
    def test_gen18_96_byte_abi_and_bpf_source_invariants(self):
        audit_struct = struct.Struct("<5Q10I16s")
        self.assertEqual(audit_struct.size, 96)
        packed = audit_struct.pack(
            123456789, 1, 42, 7, 9999,
            2049, 2, 1001, 1001, 1000,
            1, 2, 8, 1, 1, b"bash".ljust(16, b"\x00"),
        )
        self.assertEqual(len(packed), 96)
        unpacked = audit_struct.unpack(packed)
        self.assertEqual(unpacked[13], 1)  # abi_version == 1

        bpf_dir = _SERVICES / "bpf"
        bpf_c = (bpf_dir / "arda_physical_lsm.c").read_text(encoding="utf-8")
        loader_c = (bpf_dir / "arda_lsm_loader.c").read_text(encoding="utf-8")
        self.assertIn("#define ARDA_S_VERITY_FL  0x00010000U", bpf_c)
        self.assertNotIn("0x00200000U\n", bpf_c.split("ARDA_S_VERITY_FL")[0])
        self.assertIn("bpf_ktime_get_boot_ns()", bpf_c)
        self.assertNotIn("bpf_ktime_get_boottime_ns", bpf_c)
        abi_h = (bpf_dir / "arda_audit_abi_v1.h").read_text(encoding="utf-8")
        self.assertIn('#include "arda_audit_abi_v1.h"', bpf_c)
        self.assertIn("_Static_assert(sizeof(struct arda_audit_event_v1) == 96", abi_h)
        for sym in ("arda_audit_ringbuf", "arda_audit_seq", "arda_audit_loss_counters"):
            self.assertIn(sym, bpf_c)
            self.assertIn(f'"{sym}"', loader_c)
        for exempt in ("ARDA_PF_KTHREAD", "ARDA_AF_UNIX", "ARDA_AF_NETLINK"):
            self.assertIn(exempt, bpf_c)

    def test_node_identity_atomic_write(self):
        from node_identity_service import NodeIdentityService

        with tempfile.TemporaryDirectory() as td:
            kp = os.path.join(td, "node.key")
            svc = NodeIdentityService(key_path=kp)
            svc.initialize()
            self.assertTrue(os.path.exists(kp))
            self.assertEqual(stat.S_IMODE(os.stat(kp).st_mode), 0o600)
            self.assertEqual([f for f in os.listdir(td) if ".tmp." in f], [])


if __name__ == "__main__":
    unittest.main()
