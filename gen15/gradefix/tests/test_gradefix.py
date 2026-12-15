"""Unit tests for gen15 gradefix (no root, no TPM, no ARDA runtime needed).

Run:  python3 -m unittest discover -s gen15/gradefix/tests -v
Optional real-evidence check (public certs only, never committed):
  GRADEFIX_REAL_CERTS=/path/with/{ek.der,ekica.der,trust/} python3 -m unittest ...
"""
from __future__ import annotations

import datetime as dt
import hashlib
import importlib.util
import json
import os
import sys
import tempfile
import types
import unittest
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

HERE = Path(__file__).resolve().parent
GF = HERE.parent
PATCHED = GF / "patched"

UTC = dt.timezone.utc
NOW = dt.datetime.now(UTC)


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _ensure_pkg(name: str):
    if name not in sys.modules:
        pkg = types.ModuleType(name)
        pkg.__path__ = []  # namespace-like
        sys.modules[name] = pkg
    return sys.modules[name]


_ensure_pkg("backend")
_ensure_pkg("backend.services")
tec = _load("backend.services.tpm_ek_chain", PATCHED / "tpm_ek_chain.py")


def _name(cn: str, *, printable: bool = False, org: str = "Test Corp") -> x509.Name:
    from cryptography.x509.name import _ASN1Type

    t = _ASN1Type.PrintableString if printable else _ASN1Type.UTF8String
    return x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "US", _ASN1Type.PrintableString),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, org, t),
        x509.NameAttribute(NameOID.COMMON_NAME, cn, t),
    ])


def _cert(subject, issuer, pub, signer, *, ca: bool, pathlen=None, ek=False,
          not_before=None, not_after=None, issuer_name_override=None):
    b = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer_name_override or issuer)
        .public_key(pub)
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before or NOW - dt.timedelta(days=1))
        .not_valid_after(not_after or NOW + dt.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=pathlen), critical=True)
    )
    if ek:
        b = b.add_extension(x509.ExtendedKeyUsage([x509.ObjectIdentifier("2.23.133.8.1")]), critical=False)
    return b.sign(signer, hashes.SHA256())


def _pem(c):
    return c.public_bytes(serialization.Encoding.PEM)


def _der(c):
    return c.public_bytes(serialization.Encoding.DER)


class Chain:
    """root -> policy -> factory(pathlen1) -> device ekica(pathlen0) -> EK leaf."""

    def __init__(self, *, expired_leaf=False):
        self.k_root = ec.generate_private_key(ec.SECP384R1())
        self.k_pol = ec.generate_private_key(ec.SECP384R1())
        self.k_fac = ec.generate_private_key(ec.SECP384R1())
        self.k_ica = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.k_ek = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        n_root, n_pol, n_fac = _name("Root"), _name("Policy CA"), _name("Factory ICA")
        n_ica_printable = _name("DEVICE EKICA", printable=True)
        n_ica_utf8 = _name("DEVICE EKICA", printable=False)
        self.root = _cert(n_root, n_root, self.k_root.public_key(), self.k_root, ca=True)
        self.pol = _cert(n_pol, n_root, self.k_pol.public_key(), self.k_root, ca=True)
        self.fac = _cert(n_fac, n_pol, self.k_fac.public_key(), self.k_pol, ca=True, pathlen=1)
        # Subject encoded PrintableString, the leaf's issuer field UTF8String:
        # same name under RFC 5280 comparison, different DER (the Pluton case).
        self.ica = _cert(n_ica_printable, n_fac, self.k_ica.public_key(), self.k_fac, ca=True, pathlen=0)
        kw = {}
        if expired_leaf:
            kw = dict(not_before=NOW - dt.timedelta(days=10), not_after=NOW - dt.timedelta(days=1))
        self.ek = _cert(_name("PlutonId X"), n_ica_utf8, self.k_ek.public_key(), self.k_ica,
                        ca=False, ek=True, **kw)

    def ek_pub_pem(self, key=None):
        k = key or self.k_ek
        return k.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)

    def write(self, d: Path):
        trust = d / "trust"
        trust.mkdir(parents=True, exist_ok=True)
        (trust / tec.PLUTON_ROOT).write_bytes(_pem(self.root))
        (trust / tec.PLUTON_POLICY).write_bytes(_pem(self.pol))
        (trust / tec.PLUTON_FACTORY).write_bytes(_pem(self.fac))
        (d / "ek.der").write_bytes(_der(self.ek))
        (d / "ekica.der").write_bytes(_der(self.ica))
        (d / "ekpub.pem").write_bytes(self.ek_pub_pem())
        return trust


class TestEkChain(unittest.TestCase):
    def setUp(self):
        self.c = Chain()

    def _verify(self, **kw):
        return tec.verify_ek_chain(
            _der(self.c.ek), [_der(self.c.ica), _pem(self.c.fac), _pem(self.c.pol)], _pem(self.c.root),
            tpm_ek_public_pem=self.c.ek_pub_pem(), **kw)

    def test_valid_chain_with_name_encoding_difference(self):
        r = self._verify()
        self.assertTrue(r["chain_verified"], r)
        self.assertTrue(r["spki_match"], r)
        self.assertEqual(r["reason"], "ok")
        self.assertEqual(len(r["chain"]), 5)

    def test_spki_mismatch(self):
        other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        r = tec.verify_ek_chain(_der(self.c.ek), [_der(self.c.ica), _pem(self.c.fac), _pem(self.c.pol)],
                                _pem(self.c.root), tpm_ek_public_pem=self.c.ek_pub_pem(other))
        self.assertTrue(r["chain_verified"])
        self.assertFalse(r["spki_match"])
        self.assertEqual(r["reason"], "ek_certificate_spki_mismatch")

    def test_forged_leaf_signature(self):
        rogue = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        forged = _cert(_name("PlutonId X"), _name("DEVICE EKICA"), self.c.k_ek.public_key(), rogue, ca=False, ek=True)
        r = tec.verify_ek_chain(_der(forged), [_der(self.c.ica), _pem(self.c.fac), _pem(self.c.pol)], _pem(self.c.root))
        self.assertFalse(r["chain_verified"])
        self.assertTrue(r["reason"].startswith("signature_invalid:depth0"), r["reason"])

    def test_wrong_root_pin(self):
        r = self._verify(pinned_root_sha256="00" * 32)
        self.assertFalse(r["chain_verified"])
        self.assertEqual(r["reason"], "trust_anchor_fingerprint_mismatch")

    def test_other_root(self):
        k = ec.generate_private_key(ec.SECP384R1())
        n = _name("Root")
        fake_root = _cert(n, n, k.public_key(), k, ca=True)
        r = tec.verify_ek_chain(_der(self.c.ek), [_der(self.c.ica), _pem(self.c.fac), _pem(self.c.pol)], _pem(fake_root))
        self.assertFalse(r["chain_verified"])

    def test_expired_leaf(self):
        c = Chain(expired_leaf=True)
        r = tec.verify_ek_chain(_der(c.ek), [_der(c.ica), _pem(c.fac), _pem(c.pol)], _pem(c.root))
        self.assertFalse(r["chain_verified"])
        self.assertEqual(r["reason"], "certificate_outside_validity:depth0")

    def test_missing_intermediate(self):
        r = tec.verify_ek_chain(_der(self.c.ek), [_pem(self.c.fac), _pem(self.c.pol)], _pem(self.c.root))
        self.assertFalse(r["chain_verified"])

    def test_garbage_never_raises(self):
        r = tec.verify_ek_chain(b"junk", [], b"junk")
        self.assertFalse(r["chain_verified"])
        self.assertIn("certificate_parse_failed", r["reason"])

    def test_verify_pluton_ek_pins_enforced(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            trust = self.c.write(d)
            r = tec.verify_pluton_ek(str(d / "ek.der"), str(d / "ekica.der"), str(d / "ekpub.pem"), str(trust))
            self.assertFalse(r["chain_verified"])
            self.assertTrue(r["reason"].startswith("anchor_pin_mismatch"), r)
            r = tec.verify_pluton_ek(str(d / "ek.der"), str(d / "ekica.der"), str(d / "ekpub.pem"), str(trust),
                                     enforce_pins=False)
            self.assertTrue(r["chain_verified"] and r["spki_match"], r)

    def test_der_to_pem(self):
        pem = tec.der_to_pem(_der(self.c.ica))
        self.assertTrue(pem.startswith(b"-----BEGIN CERTIFICATE-----"))

    @unittest.skipUnless(os.environ.get("GRADEFIX_REAL_CERTS"), "real public certs not supplied")
    def test_real_lenovo_pluton_chain(self):
        d = Path(os.environ["GRADEFIX_REAL_CERTS"])
        r = tec.verify_pluton_ek(str(d / "ek.der"), str(d / "ekica.der"), None, str(d / "trust"))
        self.assertTrue(r["chain_verified"], r)


# ---------------------------------------------------------------- grader
grade = _load("backend.services.valinor_os_grade", PATCHED / "valinor_os_grade.py")


def _status():
    return {
        "enforcement_mode": "scoped_strict",
        "is_authoritative": True,
        "is_simulation": False,
        "required_maps": {"all_required_present": True},
        "policy_projection_state": {"generation_hash_prefix": "1", "redline_rule_count": 7},
        "phase3_measured_identity": {"required_maps": {"active_records": [
            {"state": "active", "enforcement_mode": "fsverity_strict", "generation": 15, "manifest_id": "m"}]}},
    }


def _verdict():
    return {
        "gate": {"local_evidence": {
            "tpm_quote_verification": {"ok": True},
            "software_state_binding": {"available": True, "bound": True},
            "chain_hash": "abc",
        }},
        "signed_verdict": {
            "issued_at": NOW.isoformat(), "ok": True, "production_ready": True, "failures": [],
            "tpm_identity": {"present": True, "manufacturer_rooted": True, "ak_certified_by_ek": True},
        },
    }


def _boot():
    return {
        "secure_boot": {"available": True, "enabled": True},
        "setup_mode": {"available": True, "enabled": False},
        "lockdown": {"available": True, "value": "none [integrity] confidentiality"},
        "kernel_release": {"value": "6.12.111-valinor"},
        "pcrs": {"0": "a", "1": "b", "7": "c", "11": "d"},
    }


class TestGrader(unittest.TestCase):
    def _eval(self, **kw):
        return grade.evaluate_valinor_os_grade(status=_status(), verifier_result=_verdict(),
                                               boot_measurement=_boot(), signature_verified=True, **kw)

    def test_unchanged_without_ek_chain(self):
        r = self._eval()
        self.assertTrue(r["ok"], r["failures"])
        self.assertEqual(r["ek_chain_policy"], "advisory")
        self.assertFalse(r["advisory_checks"]["manufacturer_chain_verified"])

    def test_advisory_does_not_fail(self):
        r = self._eval(ek_chain={"verified": False})
        self.assertTrue(r["ok"])
        self.assertTrue(r["hardware_checks"]["manufacturer_rooted_tpm"])

    def test_fail_closed_unverified(self):
        r = self._eval(ek_chain={"verified": False}, require_ek_chain=True)
        self.assertFalse(r["ok"])
        self.assertIn("hardware:manufacturer_rooted_tpm", r["failures"])

    def test_fail_closed_missing(self):
        r = self._eval(require_ek_chain=True)
        self.assertFalse(r["ok"])

    def test_fail_closed_verified(self):
        r = self._eval(ek_chain={"verified": True}, require_ek_chain=True)
        self.assertTrue(r["ok"], r["failures"])
        self.assertEqual(r["ek_chain_policy"], "fail_closed")

    def test_hardware_check_keys_unchanged(self):
        r = self._eval(ek_chain={"verified": True}, require_ek_chain=True)
        self.assertEqual(sorted(r["hardware_checks"]), sorted([
            "software_os_grade", "valinor_kernel", "secure_boot_enabled", "setup_mode_disabled",
            "efi_lockdown", "required_pcrs_present", "tpm_quote_verified", "manufacturer_rooted_tpm",
            "software_state_bound", "signed_verdict_present", "remote_verifier_signed_fresh",
            "signed_verdict_green"]))


# ------------------------------------------------------------ live adapter
for _stub, attrs in {
    "backend.services.boot_measurement": {"measure_boot_state": lambda pcrs=None: {}},
    "backend.services.os_enforcement_service": {"OsEnforcementService": object},
    "backend.services.phase4_rollout_control": {"RolloutControlError": Exception, "TrustedVerifierVerdict": object},
}.items():
    m = types.ModuleType(_stub)
    for k, v in attrs.items():
        setattr(m, k, v)
    sys.modules.setdefault(_stub, m)

live = _load("backend.services.valinor_os_grade_live", PATCHED / "valinor_os_grade_live.py")


class TestLiveAdapter(unittest.TestCase):
    def test_policy_parsing(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "pol.json"
            self.assertFalse(live.require_ek_chain_from_policy(p))
            p.write_text(json.dumps({"require_ek_chain_verified": True}))
            self.assertTrue(live.require_ek_chain_from_policy(p))
            p.write_text(json.dumps({"require_ek_chain_verified": False}))
            self.assertFalse(live.require_ek_chain_from_policy(p))
            p.write_text("{not json")
            self.assertTrue(live.require_ek_chain_from_policy(p))  # unreadable -> fail closed

    def _evidence(self, d: Path, c: Chain, *, capture_ok=True):
        (d / "03_ek_cert_0x01c00002.bin").write_bytes(_der(c.ek))
        (d / live.PLUTON_DEVICE_EKICA).write_bytes(_der(c.ica))
        (d / live.PLUTON_EK_PUBLIC).write_bytes(c.ek_pub_pem())
        (d / "other.txt").write_text("x")
        names = ["03_ek_cert_0x01c00002.bin", live.PLUTON_DEVICE_EKICA, live.PLUTON_EK_PUBLIC, "other.txt"]
        fh = {n: hashlib.sha256((d / n).read_bytes()).hexdigest() for n in names}
        chain_hash = hashlib.sha256("".join(v for _, v in sorted(fh.items())).encode()).hexdigest()
        bundle = {"file_hashes": fh, "chain_hash": chain_hash, "tpm_identity": {"ek_certificate": {
            "source": "microsoft_pluton_tpm_nv", "certificate_path": str(d / "03_ek_cert_0x01c00002.bin"),
            "chain_verified": capture_ok, "spki_match": capture_ok}}}
        bp = d / "07_sovereign_attestation.json"
        bp.write_text(json.dumps(bundle))
        return bp, {"gate": {"local_evidence": {"chain_hash": chain_hash}}}

    def _with_trust(self, trust: Path):
        orig = live.verify_pluton_ek

        def fake(a, b, c_):
            return tec.verify_pluton_ek(a, b, c_, str(trust), enforce_pins=False)
        live.verify_pluton_ek = fake
        self.addCleanup(setattr, live, "verify_pluton_ek", orig)

    def test_inspect_ok(self):
        c = Chain()
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            trust = c.write(d / "t")
            self._with_trust(trust)
            bp, vr = self._evidence(d, c)
            r = live.inspect_ek_chain_evidence(vr, bp)
            self.assertTrue(r["verified"], r)

    def test_inspect_capture_said_no(self):
        c = Chain()
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            self._with_trust(c.write(d / "t"))
            bp, vr = self._evidence(d, c, capture_ok=False)
            r = live.inspect_ek_chain_evidence(vr, bp)
            self.assertFalse(r["verified"])
            self.assertTrue(r["regrade_chain_verified"])

    def test_inspect_chain_hash_not_bound(self):
        c = Chain()
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            self._with_trust(c.write(d / "t"))
            bp, _ = self._evidence(d, c)
            r = live.inspect_ek_chain_evidence({"gate": {"local_evidence": {"chain_hash": "f" * 64}}}, bp)
            self.assertFalse(r["verified"])
            self.assertEqual(r["reason"], "evidence_chain_hash_mismatch")

    def test_inspect_tampered_file(self):
        c = Chain()
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            self._with_trust(c.write(d / "t"))
            bp, vr = self._evidence(d, c)
            (d / live.PLUTON_EK_PUBLIC).write_bytes(c.ek_pub_pem(rsa.generate_private_key(public_exponent=65537, key_size=2048)))
            r = live.inspect_ek_chain_evidence(vr, bp)
            self.assertFalse(r["verified"])
            self.assertEqual(r["reason"], "evidence_file_hash_mismatch:" + live.PLUTON_EK_PUBLIC)

    def test_inspect_missing_bundle(self):
        r = live.inspect_ek_chain_evidence({}, Path("/nonexistent/07.json"))
        self.assertFalse(r["verified"])


# --------------------------------------------------- capture (live attestation)
for _stub, attrs in {
    "backend.services.measured_identity": {"MeasuredProjectionGenerationStore": object},
}.items():
    m = types.ModuleType(_stub)
    for k, v in attrs.items():
        setattr(m, k, v)
    sys.modules.setdefault(_stub, m)
p4 = _load("backend.services.phase4_live_attestation", PATCHED / "phase4_live_attestation.py")


class TestCapture(unittest.TestCase):
    def test_no_openssl_exec_in_pluton_path(self):
        import inspect
        src = inspect.getsource(p4.Phase4LiveAttestationService._verify_microsoft_pluton_nv_ek_certificate)
        self.assertNotIn('"openssl"', src)
        self.assertNotIn("subprocess", src)

    def _run_capture(self, c: Chain, ek_key=None, fail_nv=False):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        d = Path(td.name)
        trust = c.write(d / "t")
        ev = d / "ev"
        ev.mkdir()
        cert_path = ev / "03_ek_cert_0x01c00002.bin"
        cert_path.write_bytes(_der(c.ek))
        calls = []

        svc = p4.Phase4LiveAttestationService.__new__(p4.Phase4LiveAttestationService)

        def run(args, **kw):
            calls.append(list(args))
            out = args[args.index("-o") + 1]
            Path(out).write_bytes(c.ek_pub_pem(ek_key))

        def nv(index, path):
            calls.append(["nvread", index])
            if fail_nv:
                raise p4.Phase4LiveAttestationError("nv read failed")
            Path(path).write_bytes(_der(c.ica))
        svc._run = run
        svc._tpm2_command = lambda sub, *a: ["/usr/bin/tpm2", sub, *a]
        svc._capture_binary_nv_index = nv
        svc._sha256_file = lambda p: hashlib.sha256(Path(p).read_bytes()).hexdigest()
        orig_dir, orig_verify = tec.PLUTON_TRUST_DIR, tec.verify_pluton_ek
        tec.PLUTON_TRUST_DIR = str(trust)
        tec.verify_pluton_ek = lambda a, b, c_=None, trust_dir=str(trust), **k: orig_verify(a, b, c_, str(trust), enforce_pins=False)
        self.addCleanup(setattr, tec, "PLUTON_TRUST_DIR", orig_dir)
        self.addCleanup(setattr, tec, "verify_pluton_ek", orig_verify)
        r = svc._verify_microsoft_pluton_nv_ek_certificate(
            evidence_dir=str(ev), primary_ctx="/x/primary.ctx", certificate_path=str(cert_path),
            nv_info_path=str(ev / "nv.txt"), nv_index="0x01c00002", manufacturer="Microsoft (MSFT)")
        return r, calls, ev

    def test_capture_verifies(self):
        r, calls, ev = self._run_capture(Chain())
        self.assertTrue(r["chain_verified"], r)
        self.assertTrue(r["spki_match"])
        self.assertTrue(r["present"])
        self.assertEqual(calls[0][:2], ["/usr/bin/tpm2", "readpublic"])
        self.assertTrue((ev / "03_pluton_device_ekica.pem").read_bytes().startswith(b"-----BEGIN"))
        self.assertTrue((ev / "03_pluton_intermediates.pem").is_file())

    def test_capture_spki_mismatch(self):
        c = Chain()
        r, _, _ = self._run_capture(c, ek_key=rsa.generate_private_key(public_exponent=65537, key_size=2048))
        self.assertFalse(r["chain_verified"])
        self.assertTrue(r["chain_signature_verified"])
        self.assertEqual(r["reason"], "pluton_ek_certificate_spki_mismatch")

    def test_capture_nv_failure(self):
        r, _, _ = self._run_capture(Chain(), fail_nv=True)
        self.assertFalse(r["chain_verified"])
        self.assertEqual(r["reason"], "pluton_ek_certificate_verification_failed")
        self.assertTrue(r["present"])


if __name__ == "__main__":
    unittest.main()
