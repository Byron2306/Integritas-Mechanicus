"""gen16 piece 5: Lenovo-side verifier session client (challenge -> ActivateCredential -> proof) wired into the
live capture and the post-boot gate, exercised against the real Acer-side piece 3 code with mocked TPM commands."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import sys
import tempfile
import types
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _harness as H  # noqa: E402
from test_verifier_session import EKFIX, REAL, b, config, make_attest, sign_attest, tpm2b_rsa_public  # noqa: E402

Q = H.load("tpm_quote_verify", H.PATCHED / "tpm_quote_verify.py")
S = H.load("verifier_session", H.PATCHED / "verifier_session.py")
C = H.load("ak_credential_client", H.PATCHED / "ak_credential_client.py")

from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: E402


class FakeCompleted:
    def __init__(self, rc=0, stderr=""):
        self.returncode, self.stderr, self.stdout = rc, stderr, ""


def write(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as handle:
        handle.write(data if isinstance(data, bytes) else data.encode())


class ClientAgainstAcer(unittest.TestCase):
    SEL = "sha256:0,1,4,7,8,9,11"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ev = os.path.join(self.tmp.name, "evidence")
        self.ak = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.ek = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.ak_pub = tpm2b_rsa_public(self.ak)
        self.ek_pub = tpm2b_rsa_public(self.ek, signing=False)
        write(os.path.join(self.ev, "ak", "ak.pub"), self.ak_pub)
        write(os.path.join(self.ev, "ak", "ak.ctx"), b"ak-ctx")
        write(os.path.join(self.ev, "ak", "primary.ctx"), b"ek-ctx")
        write(os.path.join(self.ev, "03_ek_public.pem"), self.ek_pub)
        self.cfg = config(self.tmp.name)
        self.store = S.SessionStore(ttl=300)
        self.made = {}
        self.requests = []
        self.ek_ok = True

    def makecredential(self, ek, name, secret):
        self.made.update(ek=ek, name=name, secret=secret)
        return b"credential-blob-for-" + name.encode()[:8]

    def poster(self, url, payload):
        self.requests.append((url, payload))
        return S.issue_challenge(self.store, self.cfg, payload, makecredential=self.makecredential,
                                 ek_chain_checker=lambda *a: {"ok": self.ek_ok, "reason": None if self.ek_ok else "chain"})

    def runner(self, command, **kwargs):
        # Simulated TPM ActivateCredential: writes the secret the (fake) MakeCredential sealed.
        self.activate_cmd = command
        blob = Path(command[command.index("-i") + 1]).read_bytes()
        if not blob.startswith(b"credential-blob"):
            return FakeCompleted(1, "bad blob")
        Path(command[command.index("-o") + 1]).write_bytes(self.made["secret"])
        return FakeCompleted(0)

    def client(self, **kw):
        return C.VerifierSessionClient("http://100.100.171.61:8766/verify/phase4", poster=kw.get("poster", self.poster),
                                       runner=kw.get("runner", self.runner),
                                       command_builder=lambda a, e, bl, o: ["tpm2_activatecredential", "-c", a, "-C", e, "-i", bl, "-o", o])

    def quote(self, nonce):
        qn = Q.ak_qualified_name_under_ek(self.ek_pub[2:], self.ak_pub[2:])
        attest = make_attest(self.SEL, H.GEN16_PCRS, nonce, qualified_signer=qn)
        sig = sign_attest(self.ak, attest)
        write(os.path.join(self.ev, "04_tpm_quote.bin"), attest)
        write(os.path.join(self.ev, "04_quote_nonce.txt"), nonce + "\n")
        ev = H.evidence(self.SEL, H.GEN16_PCRS)
        ev["tpm_pcr_quote"].update(nonce=nonce, nonce_source="verifier_supplied",
                                   quote_blob_b64=base64.b64encode(attest).decode(),
                                   signature_blob_b64=base64.b64encode(sig).decode(),
                                   ak_public_b64=base64.b64encode(self.ak_pub).decode(),
                                   ak_public_tpm2b_b64=base64.b64encode(self.ak_pub).decode(),
                                   ek_public_b64=base64.b64encode(self.ek_pub).decode())
        return ev

    def verify(self, ev, fields):
        return S.verify_with_session(self.store, self.cfg, session_id=fields["session_id"],
                                     credential_proof_hex=fields["credential_proof"], evidence_bundle=ev,
                                     pcr_policy_selection=self.SEL)

    def test_challenge_url(self):
        self.assertEqual(C.challenge_url_for("http://100.100.171.61:8766/verify/phase4"), "http://100.100.171.61:8766/challenge/phase4")
        self.assertEqual(C.challenge_url_for("http://h:1/verify/phase4?x=1"), "http://h:1/challenge/phase4")

    def test_session_mode_flag(self):
        self.assertFalse(C.session_mode_enabled({}))
        self.assertFalse(C.session_mode_enabled({"ARDA_GEN16_VERIFIER_SESSION": "0"}))
        self.assertTrue(C.session_mode_enabled({"ARDA_GEN16_VERIFIER_SESSION": "1"}))

    def test_full_round_trip_accepted_by_acer(self):
        c = self.client()
        nonce = c.begin(self.ev)
        url, payload = self.requests[0]
        self.assertTrue(url.endswith("/challenge/phase4"))
        self.assertEqual(b(payload["ak_public_tpm2b_b64"]), self.ak_pub)
        self.assertEqual(b(payload["ek_public_tpm2b_b64"]), self.ek_pub)
        self.assertIn(self.ev + "/ak/ak.ctx", self.activate_cmd)
        self.assertIn(self.ev + "/ak/primary.ctx", self.activate_cmd)
        ev = self.quote(nonce)
        fields = c.finish(self.ev)
        self.assertEqual(set(fields), {"session_id", "credential_proof"})
        out = self.verify(ev, fields)
        self.assertEqual(out["failures"], [])
        self.assertTrue(out["ak_credential"]["ok"])
        self.assertIsNone(c._secret)
        self.assertNotIn(self.made["secret"].hex(), json.dumps(c.report))

    @unittest.skipUnless(EKFIX.is_dir(), "EK fixtures missing")
    def test_real_lenovo_ek_material_is_sent(self):
        shutil.copy(EKFIX / "ek-cert-0x01c00002.der", os.path.join(self.ev, "03_ek_cert_0x01c00002.bin"))
        shutil.copy(EKFIX / "device-ekica.der", os.path.join(self.ev, "03_pluton_device_ekica.der"))
        ident = json.loads((EKFIX / "identity-03_tpm_identity.json").read_text())
        cert_path = (ident.get("ek_certificate") or {}).get("certificate_path") or ""
        write(os.path.join(self.ev, "03_tpm_identity.json"), json.dumps({"ek_certificate": {"certificate_path": cert_path}}))
        m = C.challenge_material(self.ev)
        self.assertEqual(b(m["ek_certificate_b64"]), (EKFIX / "ek-cert-0x01c00002.der").read_bytes())
        self.assertEqual([b(x) for x in m["ek_intermediates_b64"]], [(EKFIX / "device-ekica.der").read_bytes()])

    def test_certificate_path_outside_evidence_dir_ignored(self):
        outside = os.path.join(self.tmp.name, "outside.bin")
        write(outside, b"not-a-cert")
        write(os.path.join(self.ev, "03_tpm_identity.json"), json.dumps({"ek_certificate": {"certificate_path": outside}}))
        self.assertIsNone(C.challenge_material(self.ev)["ek_certificate_b64"])

    def test_verifier_ek_chain_failure_refused(self):
        self.ek_ok = False
        with self.assertRaisesRegex(C.AkCredentialClientError, "EK chain"):
            self.client().begin(self.ev)

    def test_ak_name_mismatch_refused(self):
        def bad(url, payload):
            r = self.poster(url, payload)
            r["ak_name"] = "000b" + "00" * 32
            return r
        with self.assertRaisesRegex(C.AkCredentialClientError, "ak_name"):
            self.client(poster=bad).begin(self.ev)

    def test_missing_credential_blob_refused(self):
        def bad(url, payload):
            r = self.poster(url, payload)
            r["credential_blob_b64"] = None
            return r
        with self.assertRaisesRegex(C.AkCredentialClientError, "credential blob"):
            self.client(poster=bad).begin(self.ev)

    def test_bad_nonce_refused(self):
        def bad(url, payload):
            r = self.poster(url, payload)
            r["nonce"] = "zz"
            return r
        with self.assertRaisesRegex(C.AkCredentialClientError, "nonce"):
            self.client(poster=bad).begin(self.ev)

    def test_activate_failure_refused(self):
        with self.assertRaisesRegex(C.AkCredentialClientError, "activatecredential failed"):
            self.client(runner=lambda cmd, **k: FakeCompleted(1, "policy fail")).begin(self.ev)

    def test_challenge_transport_error_refused(self):
        def down(url, payload):
            raise C.AkCredentialClientError("challenge rejected: HTTP 404")
        with self.assertRaisesRegex(C.AkCredentialClientError, "404"):
            self.client(poster=down).begin(self.ev)

    def test_missing_ak_context_refused(self):
        os.unlink(os.path.join(self.ev, "ak", "ak.ctx"))
        with self.assertRaisesRegex(C.AkCredentialClientError, "context missing"):
            self.client().begin(self.ev)

    def test_wrong_secret_gives_proof_acer_rejects(self):
        def wrong(cmd, **k):
            Path(cmd[cmd.index("-o") + 1]).write_bytes(b"\x00" * 32)
            return FakeCompleted(0)
        c = self.client(runner=wrong)
        nonce = c.begin(self.ev)
        ev = self.quote(nonce)
        self.assertIn("verifier_ak_credential_unproven", self.verify(ev, c.finish(self.ev))["failures"])

    def test_finish_detects_nonce_swap(self):
        c = self.client()
        c.begin(self.ev)
        self.quote("11" * 16)
        with self.assertRaisesRegex(C.AkCredentialClientError, "nonce differs"):
            c.finish(self.ev)

    def test_finish_without_begin(self):
        with self.assertRaises(C.AkCredentialClientError):
            self.client().finish(self.ev)

    def test_proof_bound_to_quote(self):
        c = self.client()
        nonce = c.begin(self.ev)
        ev = self.quote(nonce)
        fields = c.finish(self.ev)
        other = make_attest(self.SEL, H.GEN16_PCRS, nonce, reset_count=125)
        ev2 = json.loads(json.dumps(ev))
        ev2["tpm_pcr_quote"]["quote_blob_b64"] = base64.b64encode(other).decode()
        self.assertTrue(self.verify(ev2, fields)["failures"])


def load_live():
    if "backend.services.measured_identity" not in sys.modules:
        m = types.ModuleType("backend.services.measured_identity")
        m.MeasuredProjectionGenerationStore = object
        sys.modules["backend.services.measured_identity"] = m
    H.load("boot_measurement", H.SRC / "boot_measurement.py")
    H.pcr_policy()
    return H.load("phase4_live_attestation", H.PATCHED / "phase4_live_attestation.py")


class CaptureHook(unittest.TestCase):
    """Drive the patched capture() with every TPM step stubbed, to test the nonce-provider hook."""

    def setUp(self):
        self.L = load_live()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.svc = self.L.Phase4LiveAttestationService()
        self.quoted = []
        svc = self.svc
        svc._assert_tools = lambda: None
        svc._assert_tpm_device = lambda: None
        svc._read_machine_id = lambda: "machine"
        svc._collect_software_state_binding = lambda: {"available": True, "bound": True}
        svc._extend_software_state_binding = lambda d, s, t: s
        svc._capture_tpm_properties = lambda d: None
        svc._capture_pcr_values = lambda d, t: dict(H.GEN16_PCRS)

        def identity(ak_dir, d, t):
            write(os.path.join(ak_dir, "ak.pub"), b"akpub")
            return {"ak_context_path": os.path.join(ak_dir, "ak.ctx")}
        svc._capture_tpm_identity = identity

        def quote(d, ctx, nonce, t):
            self.quoted.append(nonce)
            write(os.path.join(d, "04_tpm_quote.bin"), b"attest")
            return {"nonce": nonce}
        svc._capture_quote = quote
        svc._verify_quote = lambda d, n, t: {"ok": True}
        svc._assemble_bundle = lambda **kw: {"nonce": kw["nonce"], "provider": getattr(svc, "_gen16_verifier_nonce", None)}
        self.L.QUOTE_NONCE_PROVIDER = None

    def test_provider_nonce_is_quoted(self):
        self.L.QUOTE_NONCE_PROVIDER = lambda d: "ab" * 16
        r = self.svc.capture(self.tmp.name)
        self.assertEqual(self.quoted, ["ab" * 16])
        self.assertEqual(r["nonce_source"], "verifier_supplied")
        self.assertEqual(r["bundle"]["provider"], "ab" * 16)

    def test_no_provider_keeps_local_nonce(self):
        r = self.svc.capture(self.tmp.name)
        self.assertEqual(r["nonce_source"], "locally_generated")
        self.assertIsNone(r["bundle"]["provider"])

    def test_explicit_nonce_ignores_provider(self):
        self.L.QUOTE_NONCE_PROVIDER = lambda d: "ab" * 16
        self.svc.capture(self.tmp.name, nonce="cd" * 16)
        self.assertEqual(self.quoted, ["cd" * 16])

    def test_provider_failure_aborts_capture(self):
        def boom(d):
            raise C.AkCredentialClientError("challenge rejected")
        self.L.QUOTE_NONCE_PROVIDER = boom
        with self.assertRaises(C.AkCredentialClientError):
            self.svc.capture(self.tmp.name)
        self.assertEqual(self.quoted, [])

    def test_invalid_provider_nonce_rejected(self):
        self.L.QUOTE_NONCE_PROVIDER = lambda d: "not-hex"
        with self.assertRaises(self.L.Phase4LiveAttestationError):
            self.svc.capture(self.tmp.name)

    def test_provider_state_reset_between_captures(self):
        self.L.QUOTE_NONCE_PROVIDER = lambda d: "ab" * 16
        self.svc.capture(self.tmp.name)
        self.L.QUOTE_NONCE_PROVIDER = None
        r = self.svc.capture(self.tmp.name)
        self.assertIsNone(r["bundle"]["provider"])


def load_postboot():
    load_live()
    H.load("verdict_evidence", H.PATCHED / "verdict_evidence.py")
    H.load("attestation_service", H.PATCHED / "attestation_service.py")
    for name, attrs in (("harmonic_engine", {"HarmonicEngine": object}),
                        ("os_enforcement_service", {"OsEnforcementService": object}),
                        ("polyphonic_governance", {"get_polyphonic_governance_service": lambda: None}),
                        ("voice_registry", {"get_voice_registry": lambda: None})):
        full = "backend.services." + name
        if full not in sys.modules:
            m = types.ModuleType(full)
            for k, v in attrs.items():
                setattr(m, k, v)
            sys.modules[full] = m
    return H.load("post_boot_valinor_gate", H.PATCHED / "post_boot_valinor_gate.py")


class PostBootWiring(unittest.TestCase):
    def test_post_body_carries_session_fields_only_in_session_mode(self):
        P = load_postboot()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        manifest = os.path.join(tmp.name, "manifest.json")
        bundle = os.path.join(tmp.name, "07_sovereign_attestation.json")
        for p in (manifest, bundle):
            write(p, "{}")
        P.DEFAULT_ATTEST_ENVELOPE = Path(os.path.join(tmp.name, "09_attestation_envelope.json"))
        write(str(P.DEFAULT_ATTEST_ENVELOPE), "{}")
        sent = []

        class Resp:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self):
                return b"{}"

        def fake_urlopen(request, timeout=30):
            sent.append(json.loads(request.data.decode()))
            return Resp()
        orig = P.urllib.request.urlopen
        P.urllib.request.urlopen = fake_urlopen
        self.addCleanup(setattr, P.urllib.request, "urlopen", orig)
        P._post_to_verifier("http://v/verify/phase4", manifest_path=Path(manifest), evidence_bundle_path=bundle)
        P._post_to_verifier("http://v/verify/phase4", manifest_path=Path(manifest), evidence_bundle_path=bundle,
                            require_verifier_nonce=True,
                            session_fields={"session_id": "sess-1", "credential_proof": "ab" * 32, "secret": "never"})
        self.assertNotIn("session_id", sent[0])
        self.assertNotIn("credential_proof", sent[0])
        self.assertEqual(sent[1]["session_id"], "sess-1")
        self.assertEqual(sent[1]["credential_proof"], "ab" * 32)
        self.assertTrue(sent[1]["require_verifier_nonce"])
        self.assertNotIn("secret", sent[1])

    def test_main_wiring_source(self):
        src = (H.PATCHED / "post_boot_valinor_gate.py").read_text()
        self.assertIn('**({k: session_fields[k] for k in ("session_id", "credential_proof")} if session_fields else {})', src)
        self.assertIn("_live_attestation.QUOTE_NONCE_PROVIDER = session_client.begin", src)
        self.assertIn("require_verifier_nonce=session_client is not None", src)
        self.assertIn("session_fields=session_client.finish(str(DEFAULT_ATTEST_DIR)) if session_client is not None else None", src)
        compile(src, "post_boot_valinor_gate.py", "exec")

    def test_real_bundle_nonce_source_expression(self):
        src = (H.PATCHED / "phase4_live_attestation.py").read_text()
        self.assertEqual(src.count('getattr(self, "_gen16_verifier_nonce", None) == nonce'), 2)


class PlutonPolicySecretSession(ClientAgainstAcer):
    """gen16 live fix: with the default command builder, ActivateCredential runs under an endorsement
    policy session (tpm2 startauthsession --policy-session + tpm2 policysecret -c e) passed as
    -P session:<ctx>, and the session is flushed afterwards. Mirrors the file proven live on the Lenovo."""

    def setUp(self):
        super().setUp()
        self.calls = []
        self.fail_on = None
        self.activate_rc = 0
        self.raise_on_activate = False
        orig = C.shutil.which
        C.shutil.which = lambda name, *a, **k: {"tpm2": "/usr/bin/tpm2", "tpm2_activatecredential": "/usr/bin/tpm2_activatecredential"}.get(name)
        self.addCleanup(setattr, C.shutil, "which", orig)

    def session_runner(self, command, **kwargs):
        self.calls.append(list(command))
        if command[0] == "/usr/bin/tpm2" and command[1] in ("startauthsession", "policysecret", "flushcontext"):
            if command[1] == self.fail_on:
                return FakeCompleted(1, f"{command[1]} refused")
            if command[1] == "startauthsession":
                Path(command[command.index("-S") + 1]).write_bytes(b"session-ctx")
            return FakeCompleted(0)
        if self.raise_on_activate:
            raise OSError("runner crashed")
        if self.activate_rc:
            return FakeCompleted(self.activate_rc, "policy fail")
        return self.runner(command, **kwargs)

    def default_client(self):
        return C.VerifierSessionClient("http://100.100.171.61:8766/verify/phase4", poster=self.poster,
                                       runner=self.session_runner)

    def names(self):
        return [c[1] if c[0] == "/usr/bin/tpm2" else Path(c[0]).name for c in self.calls]

    def test_default_builder_is_the_production_one(self):
        self.assertIs(self.default_client().command_builder, C._activatecredential_command)

    def test_policy_session_order_and_session_prefix(self):
        c = self.default_client()
        nonce = c.begin(self.ev)
        self.assertEqual(self.names(), ["startauthsession", "policysecret", "tpm2_activatecredential", "flushcontext"])
        start, pol, act, flush = self.calls
        self.assertEqual(start[1:4], ["startauthsession", "--policy-session", "-S"])
        sess = start[4]
        self.assertTrue(sess.endswith("/session.ctx"), sess)
        self.assertEqual(pol, ["/usr/bin/tpm2", "policysecret", "-S", sess, "-c", "e"])
        self.assertEqual(act[act.index("-P") + 1], f"session:{sess}")
        self.assertEqual(act[act.index("-P") + 1].split(":", 1)[0], "session")
        self.assertIn(self.ev + "/ak/ak.ctx", act)
        self.assertIn(self.ev + "/ak/primary.ctx", act)
        self.assertEqual(flush, ["/usr/bin/tpm2", "flushcontext", sess])
        # the recovered secret still proves the credential to the Acer
        ev = self.quote(nonce)
        out = self.verify(ev, c.finish(self.ev))
        self.assertEqual(out["failures"], [])
        self.assertTrue(out["ak_credential"]["ok"])

    def test_session_flushed_when_activate_fails(self):
        self.activate_rc = 1
        with self.assertRaisesRegex(C.AkCredentialClientError, "activatecredential failed"):
            self.default_client().begin(self.ev)
        self.assertEqual(self.names()[-1], "flushcontext")

    def test_session_flushed_when_runner_raises(self):
        self.raise_on_activate = True
        with self.assertRaises(OSError):
            self.default_client().begin(self.ev)
        self.assertEqual(self.names()[-1], "flushcontext")

    def test_startauthsession_failure_refused_without_activate(self):
        self.fail_on = "startauthsession"
        with self.assertRaisesRegex(C.AkCredentialClientError, "startauthsession failed"):
            self.default_client().begin(self.ev)
        self.assertNotIn("tpm2_activatecredential", self.names())

    def test_policysecret_failure_refused_without_activate(self):
        # As proven live: a policysecret failure raises before ActivateCredential. The session file lives in the
        # TemporaryDirectory, which is removed on exit (the TPM session itself expires / is left to the TPM).
        self.fail_on = "policysecret"
        with self.assertRaisesRegex(C.AkCredentialClientError, "policysecret failed"):
            self.default_client().begin(self.ev)
        self.assertEqual(self.names()[:2], ["startauthsession", "policysecret"])
        self.assertNotIn("tpm2_activatecredential", self.names())

    def test_injected_builder_keeps_plain_command(self):
        c = self.client(runner=self.session_runner)
        c.begin(self.ev)
        self.assertEqual(self.names(), ["tpm2_activatecredential"])
        self.assertNotIn("-P", self.calls[0])


if __name__ == "__main__":
    unittest.main()
