"""gen16 piece 4: the envelope boot_context is classified with the evidence bundle's quoted PCRs (LAWFUL_FULL)."""
from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _harness as H  # noqa: E402


def lawful_host(module):
    """Pretend the host has Secure Boot on, setup mode off, lockdown integrity, bpf LSM."""
    module._read_efivar_flag = lambda path: {"available": True, "enabled": "SetupMode" not in path, "source": path}

    def safe_text(path):
        values = {"/sys/kernel/security/lockdown": "none [integrity] confidentiality",
                  "/sys/kernel/security/lsm": "lockdown,capability,bpf", "/proc/cmdline": "quiet",
                  "/proc/sys/kernel/osrelease": "6.12.111-valinor"}
        return {"available": True, "value": values.get(path), "source": path}
    module._safe_text = safe_text


class EnvelopeBootContextTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bm = H.load("boot_measurement", H.SRC / "boot_measurement.py")
        lawful_host(cls.bm)
        cls.src = H.load("attestation_service_src", H.SRC / "attestation_service.py")
        cls.A = H.load("attestation_service", H.PATCHED / "attestation_service.py")

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.bundle_path = os.path.join(self.tmp.name, "07_sovereign_attestation.json")
        # ARDA_USE_TPM_AK=0: never exec tpm2_sign against the live AK from a unit test.
        env = mock.patch.dict(os.environ, {"ARDA_PHASE4_EVIDENCE_BUNDLE": self.bundle_path, "ARDA_USE_TPM_AK": "0"})
        env.start()
        self.addCleanup(env.stop)

    def write_bundle(self, pcrs):
        bundle = H.evidence("sha256:0,1,4,7,8,9,11", pcrs)
        with open(self.bundle_path, "w", encoding="utf-8") as handle:
            json.dump(bundle, handle)
        return bundle

    def envelope(self, module, **kwargs):
        return module.create_envelope(
            command="phase4_live_attestation", principal="root-host-phase4", token_id="m", lane="gondor",
            policy_id="p", policy_version="1", verdict="ALLOW", artifact_digest=hashlib.sha256(b"x").hexdigest(),
            policy_verdict="ALLOW", use_sigstore=False, **kwargs)

    def test_src_reproduces_lawful_partial(self):
        self.write_bundle(H.GEN16_PCRS)
        env = self.envelope(self.src, evidence_bundle_path=self.bundle_path)
        self.assertEqual(env["payload"]["boot_context"]["classification"], "LAWFUL_PARTIAL")
        self.assertEqual(env["payload"]["boot_context"]["pcrs"], {})

    def test_patched_envelope_is_lawful_full_from_path(self):
        self.write_bundle(H.GEN16_PCRS)
        env = self.envelope(self.A, evidence_bundle_path=self.bundle_path)
        ctx = env["payload"]["boot_context"]
        self.assertEqual(ctx["classification"], "LAWFUL_FULL")
        self.assertEqual(ctx["pcrs"], H.GEN16_PCRS)
        self.assertEqual(ctx["pcr_source"], self.bundle_path)

    def test_default_latest_bundle_via_env(self):
        self.write_bundle(H.GEN16_PCRS)
        self.assertEqual(self.envelope(self.A)["payload"]["boot_context"]["classification"], "LAWFUL_FULL")

    def test_quote_bundle_argument_wins(self):
        self.write_bundle({})
        bundle = H.evidence("sha256:0,1,4,7,8,9,11", H.GEN16_PCRS)
        ctx = self.envelope(self.A, quote_bundle=bundle)["payload"]["boot_context"]
        self.assertEqual(ctx["classification"], "LAWFUL_FULL")
        self.assertEqual(ctx["pcr_source"], "quote_bundle")

    def test_matches_local_evidence_classification(self):
        bundle = self.write_bundle(H.GEN16_PCRS)
        local = self.bm.measure_boot_state(pcrs=bundle["tpm_pcr_quote"]["pcr_values"])
        ctx = self.envelope(self.A, evidence_bundle_path=self.bundle_path)["payload"]["boot_context"]
        self.assertEqual(ctx["classification"], local["classification"])
        self.assertEqual(ctx["pcrs"], local["pcrs"])

    def test_missing_bundle_keeps_old_behaviour(self):
        ctx = self.envelope(self.A, evidence_bundle_path=os.path.join(self.tmp.name, "absent.json"))["payload"]["boot_context"]
        self.assertEqual(ctx["classification"], "LAWFUL_PARTIAL")
        self.assertEqual(ctx["pcr_source"], "evidence_bundle_unavailable")

    def test_missing_required_pcr_is_not_promoted(self):
        pcrs = dict(H.GEN16_PCRS)
        del pcrs["7"]
        self.write_bundle(pcrs)
        ctx = self.envelope(self.A, evidence_bundle_path=self.bundle_path)["payload"]["boot_context"]
        self.assertEqual(ctx["classification"], "LAWFUL_PARTIAL")

    def test_pcr_key_and_value_normalisation(self):
        self.write_bundle({"PCR0": "0x" + H.GEN16_PCRS["0"].upper(), "01": H.GEN16_PCRS["1"],
                           "7": H.GEN16_PCRS["7"], "11": H.GEN16_PCRS["11"], "junk": "ab", "9": ""})
        pcrs, _ = self.A._envelope_boot_pcrs(evidence_bundle_path=self.bundle_path)
        self.assertEqual(pcrs, {k: H.GEN16_PCRS[k] for k in ("0", "1", "7", "11")})

    def test_measurement_failure_still_reported(self):
        self.write_bundle(H.GEN16_PCRS)
        with mock.patch.object(self.bm, "measure_boot_state", side_effect=OSError("boom")):
            ctx = self.A._get_boot_context(evidence_bundle_path=self.bundle_path)
        self.assertEqual(ctx["source"], "measurement_failed")

    def test_envelope_signature_still_verifies(self):
        self.write_bundle(H.GEN16_PCRS)
        env = self.envelope(self.A, evidence_bundle_path=self.bundle_path)
        self.assertTrue(self.A.verify_envelope(env))


if __name__ == "__main__":
    unittest.main()
