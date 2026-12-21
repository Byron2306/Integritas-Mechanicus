#!/usr/bin/env python3
"""Unit & INCIDENTIA I adversarial replay suite for CUSTODIA CREDENTIALIUM — Gen18."""

from __future__ import annotations

import hashlib
import os
import tempfile
import time
import unittest
from pathlib import Path

from custodia_credentialium import (
    CredentialCustodyError,
    CustodiaCredentialium,
    SCHEMA_CREDENTIAL_AUDIT,
    is_forbidden_personal_cache_path,
)

# Strictly ephemeral offline dummy tokens — never real secrets.
EPHEMERAL_TOKEN_A = "tok_offline_ephemeral_test_token_alpha_00001"
EPHEMERAL_TOKEN_B = "tok_offline_ephemeral_test_token_bravo_00002"
EPHEMERAL_PERSONAL_DUMMY = "tok_offline_dummy_personal_cache_never_read_99"


class TestCustodiaCredentialium(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="custodia_test_")
        self.base = Path(self._tmp.name)
        self.cred_root = self.base / "etc_arda_credentials"
        self.cred_root.mkdir(mode=0o700)
        os.chmod(self.cred_root, 0o700)
        self.fake_home = self.base / "home_byron"
        self.personal_hf_dir = self.fake_home / ".cache" / "huggingface"
        self.personal_hf_dir.mkdir(parents=True)
        self.personal_hf_token = self.personal_hf_dir / "token"
        self.personal_hf_token.write_text(EPHEMERAL_PERSONAL_DUMMY + "\n", encoding="utf-8")
        os.chmod(self.personal_hf_token, 0o600)
        self.custodia = CustodiaCredentialium(self.cred_root, expected_uid=os.getuid())
        self.witness_specs = [("local-acer", None), ("cloud-hf", "hf_bearer.token")]

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _write_token(self, name: str, value: str, mode: int = 0o600) -> Path:
        p = self.cred_root / name
        p.write_text(value + "\n", encoding="utf-8")
        os.chmod(p, mode)
        return p

    # --- INCIDENTIA I 5-failure replay + recovery ---

    def test_incidentia_1_missing_token_and_no_personal_cache_fallback(self) -> None:
        with self.assertRaises(CredentialCustodyError) as ctx:
            self.custodia.load_credential("hf_bearer.token")
        self.assertEqual(ctx.exception.code, "credential_missing")

        with self.assertRaises(CredentialCustodyError) as ctx2:
            self.custodia.load_credential("hf_bearer.token", explicit_path=self.personal_hf_token)
        self.assertEqual(ctx2.exception.code, "personal_cache_forbidden")

        res = self.custodia.evaluate_witness_quorum_credentials(
            self.witness_specs,
            attempted_personal_fallback=self.personal_hf_token,
        )
        self.assertFalse(res["custodia_ok"])
        self.assertTrue(res["degraded_single_witness_refused"])
        self.assertTrue(any("personal_cache_forbidden" in r for r in res["reasons"]))
        self.assertTrue(any("credential_missing" in r for r in res["reasons"]))

    def test_incidentia_2_stale_and_revoked_token_refused(self) -> None:
        p = self._write_token("hf_bearer.token", EPHEMERAL_TOKEN_A, 0o600)
        revoked_hash = hashlib.sha256(EPHEMERAL_TOKEN_A.encode("utf-8")).hexdigest()
        with self.assertRaises(CredentialCustodyError) as ctx:
            self.custodia.load_credential("hf_bearer.token", revoked_sha256s=[revoked_hash])
        self.assertEqual(ctx.exception.code, "credential_revoked")

        old_ts = time.time() - 7200.0
        os.utime(p, (old_ts, old_ts))
        with self.assertRaises(CredentialCustodyError) as ctx2:
            self.custodia.load_credential("hf_bearer.token", max_age_s=3600.0)
        self.assertEqual(ctx2.exception.code, "credential_stale")

    def test_incidentia_3_world_readable_0644_and_insecure_dir_0755_refused(self) -> None:
        self._write_token("hf_bearer.token", EPHEMERAL_TOKEN_A, 0o644)
        with self.assertRaises(CredentialCustodyError) as ctx:
            self.custodia.load_credential("hf_bearer.token")
        self.assertEqual(ctx.exception.code, "insecure_file_mode")

        os.chmod(self.cred_root / "hf_bearer.token", 0o600)
        os.chmod(self.cred_root, 0o755)
        try:
            with self.assertRaises(CredentialCustodyError) as ctx2:
                self.custodia.load_credential("hf_bearer.token")
            self.assertEqual(ctx2.exception.code, "insecure_dir_mode")
        finally:
            os.chmod(self.cred_root, 0o700)

    def test_incidentia_4_symlink_to_personal_cache_refused(self) -> None:
        link_path = self.cred_root / "hf_bearer.token"
        os.symlink(self.personal_hf_token, link_path)
        with self.assertRaises(CredentialCustodyError) as ctx:
            self.custodia.load_credential("hf_bearer.token")
        self.assertEqual(ctx.exception.code, "symlink_to_personal_cache_refused")

        res = self.custodia.evaluate_witness_quorum_credentials(self.witness_specs)
        self.assertFalse(res["custodia_ok"])
        self.assertTrue(res["degraded_single_witness_refused"])

    def test_incidentia_5_single_witness_degraded_fallback_refused(self) -> None:
        res = self.custodia.evaluate_witness_quorum_credentials(
            self.witness_specs, min_distinct_domains=2
        )
        self.assertFalse(res["custodia_ok"])
        self.assertFalse(res["admitted"])
        self.assertEqual(res["green_domains"], ["local-acer"])
        self.assertEqual(res["green_count"], 1)
        self.assertTrue(res["degraded_single_witness_refused"])
        self.assertIn("single_witness_degraded_refused:1<2", res["reasons"])

    def test_incidentia_recovery_atomic_rotation_and_rollback(self) -> None:
        fail_state = self.custodia.evaluate_witness_quorum_credentials(self.witness_specs)
        self.assertFalse(fail_state["custodia_ok"])

        r1 = self.custodia.rotate_credential("hf_bearer.token", EPHEMERAL_TOKEN_A)
        self.assertEqual(r1.schema, SCHEMA_CREDENTIAL_AUDIT)
        self.assertEqual(r1.action, "rotate")
        self.assertIsNone(r1.backup_path)
        ok_state = self.custodia.evaluate_witness_quorum_credentials(self.witness_specs)
        self.assertTrue(ok_state["custodia_ok"])
        self.assertEqual(ok_state["green_domains"], ["cloud-hf", "local-acer"])
        self.assertFalse(ok_state["degraded_single_witness_refused"])

        r2 = self.custodia.rotate_credential("hf_bearer.token", EPHEMERAL_TOKEN_B)
        self.assertIsNotNone(r2.backup_path)
        self.assertEqual(r2.previous_sha256_prefix, r1.new_sha256_prefix)
        self.assertNotEqual(r2.new_sha256_prefix, r1.new_sha256_prefix)
        loaded_b = self.custodia.load_credential("hf_bearer.token")
        self.assertEqual(loaded_b.secret_value(), EPHEMERAL_TOKEN_B)
        self.assertNotIn(EPHEMERAL_TOKEN_B, repr(loaded_b))
        self.assertNotIn(EPHEMERAL_TOKEN_B, str(loaded_b.to_audit_metadata()))
        self.assertNotIn(EPHEMERAL_TOKEN_B, str(r2.to_audit_event()))

        rb = self.custodia.rollback_credential(r2)
        self.assertTrue(rb.rolled_back)
        self.assertEqual(rb.new_sha256_prefix, r1.new_sha256_prefix)
        loaded_a = self.custodia.load_credential("hf_bearer.token")
        self.assertEqual(loaded_a.secret_value(), EPHEMERAL_TOKEN_A)

    def test_owner_mismatch_and_traversal_and_malformed_refused(self) -> None:
        self._write_token("hf_bearer.token", EPHEMERAL_TOKEN_A, 0o600)
        wrong_owner = CustodiaCredentialium(self.cred_root, expected_uid=os.getuid() + 99999)
        with self.assertRaises(CredentialCustodyError) as ctx:
            wrong_owner.load_credential("hf_bearer.token")
        self.assertEqual(ctx.exception.code, "invalid_dir_owner")

        with self.assertRaises(CredentialCustodyError) as ctx2:
            self.custodia.load_credential("../etc/passwd")
        self.assertEqual(ctx2.exception.code, "invalid_credential_name")

        self._write_token("short.token", "too_short", 0o600)
        with self.assertRaises(CredentialCustodyError) as ctx3:
            self.custodia.load_credential("short.token")
        self.assertEqual(ctx3.exception.code, "malformed_token")

        self.assertTrue(is_forbidden_personal_cache_path("/home/example/.cache/huggingface/token"))
        self.assertTrue(is_forbidden_personal_cache_path("~/.cache/huggingface/token"))
        self.assertFalse(is_forbidden_personal_cache_path("/etc/arda/credentials/hf_bearer.token"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
