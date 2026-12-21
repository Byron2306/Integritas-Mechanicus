import base64
import hashlib
import hmac
import json
import os
from datetime import datetime, timezone
from typing import Any, Dict

from backend.services.boot_measurement import read_sealed_secret_bundle

SCHEMA_V1 = "arda.phase4.sealed_secret.v1"  # legacy XOR bundles (dangerous, see below)
SCHEMA_V2 = "arda.phase4.sealed_secret.v2"  # AES-256-GCM bundles
# Legacy v1 "encryption" XORed plaintext with a repeating 32-byte
# SHA256(seal_key|key_id) keystream. It is retained ONLY behind an
# explicit opt-in so old bundles can be migrated; production release
# denies v1 by default. Re-seal bundles with build_sealed_bundle().
LEGACY_ALLOWED_ENV = "ARDA_ALLOW_LEGACY_SEALED_BUNDLES"


def _derive_aes_key(seal_key: str, key_id: str) -> bytes:
    """Derive a 32-byte AES key from the operator seal key via HKDF-like mixing."""
    return hashlib.sha256(f"arda-phase4-aesgcm-v2|{key_id}|{seal_key}".encode("utf-8")).digest()


def _aad_bytes(purpose: Any, manifest_id: Any, manifest_digest: Any) -> bytes:
    aad = {"purpose": purpose, "manifest_id": manifest_id, "manifest_digest": manifest_digest}
    return json.dumps(aad, sort_keys=True, separators=(",", ":")).encode("utf-8")


class Phase4SecretReleaseError(RuntimeError):
    """Raised when Phase 4 attestation truth is insufficient for secret release."""


class Phase4SecretReleaseService:
    """
    Release high-authority material only after Phase 4 attestation truth passes.

    Phase 4 production release expects sealed material bundles on disk rather than
    raw authority secrets in ambient environment variables.
    """

    SECRET_BUNDLE_ENV_MAP = {
        "policy_signing": "ARDA_POLICY_SEALED_SECRET_BUNDLE",
        "attestation_signing": "ARDA_ATTESTATION_SEALED_SECRET_BUNDLE",
        "loader_authority": "ARDA_LOADER_AUTHORITY_SEALED_SECRET_BUNDLE",
    }

    SEAL_KEY_ENV = "ARDA_PHASE4_SEAL_KEY"

    def release(
        self,
        purpose: str,
        gate_result: Dict[str, Any],
        *,
        requester: str,
    ) -> Dict[str, Any]:
        if not gate_result.get("ok"):
            raise Phase4SecretReleaseError("phase4 attestation gate rejected release")
        if gate_result.get("proof_mode", {}).get("active"):
            raise Phase4SecretReleaseError("phase4 secret release is denied while proof-mode allowances are active")

        bundle_env = self.SECRET_BUNDLE_ENV_MAP.get(purpose)
        if not bundle_env:
            raise Phase4SecretReleaseError(f"unknown secret release purpose: {purpose}")

        bundle_path = os.getenv(bundle_env)
        if not bundle_path:
            raise Phase4SecretReleaseError(f"sealed secret bundle not configured for purpose: {purpose}")
        if not os.path.exists(bundle_path):
            raise Phase4SecretReleaseError(f"sealed secret bundle missing for purpose: {purpose}")

        bundle = read_sealed_secret_bundle(bundle_path)
        secret_value = self._unseal_bundle(bundle, gate_result)

        release_time = datetime.now(timezone.utc).isoformat()
        fingerprint = "sha256:" + hashlib.sha256(secret_value.encode("utf-8")).hexdigest()
        manifest_digest = gate_result.get("manifest_digest", "unknown")
        token_material = f"{purpose}:{requester}:{manifest_digest}:{release_time}:{fingerprint}"
        release_token = "sha256:" + hashlib.sha256(token_material.encode("utf-8")).hexdigest()

        return {
            "ok": True,
            "timestamp": release_time,
            "purpose": purpose,
            "requester": requester,
            "sealed_bundle_env": bundle_env,
            "sealed_bundle_path": os.path.abspath(bundle_path),
            "manifest_id": gate_result.get("manifest_id"),
            "manifest_digest": manifest_digest,
            "release_token": release_token,
            "secret_fingerprint": fingerprint,
            "sealing": {
                "schema": bundle.get("schema"),
                "key_id": bundle.get("key_id"),
            },
        }

    def _unseal_bundle(self, bundle: Dict[str, Any], gate_result: Dict[str, Any]) -> str:
        schema = bundle.get("schema")
        if schema not in (SCHEMA_V1, SCHEMA_V2):
            raise Phase4SecretReleaseError("unsupported sealed secret schema")

        seal_key = os.getenv(self.SEAL_KEY_ENV)
        if not seal_key:
            raise Phase4SecretReleaseError("phase4 seal key not configured")

        aad_bytes = _aad_bytes(bundle.get("purpose"), gate_result.get("manifest_id"), gate_result.get("manifest_digest"))
        ciphertext_b64 = bundle.get("ciphertext_b64", "")
        try:
            ciphertext = base64.b64decode(ciphertext_b64, validate=True)
        except Exception as error:
            raise Phase4SecretReleaseError(f"sealed secret ciphertext invalid: {error}") from error

        if schema == SCHEMA_V2:
            plaintext = self._aesgcm_decrypt(bundle, ciphertext, seal_key, aad_bytes)
        else:
            if os.getenv(LEGACY_ALLOWED_ENV) != "1":
                raise Phase4SecretReleaseError(
                    "legacy v1 sealed bundle denied (repeating-XOR keystream); "
                    "re-seal with build_sealed_bundle() or set ARDA_ALLOW_LEGACY_SEALED_BUNDLES=1 to migrate"
                )
            plaintext = self._legacy_xor_decrypt(bundle, ciphertext, seal_key, aad_bytes)
        try:
            secret_value = plaintext.decode("utf-8")
        except UnicodeDecodeError as error:
            raise Phase4SecretReleaseError(f"sealed secret plaintext invalid: {error}") from error

        expected_fingerprint = bundle.get("secret_fingerprint")
        actual_fingerprint = "sha256:" + hashlib.sha256(secret_value.encode("utf-8")).hexdigest()
        if expected_fingerprint and expected_fingerprint != actual_fingerprint:
            raise Phase4SecretReleaseError("sealed secret fingerprint mismatch")
        return secret_value

    @staticmethod
    def _aesgcm_decrypt(bundle: Dict[str, Any], ciphertext: bytes, seal_key: str, aad_bytes: bytes) -> bytes:
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        except Exception as error:
            raise Phase4SecretReleaseError(f"AES-GCM unavailable (cryptography missing): {error}") from error
        nonce_b64 = bundle.get("nonce_b64", "")
        try:
            nonce = base64.b64decode(nonce_b64, validate=True)
        except Exception as error:
            raise Phase4SecretReleaseError(f"sealed secret nonce invalid: {error}") from error
        if len(nonce) != 12:
            raise Phase4SecretReleaseError("sealed secret nonce must be 12 bytes")
        key = _derive_aes_key(seal_key, str(bundle.get("key_id", "default")))
        try:
            return AESGCM(key).decrypt(nonce, ciphertext, aad_bytes)
        except Exception as error:
            raise Phase4SecretReleaseError(f"sealed secret integrity check failed: {error}") from error

    @staticmethod
    def _legacy_xor_decrypt(bundle: Dict[str, Any], ciphertext: bytes, seal_key: str, aad_bytes: bytes) -> bytes:
        mac_hex = bundle.get("mac_sha256", "")
        mac = hmac.new(seal_key.encode("utf-8"), aad_bytes + b"." + ciphertext, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(mac, mac_hex):
            raise Phase4SecretReleaseError("sealed secret integrity check failed")
        keystream = hashlib.sha256((seal_key + "|" + bundle.get("key_id", "default")).encode("utf-8")).digest()
        return bytes(byte ^ keystream[index % len(keystream)] for index, byte in enumerate(ciphertext))

    @classmethod
    def build_sealed_bundle(
        cls,
        *,
        purpose: str,
        manifest_id: str,
        manifest_digest: str,
        secret_value: str,
        seal_key: str,
        key_id: str = "phase4-default",
    ) -> Dict[str, Any]:
        """Build a v2 (AES-256-GCM) sealed bundle with a fresh random nonce."""
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        except Exception as error:
            raise Phase4SecretReleaseError(f"AES-GCM unavailable (cryptography missing): {error}") from error
        aad_bytes = _aad_bytes(purpose, manifest_id, manifest_digest)
        nonce = os.urandom(12)
        key = _derive_aes_key(seal_key, key_id)
        ciphertext = AESGCM(key).encrypt(nonce, secret_value.encode("utf-8"), aad_bytes)
        return {
            "schema": SCHEMA_V2,
            "purpose": purpose,
            "key_id": key_id,
            "nonce_b64": base64.b64encode(nonce).decode("ascii"),
            "ciphertext_b64": base64.b64encode(ciphertext).decode("ascii"),
            "secret_fingerprint": "sha256:" + hashlib.sha256(secret_value.encode("utf-8")).hexdigest(),
        }
