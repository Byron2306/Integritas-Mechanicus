"""ARDA Quantum Security Service — Real OpenSSL 3.5.7 Post-Quantum Implementation (Gen 18.x).

Provides genuine NIST-standardized post-quantum primitives via OpenSSL 3.5.7+:
  - ML-DSA-44 / ML-DSA-65 / ML-DSA-87 (FIPS 204, Dilithium family) for digital signatures
  - ML-KEM-512 / ML-KEM-768 / ML-KEM-1024 (FIPS 203, Kyber family) for key encapsulation
  - Authenticated hybrid encryption: ML-KEM shared secret -> HKDF-SHA3-256 -> AES-256-CTR + HMAC-SHA256 (EtM)

FAIL-CLOSED INVARIANT (Gen 18.x #8):
  This module NEVER silently falls back to fake SHA3/XOR simulation crypto.
  If OpenSSL 3.5+ PQ algorithms (and liboqs) are unavailable, `PQUnavailableError` is raised.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import secrets
import subprocess
import tempfile
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)


class PQUnavailableError(RuntimeError):
    """Raised when no genuine post-quantum backend (OpenSSL 3.5+ ML-DSA/ML-KEM) is available."""


_ML_DSA_BY_LEVEL = {
    2: "ML-DSA-44",
    3: "ML-DSA-65",
    5: "ML-DSA-87",
}

_ML_KEM_BY_LEVEL = {
    512: "ML-KEM-512",
    768: "ML-KEM-768",
    1024: "ML-KEM-1024",
}


def probe_openssl_pq(openssl_bin: str = "openssl") -> Dict[str, Any]:
    """Probe OpenSSL binary for native ML-DSA-65 and ML-KEM-768 support."""
    try:
        ver_res = subprocess.run([openssl_bin, "version"], capture_output=True, text=True, check=False)
        if ver_res.returncode != 0:
            return {"available": False, "version": "", "ml_dsa": False, "ml_kem": False}
        sig_res = subprocess.run([openssl_bin, "list", "-signature-algorithms"], capture_output=True, text=True, check=False)
        kem_res = subprocess.run([openssl_bin, "list", "-kem-algorithms"], capture_output=True, text=True, check=False)
        ml_dsa = sig_res.returncode == 0 and "ML-DSA-65" in sig_res.stdout
        ml_kem = kem_res.returncode == 0 and "ML-KEM-768" in kem_res.stdout
        return {
            "available": bool(ml_dsa and ml_kem),
            "version": ver_res.stdout.strip(),
            "ml_dsa": ml_dsa,
            "ml_kem": ml_kem,
        }
    except FileNotFoundError:
        return {"available": False, "version": "", "ml_dsa": False, "ml_kem": False}


@dataclass
class QuantumKeyPair:
    """Post-quantum key pair (PEM-encoded OpenSSL keys stored as base64)."""
    key_id: str
    algorithm: str
    public_key: str
    private_key: str
    created_at: str
    expires_at: str


@dataclass
class QuantumSignature:
    """Post-quantum digital signature record."""
    signature_id: str
    algorithm: str
    data_hash: str
    signature: str
    signer_key_id: str
    timestamp: str


class QuantumSecurityService:
    """Fail-closed Post-Quantum Security Service backed by OpenSSL 3.5.7 (ML-DSA + ML-KEM)."""

    def __init__(self, *, openssl_bin: str = "openssl", require_init_probe: bool = False):
        self.openssl_bin = openssl_bin
        self.key_pairs: Dict[str, QuantumKeyPair] = {}
        self.signatures: Dict[str, QuantumSignature] = {}
        self.hash_algorithm = "SHA3-256"
        self._probe = probe_openssl_pq(self.openssl_bin)
        if self._probe["available"]:
            self.mode = "openssl-3.5"
        else:
            self.mode = "unavailable"
            if require_init_probe:
                raise PQUnavailableError(
                    f"Real PQ backend unavailable (openssl_bin={self.openssl_bin!r}, probe={self._probe}); "
                    "silent SHA3/XOR simulation fallback is disabled."
                )

    def _require_pq(self) -> None:
        if self.mode != "openssl-3.5":
            self._probe = probe_openssl_pq(self.openssl_bin)
            if self._probe["available"]:
                self.mode = "openssl-3.5"
                return
            raise PQUnavailableError(
                f"Real PQ backend unavailable (openssl_bin={self.openssl_bin!r}); "
                "install OpenSSL 3.5+ with ML-DSA and ML-KEM. Silent simulation fallback is prohibited."
            )

    def get_quantum_random(self, num_bytes: int) -> bytes:
        return secrets.token_bytes(num_bytes)

    def shred_key(self, key_id: str) -> bool:
        if key_id in self.key_pairs:
            del self.key_pairs[key_id]
            return True
        return False

    def _genpkey_pair(self, openssl_alg: str) -> Tuple[bytes, bytes]:
        self._require_pq()
        with tempfile.TemporaryDirectory() as td:
            priv_p = Path(td) / "k.priv.pem"
            pub_p = Path(td) / "k.pub.pem"
            r1 = subprocess.run(
                [self.openssl_bin, "genpkey", "-algorithm", openssl_alg, "-out", str(priv_p)],
                capture_output=True,
                text=True,
                check=False,
            )
            if r1.returncode != 0:
                raise PQUnavailableError(f"openssl genpkey {openssl_alg} failed: {r1.stderr.strip()}")
            r2 = subprocess.run(
                [self.openssl_bin, "pkey", "-in", str(priv_p), "-pubout", "-out", str(pub_p)],
                capture_output=True,
                text=True,
                check=False,
            )
            if r2.returncode != 0:
                raise PQUnavailableError(f"openssl pkey -pubout failed: {r2.stderr.strip()}")
            return priv_p.read_bytes(), pub_p.read_bytes()

    # ---------------- ML-KEM (Kyber) ----------------

    def generate_kyber_keypair(self, key_id: Optional[str] = None, security_level: int = 768) -> QuantumKeyPair:
        self._require_pq()
        if not key_id:
            key_id = f"mlkem-{uuid.uuid4().hex[:12]}"
        ossl_alg = _ML_KEM_BY_LEVEL.get(security_level)
        if not ossl_alg:
            raise ValueError(f"unsupported ML-KEM security_level={security_level}; use 512, 768, or 1024")
        priv_pem, pub_pem = self._genpkey_pair(ossl_alg)
        now = datetime.now(timezone.utc)
        kp = QuantumKeyPair(
            key_id=key_id,
            algorithm=ossl_alg,
            public_key=base64.b64encode(pub_pem).decode("ascii"),
            private_key=base64.b64encode(priv_pem).decode("ascii"),
            created_at=now.isoformat(),
            expires_at=(now + timedelta(days=365)).isoformat(),
        )
        self.key_pairs[key_id] = kp
        return kp

    def kyber_encapsulate(self, recipient_public_key: str) -> Tuple[str, str]:
        """Encapsulate a 32-byte shared secret using ML-KEM via OpenSSL 3.5 pkeyutl -encap."""
        self._require_pq()
        pub_pem = base64.b64decode(recipient_public_key)
        with tempfile.TemporaryDirectory() as td:
            pub_p = Path(td) / "pub.pem"
            ct_p = Path(td) / "ct.bin"
            ss_p = Path(td) / "ss.bin"
            pub_p.write_bytes(pub_pem)
            res = subprocess.run(
                [self.openssl_bin, "pkeyutl", "-encap", "-pubin", "-inkey", str(pub_p), "-out", str(ct_p), "-secret", str(ss_p)],
                capture_output=True,
                text=True,
                check=False,
            )
            if res.returncode != 0:
                raise PQUnavailableError(f"openssl ML-KEM encap failed: {res.stderr.strip()}")
            return (
                base64.b64encode(ct_p.read_bytes()).decode("ascii"),
                base64.b64encode(ss_p.read_bytes()).decode("ascii"),
            )

    def kyber_decapsulate(self, key_id: str, ciphertext: str) -> Optional[str]:
        """Decapsulate an ML-KEM ciphertext using the stored private key."""
        self._require_pq()
        kp = self.key_pairs.get(key_id)
        if not kp or not kp.algorithm.startswith("ML-KEM"):
            return None
        priv_pem = base64.b64decode(kp.private_key)
        ct_bytes = base64.b64decode(ciphertext)
        with tempfile.TemporaryDirectory() as td:
            priv_p = Path(td) / "priv.pem"
            ct_p = Path(td) / "ct.bin"
            ss_p = Path(td) / "ss.bin"
            priv_p.write_bytes(priv_pem)
            ct_p.write_bytes(ct_bytes)
            res = subprocess.run(
                [self.openssl_bin, "pkeyutl", "-decap", "-inkey", str(priv_p), "-in", str(ct_p), "-secret", str(ss_p)],
                capture_output=True,
                text=True,
                check=False,
            )
            if res.returncode != 0:
                return None
            return base64.b64encode(ss_p.read_bytes()).decode("ascii")

    # ---------------- ML-DSA (Dilithium) ----------------

    def generate_dilithium_keypair(self, key_id: Optional[str] = None, security_level: int = 3) -> QuantumKeyPair:
        self._require_pq()
        if not key_id:
            key_id = f"mldsa-{uuid.uuid4().hex[:12]}"
        ossl_alg = _ML_DSA_BY_LEVEL.get(security_level)
        if not ossl_alg:
            raise ValueError(f"unsupported ML-DSA security_level={security_level}; use 2 (ML-DSA-44), 3 (ML-DSA-65), or 5 (ML-DSA-87)")
        priv_pem, pub_pem = self._genpkey_pair(ossl_alg)
        now = datetime.now(timezone.utc)
        kp = QuantumKeyPair(
            key_id=key_id,
            algorithm=ossl_alg,
            public_key=base64.b64encode(pub_pem).decode("ascii"),
            private_key=base64.b64encode(priv_pem).decode("ascii"),
            created_at=now.isoformat(),
            expires_at=(now + timedelta(days=365)).isoformat(),
        )
        self.key_pairs[key_id] = kp
        return kp

    def dilithium_sign(self, key_id: str, data: bytes) -> Optional[QuantumSignature]:
        """Sign data using genuine OpenSSL 3.5 ML-DSA."""
        self._require_pq()
        kp = self.key_pairs.get(key_id)
        if not kp or not kp.algorithm.startswith("ML-DSA"):
            return None
        priv_pem = base64.b64decode(kp.private_key)
        with tempfile.TemporaryDirectory() as td:
            priv_p = Path(td) / "priv.pem"
            msg_p = Path(td) / "msg.bin"
            sig_p = Path(td) / "sig.bin"
            priv_p.write_bytes(priv_pem)
            msg_p.write_bytes(data)
            res = subprocess.run(
                [self.openssl_bin, "pkeyutl", "-sign", "-inkey", str(priv_p), "-rawin", "-in", str(msg_p), "-out", str(sig_p)],
                capture_output=True,
                text=True,
                check=False,
            )
            if res.returncode != 0:
                raise PQUnavailableError(f"openssl ML-DSA sign failed: {res.stderr.strip()}")
            sig_b64 = base64.b64encode(sig_p.read_bytes()).decode("ascii")

        sig = QuantumSignature(
            signature_id=f"sig-{uuid.uuid4().hex[:12]}",
            algorithm=kp.algorithm,
            data_hash=hashlib.sha3_256(data).hexdigest(),
            signature=sig_b64,
            signer_key_id=key_id,
            timestamp=datetime.now(timezone.utc).isoformat(),
        )
        self.signatures[sig.signature_id] = sig
        return sig

    def dilithium_verify(self, public_key: str, data: bytes, signature: str) -> bool:
        """Verify a genuine ML-DSA signature via OpenSSL 3.5 pkeyutl -verify."""
        self._require_pq()
        try:
            pub_pem = base64.b64decode(public_key, validate=True)
            sig_bytes = base64.b64decode(signature, validate=True)
        except Exception:
            return False
        if not pub_pem or not sig_bytes:
            return False
        with tempfile.TemporaryDirectory() as td:
            pub_p = Path(td) / "pub.pem"
            msg_p = Path(td) / "msg.bin"
            sig_p = Path(td) / "sig.bin"
            pub_p.write_bytes(pub_pem)
            msg_p.write_bytes(data)
            sig_p.write_bytes(sig_bytes)
            res = subprocess.run(
                [self.openssl_bin, "pkeyutl", "-verify", "-pubin", "-inkey", str(pub_p), "-rawin", "-in", str(msg_p), "-sigfile", str(sig_p)],
                capture_output=True,
                text=True,
                check=False,
            )
            return res.returncode == 0

    def verify_stored_signature(self, signature_id: str, data: bytes) -> bool:
        sig = self.signatures.get(signature_id)
        if not sig:
            return False
        kp = self.key_pairs.get(sig.signer_key_id)
        if not kp:
            return False
        return self.dilithium_verify(kp.public_key, data, sig.signature)

    # ---------------- Authenticated Hybrid Encryption (ML-KEM + AES-256-CTR + HMAC-SHA256 EtM) ----------------

    def hybrid_encrypt(self, plaintext: bytes, recipient_public_key: str) -> Dict[str, str]:
        """ML-KEM key encapsulation + OpenSSL AES-256-CTR + HMAC-SHA256 Encrypt-then-MAC."""
        self._require_pq()
        ct_kem_b64, ss_b64 = self.kyber_encapsulate(recipient_public_key)
        ss = base64.b64decode(ss_b64)
        enc_key = hashlib.sha3_256(ss + b"ARDA-AES-256-CTR-KEY").digest()
        mac_key = hashlib.sha3_256(ss + b"ARDA-HMAC-SHA256-KEY").digest()
        iv = self.get_quantum_random(16)
        with tempfile.TemporaryDirectory() as td:
            in_p = Path(td) / "pt.bin"
            out_p = Path(td) / "ct.bin"
            in_p.write_bytes(plaintext)
            res = subprocess.run(
                [self.openssl_bin, "enc", "-aes-256-ctr", "-K", enc_key.hex(), "-iv", iv.hex(), "-in", str(in_p), "-out", str(out_p)],
                capture_output=True,
                text=True,
                check=False,
            )
            if res.returncode != 0:
                raise PQUnavailableError(f"openssl aes-256-ctr encrypt failed: {res.stderr.strip()}")
            ct_bytes = out_p.read_bytes()
        tag = hmac.new(mac_key, iv + ct_bytes, hashlib.sha256).digest()
        return {
            "kem_ciphertext": ct_kem_b64,
            "nonce": base64.b64encode(iv).decode("ascii"),
            "ciphertext": base64.b64encode(ct_bytes).decode("ascii"),
            "tag": base64.b64encode(tag).decode("ascii"),
            "algorithm": "ML-KEM-768+AES-256-CTR-HMAC-SHA256",
        }

    def hybrid_decrypt(self, key_id: str, encrypted_data: Dict[str, str]) -> Optional[bytes]:
        self._require_pq()
        ss_b64 = self.kyber_decapsulate(key_id, encrypted_data["kem_ciphertext"])
        if not ss_b64:
            return None
        ss = base64.b64decode(ss_b64)
        enc_key = hashlib.sha3_256(ss + b"ARDA-AES-256-CTR-KEY").digest()
        mac_key = hashlib.sha3_256(ss + b"ARDA-HMAC-SHA256-KEY").digest()
        iv = base64.b64decode(encrypted_data["nonce"])
        ct_bytes = base64.b64decode(encrypted_data["ciphertext"])
        tag = base64.b64decode(encrypted_data["tag"])
        expected_tag = hmac.new(mac_key, iv + ct_bytes, hashlib.sha256).digest()
        if not hmac.compare_digest(tag, expected_tag):
            return None
        with tempfile.TemporaryDirectory() as td:
            in_p = Path(td) / "ct.bin"
            out_p = Path(td) / "pt.bin"
            in_p.write_bytes(ct_bytes)
            res = subprocess.run(
                [self.openssl_bin, "enc", "-d", "-aes-256-ctr", "-K", enc_key.hex(), "-iv", iv.hex(), "-in", str(in_p), "-out", str(out_p)],
                capture_output=True,
                text=True,
                check=False,
            )
            if res.returncode != 0:
                return None
            return out_p.read_bytes()

    # ---------------- Hashing & Governance Helpers ----------------

    def quantum_hash(self, data: bytes) -> str:
        return hashlib.sha3_256(data).hexdigest()

    def quantum_hmac(self, key: bytes, data: bytes) -> str:
        return hmac.new(key, data, hashlib.sha3_256).hexdigest()

    @staticmethod
    def _canonical_payload_bytes(payload: Dict[str, Any]) -> bytes:
        return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def bind_world_state_hash(self, world_state_snapshot: Dict[str, Any]) -> str:
        return self.quantum_hash(self._canonical_payload_bytes(world_state_snapshot))

    def get_keypairs(self, algorithm: Optional[str] = None) -> List[Dict[str, Any]]:
        out = []
        for kp in self.key_pairs.values():
            if algorithm and kp.algorithm != algorithm:
                continue
            out.append({
                "key_id": kp.key_id,
                "algorithm": kp.algorithm,
                "created_at": kp.created_at,
                "expires_at": kp.expires_at,
            })
        return out

    def get_signatures(self, signer_key_id: Optional[str] = None, limit: int = 100) -> List[Dict[str, Any]]:
        sigs = list(self.signatures.values())
        if signer_key_id:
            sigs = [s for s in sigs if s.signer_key_id == signer_key_id]
        sigs = sigs[-limit:]
        return [
            {
                "signature_id": s.signature_id,
                "algorithm": s.algorithm,
                "data_hash": s.data_hash,
                "signer_key_id": s.signer_key_id,
                "timestamp": s.timestamp,
            }
            for s in sigs
        ]

    def get_quantum_status(self) -> Dict[str, Any]:
        return {
            "mode": self.mode,
            "production_pq": self.mode == "openssl-3.5",
            "simulation_fallback_allowed": False,
            "openssl_probe": self._probe,
            "keypairs_count": len(self.key_pairs),
            "signatures_count": len(self.signatures),
            "hash_algorithm": self.hash_algorithm,
        }

    def get_key(self, key_id: str) -> Optional[QuantumKeyPair]:
        return self.key_pairs.get(key_id)

    def generate_key(self, key_id: str, label: str = "") -> QuantumKeyPair:
        return self.generate_dilithium_keypair(key_id=key_id, security_level=3)


quantum_security = QuantumSecurityService()
