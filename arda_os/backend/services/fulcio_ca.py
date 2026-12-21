"""Arda Fulcio: OIDC-keyless ephemeral signing identity (Fulcio mechanism).

Borrowed mechanism: sigstore/fulcio is a CA that issues **<= 10-minute**
code-signing certificates bound to an OIDC identity (email/subject +
issuer), keyed to a caller-supplied public key (from a CSR). Cosign
verifies those certs by pinning `--certificate-identity` +
`--certificate-oidc-issuer`; every issuance is logged to a transparency
log (Rekor-lite) so mis-issuance is detectable.
"""

from __future__ import annotations

import base64
import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

MAX_TTL_MINUTES = 10


class FulcioError(ValueError):
    pass


def _b64url_decode(segment: str) -> bytes:
    segment += "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment)


def _rsa_pubkey_from_jwk(jwk: Dict[str, Any]) -> Any:
    from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicNumbers

    def _int_from_b64url(value: str) -> int:
        return int.from_bytes(_b64url_decode(value), "big")

    if jwk.get("kty") != "RSA":
        raise FulcioError(f"unsupported JWK kty: {jwk.get('kty')!r}")
    return RSAPublicNumbers(_int_from_b64url(jwk["e"]), _int_from_b64url(jwk["n"])).public_key()


def verify_oidc_jwt(
    token: str,
    jwks: Dict[str, Any],
    *,
    issuer: str,
    audience: Optional[str] = None,
    allow_missing_audience: bool = False,
    now: Optional[datetime] = None,
    leeway_seconds: int = 60,
) -> Dict[str, Any]:
    """Verify an RS256 OIDC ID token against *jwks*. Returns claims.

    Enforces ``aud`` by default (fail closed when *audience* is omitted unless
    ``allow_missing_audience=True`` is explicitly passed).
    """
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding

    if not audience and not allow_missing_audience:
        raise FulcioError("OIDC audience must be specified")

    parts = (token or "").split(".")
    if len(parts) != 3:
        raise FulcioError("malformed JWT (expected 3 segments)")
    header_b64, payload_b64, signature_b64 = parts
    try:
        header = json.loads(_b64url_decode(header_b64))
        claims = json.loads(_b64url_decode(payload_b64))
        signature = _b64url_decode(signature_b64)
    except Exception as exc:
        raise FulcioError(f"undecodable JWT: {exc}") from exc
    if header.get("alg") != "RS256":
        raise FulcioError(f"unsupported JWT alg {header.get('alg')!r} (only RS256)")
    kid = header.get("kid")
    keys = {k.get("kid"): k for k in jwks.get("keys", []) if isinstance(k, dict)}
    jwk = keys.get(kid)
    if jwk is None:
        raise FulcioError(f"no JWKS key for kid {kid!r}")
    signing_input = f"{header_b64}.{payload_b64}".encode()
    try:
        _rsa_pubkey_from_jwk(jwk).verify(
            signature, signing_input, padding.PKCS1v15(), hashes.SHA256()
        )
    except InvalidSignature as exc:
        raise FulcioError("JWT signature invalid") from exc

    moment = now or datetime.now(timezone.utc)
    now_ts = moment.timestamp()
    exp = claims.get("exp")
    if exp is None or now_ts > float(exp) + leeway_seconds:
        raise FulcioError("JWT expired or missing exp")
    nbf = claims.get("nbf")
    if nbf is not None and now_ts + leeway_seconds < float(nbf):
        raise FulcioError("JWT not yet valid (nbf)")
    if claims.get("iss") != issuer:
        raise FulcioError(f"JWT issuer {claims.get('iss')!r} != expected {issuer!r}")
    if audience is not None:
        aud = claims.get("aud")
        audiences = aud if isinstance(aud, list) else [aud]
        if audience not in audiences:
            raise FulcioError("JWT audience mismatch")
    return claims


def _canonical(entry: Dict[str, Any]) -> bytes:
    return json.dumps(entry, sort_keys=True, separators=(",", ":")).encode()


class TransparencyLog:
    """Append-only hash-chained issuance log (Rekor-lite).

    entry_hash_i = SHA256(prev_hash || canonical(entry_i)). Inclusion
    verification recomputes the hash chain from genesis against the actual
    log entries so forged proofs with fabricated prev_hash are rejected.
    """

    def __init__(self, entries: Optional[List[Dict[str, Any]]] = None) -> None:
        self.entries: List[Dict[str, Any]] = list(entries or [])

    @classmethod
    def load(cls, path: str | Path) -> "TransparencyLog":
        entries = []
        for line in Path(path).read_text(encoding="utf-8").splitlines():
            if line.strip():
                entries.append(json.loads(line))
        return cls(entries)

    def append_to_file(self, path: str | Path) -> None:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(self.entries[-1], sort_keys=True) + "\n")

    @staticmethod
    def _entry_hash(prev_hash: str, entry: Dict[str, Any]) -> str:
        return hashlib.sha256(bytes.fromhex(prev_hash) + _canonical(entry)).hexdigest()

    @property
    def head(self) -> str:
        return self.entries[-1]["entry_hash"] if self.entries else "00" * 32

    def append(self, entry: Dict[str, Any]) -> Dict[str, Any]:
        record = {
            "index": len(self.entries),
            "timestamp": entry.get("timestamp") or datetime.now(timezone.utc).isoformat(),
            "identity": entry["identity"],
            "issuer": entry["issuer"],
            "cert_sha256": entry["cert_sha256"],
            "prev_hash": self.head,
        }
        record["entry_hash"] = self._entry_hash(record["prev_hash"], record)
        self.entries.append(record)
        return record

    def verify_chain(self) -> bool:
        prev = "00" * 32
        for i, record in enumerate(self.entries):
            if record.get("index") != i or record.get("prev_hash") != prev:
                return False
            body = {k: record[k] for k in ("index", "timestamp", "identity", "issuer", "cert_sha256", "prev_hash")}
            try:
                computed = self._entry_hash(prev, body)
            except ValueError:
                return False
            if computed != record.get("entry_hash"):
                return False
            prev = record["entry_hash"]
        return True

    def inclusion_proof(self, index: int) -> Dict[str, Any]:
        if not (0 <= index < len(self.entries)):
            raise FulcioError(f"index {index} out of range")
        return {
            "index": index,
            "entry_hashes": [e["entry_hash"] for e in self.entries[: index + 1]],
            "entry": dict(self.entries[index]),
        }

    def verify_inclusion(self, proof: Dict[str, Any]) -> bool:
        """Verify *proof* against the actual log hash chain from genesis."""
        if not isinstance(proof, dict):
            return False
        index = proof.get("index")
        entry = proof.get("entry")
        entry_hashes = proof.get("entry_hashes")
        if (
            not isinstance(index, int)
            or not (0 <= index < len(self.entries))
            or not isinstance(entry, dict)
            or not isinstance(entry_hashes, list)
            or len(entry_hashes) != index + 1
        ):
            return False
        if not self.verify_chain():
            return False
        prev = "00" * 32
        for i in range(index + 1):
            actual = self.entries[i]
            body = {k: actual.get(k) for k in ("index", "timestamp", "identity", "issuer", "cert_sha256", "prev_hash")}
            if actual.get("prev_hash") != prev:
                return False
            try:
                computed = self._entry_hash(prev, body)
            except ValueError:
                return False
            if computed != actual.get("entry_hash") or entry_hashes[i] != computed:
                return False
            prev = computed
        if entry != self.entries[index]:
            return False
        return True


def certificate_identity(cert_pem: Any) -> str:
    """SAN identity value to pin with cosign --certificate-identity."""
    from cryptography import x509

    data = cert_pem.encode() if isinstance(cert_pem, str) else cert_pem
    cert = x509.load_pem_x509_certificate(data)
    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    emails = san.get_values_for_type(x509.RFC822Name)
    if emails:
        return emails[0]
    uris = san.get_values_for_type(x509.UniformResourceIdentifier)
    if uris:
        return uris[0]
    raise FulcioError("certificate has no email/URI SAN identity")


class FulcioCA:
    """Ephemeral-certificate issuer bound to verified OIDC identity."""

    def __init__(
        self,
        ca_cert_pem: Any,
        ca_key_pem: Any,
        *,
        ttl_minutes: int = 10,
        log: Optional[TransparencyLog] = None,
    ) -> None:
        from cryptography import x509
        from cryptography.hazmat.primitives.serialization import load_pem_private_key

        if not (1 <= int(ttl_minutes) <= MAX_TTL_MINUTES):
            raise FulcioError(f"Fulcio certificate TTL must be between 1 and {MAX_TTL_MINUTES} minutes (got {ttl_minutes})")
        data = ca_cert_pem.encode() if isinstance(ca_cert_pem, str) else ca_cert_pem
        self.ca_cert = x509.load_pem_x509_certificate(data)
        key_data = ca_key_pem.encode() if isinstance(ca_key_pem, str) else ca_key_pem
        self.ca_key = load_pem_private_key(key_data, password=None)
        self.ttl_minutes = int(ttl_minutes)
        self.log = log if log is not None else TransparencyLog()

    @classmethod
    def create_test_ca(cls, *, ttl_minutes: int = 10) -> "FulcioCA":
        """Dev/test CA generation. Production: load a TPM/HSM-backed CA."""
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID

        key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Arda Fulcio (test)")])
        now = datetime.now(timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=365))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .sign(key, hashes.SHA256())
        )
        return cls(
            cert.public_bytes(serialization.Encoding.PEM),
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            ),
            ttl_minutes=ttl_minutes,
        )

    @property
    def ca_cert_pem(self) -> bytes:
        from cryptography.hazmat.primitives import serialization

        return self.ca_cert.public_bytes(serialization.Encoding.PEM)

    def issue_certificate(
        self,
        csr_pem: Any,
        oidc_token: str,
        jwks: Dict[str, Any],
        *,
        issuer: str,
        audience: Optional[str] = None,
        allow_missing_audience: bool = False,
        log: Optional[TransparencyLog] = None,
        now: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        """CSR + OIDC token -> ephemeral cert (<= 10-minute TTL), always logged."""
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.x509.oid import ExtendedKeyUsageOID

        claims = verify_oidc_jwt(
            oidc_token,
            jwks,
            issuer=issuer,
            audience=audience,
            allow_missing_audience=allow_missing_audience,
            now=now,
        )
        identity = claims.get("email") or claims.get("sub")
        if not identity:
            raise FulcioError("OIDC token has neither email nor sub claim")
        csr_data = csr_pem.encode() if isinstance(csr_pem, str) else csr_pem
        csr = x509.load_pem_x509_csr(csr_data)
        if not csr.is_signature_valid:
            raise FulcioError("CSR signature invalid")

        moment = now or datetime.now(timezone.utc)
        if "@" in str(identity):
            san_entry: Any = x509.RFC822Name(str(identity))
        else:
            san_entry = x509.UniformResourceIdentifier(str(identity))
        builder = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([]))
            .issuer_name(self.ca_cert.subject)
            .public_key(csr.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(moment)
            .not_valid_after(moment + timedelta(minutes=self.ttl_minutes))
            .add_extension(x509.SubjectAlternativeName([san_entry]), critical=False)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CODE_SIGNING]), critical=False)
        )
        cert = builder.sign(self.ca_key, hashes.SHA256())
        cert_pem = cert.public_bytes(serialization.Encoding.PEM)
        target_log = log if log is not None else self.log
        log_record = target_log.append({
            "identity": str(identity),
            "issuer": issuer,
            "cert_sha256": hashlib.sha256(cert_pem).hexdigest(),
        })
        return {
            "certificate_pem": cert_pem.decode(),
            "identity": str(identity),
            "issuer": issuer,
            "log_index": log_record["index"],
            "serial": str(cert.serial_number),
            "expires_at": cert.not_valid_after_utc.isoformat(),
        }
