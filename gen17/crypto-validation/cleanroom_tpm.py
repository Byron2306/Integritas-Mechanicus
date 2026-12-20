"""Clean-room TPM 2.0 TPMS_ATTEST quote parser, signature verifier, and EK X.509 chain verifier.

Zero ARDA imports. Implements verification strictly from:
  - TPM 2.0 Library Specification Part 2 (Structures, Section 10.12.8 TPMS_ATTEST / TPMS_QUOTE_INFO)
  - RFC 8017 (RSASSA-PKCS1-v1_5 / RSASSA-PSS) & FIPS 186-4 (ECDSA)
  - RFC 5280 (X.509 certificate path validation) via cryptography + openssl verify
"""
from __future__ import annotations

import base64
import datetime
import hashlib
import shutil
import struct
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

TPM_GENERATED_VALUE = 0xFF544347
TPM_ST_ATTEST_QUOTE = 0x8018
TPM_ALG_SHA256 = 0x000B
QUOTE_DOMAIN = b"ARDA-GEN16-QUOTE\x00"


class TpmValidationError(ValueError):
    """Raised when TPM quote or EK chain validation fails."""


@dataclass(frozen=True)
class ParsedTpmsAttest:
    magic: int
    attest_type: int
    qualified_signer: bytes
    extra_data: bytes
    clock: int
    reset_count: int
    restart_count: int
    safe: int
    firmware_version: int
    pcr_selections: List[Tuple[int, List[int]]]
    pcr_digest: bytes


def _read_u8(buf: bytes, off: int) -> Tuple[int, int]:
    if off + 1 > len(buf):
        raise TpmValidationError("truncated u8 in TPMS_ATTEST")
    return buf[off], off + 1


def _read_u16(buf: bytes, off: int) -> Tuple[int, int]:
    if off + 2 > len(buf):
        raise TpmValidationError("truncated u16 in TPMS_ATTEST")
    return struct.unpack_from(">H", buf, off)[0], off + 2


def _read_u32(buf: bytes, off: int) -> Tuple[int, int]:
    if off + 4 > len(buf):
        raise TpmValidationError("truncated u32 in TPMS_ATTEST")
    return struct.unpack_from(">I", buf, off)[0], off + 4


def _read_u64(buf: bytes, off: int) -> Tuple[int, int]:
    if off + 8 > len(buf):
        raise TpmValidationError("truncated u64 in TPMS_ATTEST")
    return struct.unpack_from(">Q", buf, off)[0], off + 8


def _read_tpm2b(buf: bytes, off: int) -> Tuple[bytes, int]:
    size, off = _read_u16(buf, off)
    if off + size > len(buf):
        raise TpmValidationError(f"truncated TPM2B (need {size}, have {len(buf) - off})")
    return buf[off : off + size], off + size


def parse_tpms_attest(attest_bytes: bytes) -> ParsedTpmsAttest:
    """Parse raw TPM 2.0 TPMS_ATTEST bytes for TPM_ST_ATTEST_QUOTE."""
    off = 0
    magic, off = _read_u32(attest_bytes, off)
    if magic != TPM_GENERATED_VALUE:
        raise TpmValidationError(
            f"bad TPMS_ATTEST magic: 0x{magic:08x} != 0x{TPM_GENERATED_VALUE:08x}"
        )
    attest_type, off = _read_u16(attest_bytes, off)
    if attest_type != TPM_ST_ATTEST_QUOTE:
        raise TpmValidationError(
            f"unexpected TPMS_ATTEST type: 0x{attest_type:04x} != 0x{TPM_ST_ATTEST_QUOTE:04x}"
        )
    qualified_signer, off = _read_tpm2b(attest_bytes, off)
    extra_data, off = _read_tpm2b(attest_bytes, off)
    clock, off = _read_u64(attest_bytes, off)
    reset_count, off = _read_u32(attest_bytes, off)
    restart_count, off = _read_u32(attest_bytes, off)
    safe, off = _read_u8(attest_bytes, off)
    firmware_version, off = _read_u64(attest_bytes, off)

    # TPMS_QUOTE_INFO: TPML_PCR_SELECTION + TPM2B_DIGEST
    sel_count, off = _read_u32(attest_bytes, off)
    if sel_count == 0 or sel_count > 16:
        raise TpmValidationError(f"implausible TPML_PCR_SELECTION count: {sel_count}")
    pcr_selections: List[Tuple[int, List[int]]] = []
    for _ in range(sel_count):
        hash_alg, off = _read_u16(attest_bytes, off)
        sizeof_select, off = _read_u8(attest_bytes, off)
        if off + sizeof_select > len(attest_bytes):
            raise TpmValidationError("truncated pcrSelect bitmap")
        bitmap = attest_bytes[off : off + sizeof_select]
        off += sizeof_select
        indices: List[int] = []
        for byte_idx, byte_val in enumerate(bitmap):
            for bit in range(8):
                if byte_val & (1 << bit):
                    indices.append(byte_idx * 8 + bit)
        pcr_selections.append((hash_alg, indices))

    pcr_digest, off = _read_tpm2b(attest_bytes, off)
    if off != len(attest_bytes):
        raise TpmValidationError(
            f"trailing unparsed bytes in TPMS_ATTEST: {len(attest_bytes) - off}"
        )

    return ParsedTpmsAttest(
        magic=magic,
        attest_type=attest_type,
        qualified_signer=qualified_signer,
        extra_data=extra_data,
        clock=clock,
        reset_count=reset_count,
        restart_count=restart_count,
        safe=safe,
        firmware_version=firmware_version,
        pcr_selections=pcr_selections,
        pcr_digest=pcr_digest,
    )


def compute_pcr_digest(pcr_values: Dict[str, str], indices: List[int]) -> bytes:
    """Recompute SHA-256 over concatenated selected SHA-256 PCR values."""
    h = hashlib.sha256()
    for idx in indices:
        key = str(idx)
        if key not in pcr_values:
            raise TpmValidationError(f"missing PCR {idx} required by TPMS_QUOTE_INFO")
        raw = bytes.fromhex(pcr_values[key])
        if len(raw) != 32:
            raise TpmValidationError(f"PCR {idx} length {len(raw)} != 32")
        h.update(raw)
    return h.digest()


def verify_quote_signature(
    ak_pub_pem: bytes,
    attest_bytes: bytes,
    signature_bytes: bytes,
    sig_alg: str = "rsassa-sha256",
) -> None:
    """Verify TPM quote signature over raw TPMS_ATTEST bytes."""
    pub = serialization.load_pem_public_key(ak_pub_pem)
    alg = sig_alg.lower()
    try:
        if alg == "rsassa-sha256":
            if not isinstance(pub, rsa.RSAPublicKey):
                raise TpmValidationError("rsassa-sha256 requires RSA public key")
            pub.verify(signature_bytes, attest_bytes, padding.PKCS1v15(), hashes.SHA256())
        elif alg == "rsapss-sha256":
            if not isinstance(pub, rsa.RSAPublicKey):
                raise TpmValidationError("rsapss-sha256 requires RSA public key")
            pub.verify(
                signature_bytes,
                attest_bytes,
                padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=hashes.SHA256.digest_size),
                hashes.SHA256(),
            )
        elif alg == "ecdsa-sha256":
            if not isinstance(pub, ec.EllipticCurvePublicKey):
                raise TpmValidationError("ecdsa-sha256 requires EC public key")
            pub.verify(signature_bytes, attest_bytes, ec.ECDSA(hashes.SHA256()))
        else:
            raise TpmValidationError(f"unsupported TPM quote sig_alg: {sig_alg}")
    except TpmValidationError:
        raise
    except Exception as exc:
        raise TpmValidationError(f"TPM quote signature verification failed: {exc}") from exc


def verify_admission_request_quote(
    request: Dict[str, Any],
    pinned_ak_pem_sha256: Optional[str] = None,
) -> Dict[str, Any]:
    """End-to-end clean-room verification of a TPM 2.0 quote inside an ARDA verdict request."""
    quote = request.get("quote") or {}
    host = request.get("host") or {}
    pcrs = request.get("pcrs") or {}
    rnd = request.get("round") or {}

    attest_bytes = base64.b64decode(quote["attest_b64"])
    sig_bytes = base64.b64decode(quote["signature_b64"])
    sig_alg = quote.get("sig_alg", "rsassa-sha256")
    ak_pem_bytes = host["ak_pub_pem"].encode("utf-8")

    # 1. Verify AK PEM SHA-256 binding
    ak_pem_sha256 = hashlib.sha256(ak_pem_bytes).hexdigest()
    if host.get("ak_pub_sha256") and ak_pem_sha256 != host["ak_pub_sha256"]:
        raise TpmValidationError(
            f"host.ak_pub_sha256 mismatch: computed {ak_pem_sha256} != {host['ak_pub_sha256']}"
        )
    if pinned_ak_pem_sha256 and ak_pem_sha256 != pinned_ak_pem_sha256:
        raise TpmValidationError(
            f"AK PEM SHA-256 {ak_pem_sha256} != pinned {pinned_ak_pem_sha256}"
        )

    # 2. Parse raw TPMS_ATTEST binary
    parsed = parse_tpms_attest(attest_bytes)

    # 3. Verify extraData == SHA-256(QUOTE_DOMAIN || nonce_bytes) == quote.qualifying_data
    nonce_hex = rnd["nonce"]
    expected_qdata = hashlib.sha256(QUOTE_DOMAIN + bytes.fromhex(nonce_hex)).digest()
    if parsed.extra_data != expected_qdata:
        raise TpmValidationError(
            f"TPMS_ATTEST extraData {parsed.extra_data.hex()} != expected {expected_qdata.hex()}"
        )
    if quote.get("qualifying_data") and quote["qualifying_data"] != expected_qdata.hex():
        raise TpmValidationError("quote.qualifying_data mismatch with domain-hashed nonce")

    # 4. Recompute PCR digest from selected SHA-256 PCRs
    sha256_sels = [idxs for alg, idxs in parsed.pcr_selections if alg == TPM_ALG_SHA256]
    if len(sha256_sels) != 1 or not sha256_sels[0]:
        raise TpmValidationError(f"expected single SHA-256 PCR selection, got {parsed.pcr_selections}")
    selected_indices = sha256_sels[0]
    computed_pcr_digest = compute_pcr_digest(pcrs["values"], selected_indices)
    if computed_pcr_digest != parsed.pcr_digest:
        raise TpmValidationError(
            f"recomputed PCR digest {computed_pcr_digest.hex()} != TPMS_QUOTE_INFO.pcrDigest {parsed.pcr_digest.hex()}"
        )
    if pcrs.get("pcr_digest") and pcrs["pcr_digest"] != computed_pcr_digest.hex():
        raise TpmValidationError("request pcrs.pcr_digest mismatch")

    # 5. Verify TPM quote signature
    verify_quote_signature(ak_pem_bytes, attest_bytes, sig_bytes, sig_alg=sig_alg)

    return {
        "ok": True,
        "magic": f"0x{parsed.magic:08x}",
        "attest_type": f"0x{parsed.attest_type:04x}",
        "sig_alg": sig_alg,
        "ak_pem_sha256": ak_pem_sha256,
        "extra_data_sha256": parsed.extra_data.hex(),
        "selected_pcrs": selected_indices,
        "pcr_digest": computed_pcr_digest.hex(),
        "clock": parsed.clock,
        "reset_count": parsed.reset_count,
        "restart_count": parsed.restart_count,
    }


def _load_cert(data: bytes) -> x509.Certificate:
    if b"-----BEGIN CERTIFICATE-----" in data:
        return x509.load_pem_x509_certificate(data)
    return x509.load_der_x509_certificate(data)


def _verify_cert_signature(child: x509.Certificate, issuer: x509.Certificate) -> None:
    pub = issuer.public_key()
    sig = child.signature
    tbs = child.tbs_certificate_bytes
    hash_alg = child.signature_hash_algorithm
    try:
        if isinstance(pub, rsa.RSAPublicKey):
            pub.verify(sig, tbs, padding.PKCS1v15(), hash_alg)
        elif isinstance(pub, ec.EllipticCurvePublicKey):
            pub.verify(sig, tbs, ec.ECDSA(hash_alg))
        else:
            raise TpmValidationError(f"unsupported issuer key type: {type(pub).__name__}")
    except TpmValidationError:
        raise
    except Exception as exc:
        raise TpmValidationError(
            f"X.509 signature verification failed ({child.subject.rfc4514_string()} <- {issuer.subject.rfc4514_string()}): {exc}"
        ) from exc


def verify_ek_certificate_chain(
    leaf_cert_bytes: bytes,
    intermediate_certs_bytes: List[bytes],
    root_cert_bytes: bytes,
    expected_spki_sha256: Optional[str] = None,
    check_time: bool = True,
    now_utc: Optional[datetime.datetime] = None,
    run_openssl: bool = True,
) -> Dict[str, Any]:
    """Independently verify a TPM EK X.509 certificate chain via cryptography AND openssl verify."""
    leaf = _load_cert(leaf_cert_bytes)
    root = _load_cert(root_cert_bytes)
    intermediates = [_load_cert(b) for b in intermediate_certs_bytes]

    # Build issuer lookup by subject
    by_subject: Dict[x509.Name, x509.Certificate] = {root.subject: root}
    for ic in intermediates:
        by_subject[ic.subject] = ic

    # Walk chain from leaf to self-signed root
    chain: List[x509.Certificate] = [leaf]
    seen = {leaf.fingerprint(hashes.SHA256())}
    cur = leaf
    while cur.issuer != cur.subject:
        issuer = by_subject.get(cur.issuer)
        if issuer is None:
            raise TpmValidationError(
                f"broken EK chain: missing issuer {cur.issuer.rfc4514_string()}"
            )
        fp = issuer.fingerprint(hashes.SHA256())
        if fp in seen:
            raise TpmValidationError("cycle detected in EK certificate chain")
        seen.add(fp)
        chain.append(issuer)
        cur = issuer

    if cur.fingerprint(hashes.SHA256()) != root.fingerprint(hashes.SHA256()):
        raise TpmValidationError("EK chain did not terminate at the pinned root CA")

    now = now_utc or datetime.datetime.now(datetime.timezone.utc)

    # Verify every link: signature, CA BasicConstraints, KeyUsage, validity window
    for idx, cert in enumerate(chain):
        if check_time:
            nb = cert.not_valid_before_utc
            na = cert.not_valid_after_utc
            if not (nb <= now <= na):
                raise TpmValidationError(
                    f"certificate expired/not-yet-valid: {cert.subject.rfc4514_string()} ({nb} .. {na})"
                )
        is_ca = idx > 0
        if is_ca:
            try:
                bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
                if not bc.ca:
                    raise TpmValidationError(
                        f"issuer {cert.subject.rfc4514_string()} lacks BasicConstraints CA=True"
                    )
            except x509.ExtensionNotFound as exc:
                raise TpmValidationError(
                    f"issuer {cert.subject.rfc4514_string()} missing BasicConstraints"
                ) from exc
            try:
                ku = cert.extensions.get_extension_for_class(x509.KeyUsage).value
                if not ku.key_cert_sign:
                    raise TpmValidationError(
                        f"issuer {cert.subject.rfc4514_string()} lacks KeyUsage keyCertSign"
                    )
            except x509.ExtensionNotFound:
                pass
        issuer = chain[idx + 1] if idx + 1 < len(chain) else cert
        _verify_cert_signature(cert, issuer)

    # Compute leaf EK SPKI SHA-256
    spki_der = leaf.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    spki_sha256 = hashlib.sha256(spki_der).hexdigest()
    if expected_spki_sha256 and spki_sha256 != expected_spki_sha256:
        raise TpmValidationError(
            f"EK SPKI SHA-256 {spki_sha256} != expected {expected_spki_sha256}"
        )

    # Second independent engine: OpenSSL CLI openssl verify
    openssl_ok: Optional[bool] = None
    if run_openssl and shutil.which("openssl"):
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            leaf_p = td_path / "leaf.pem"
            root_p = td_path / "root.pem"
            untrusted_p = td_path / "untrusted.pem"
            leaf_p.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
            root_p.write_bytes(root.public_bytes(serialization.Encoding.PEM))
            untrusted_p.write_bytes(
                b"".join(c.public_bytes(serialization.Encoding.PEM) for c in intermediates)
            )
            cmd = ["openssl", "verify"]
            if not check_time:
                cmd.append("-no_check_time")
            cmd += ["-CAfile", str(root_p)]
            if intermediates:
                cmd += ["-untrusted", str(untrusted_p)]
            cmd.append(str(leaf_p))
            proc = subprocess.run(cmd, capture_output=True, text=True)
            if proc.returncode != 0:
                raise TpmValidationError(
                    f"openssl verify failed (rc={proc.returncode}): {(proc.stdout + proc.stderr).strip()}"
                )
            openssl_ok = True

    return {
        "ok": True,
        "chain_length": len(chain),
        "subjects": [c.subject.rfc4514_string() for c in chain],
        "ek_spki_sha256": spki_sha256,
        "leaf_cert_sha256": leaf.fingerprint(hashes.SHA256()).hex(),
        "openssl_verify_ok": openssl_ok,
    }
