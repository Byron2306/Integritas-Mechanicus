"""In-process TPM EK certificate chain verification (no exec).

GEN15 gradefix: replaces the openssl subprocess calls in
phase4_live_attestation._verify_microsoft_pluton_nv_ek_certificate, which the
ARDA scoped_strict BPF LSM denies (EPERM) inside the post-boot cgroup because
/usr/bin/openssl is not in that cgroup's projected measured-exec toolchain.

Pure python-cryptography; reads only public certificates. Never raises: always
returns a dict with chain_verified/spki_match booleans and a reason.
"""
from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Optional

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import ExtensionOID

TCG_EK_CERTIFICATE_EKU = x509.ObjectIdentifier("2.23.133.8.1")

PLUTON_TRUST_DIR = "/etc/arda/trust/microsoft-pluton"
PLUTON_ROOT = "microsoft-pluton-root-ca-2021.pem"
PLUTON_POLICY = "microsoft-pluton-policy-ca-a.pem"
PLUTON_FACTORY = "pluton-factory-device.pem"
# Pinned SHA-256 fingerprints of the official public CA certificates
# (cross-checked against the AIA URLs on 2026-12-15):
#   http://www.microsoft.com/pkiops/certs/Microsoft%20Pluton%20Root%20CA%202021.crt
#   http://www.microsoft.com/pkiops/certs/Microsoft%20Pluton%20Policy%20CA%20A.crt
#   https://ftpm.amd.com/hsp/ica/0001-device.crt
PINNED_ANCHOR_SHA256 = {
    PLUTON_ROOT: "32ab5fe7cb4396659fcb621ca14c6fb8fc2420f64050637d77e45a86c5d3916e",
    PLUTON_POLICY: "ef3a5645e85c87823443194f5205ac590ea9d6b9b9ce06587491f95635f0ee59",
    PLUTON_FACTORY: "fb05677845426c8a2bc6350433693d3f60fdf23ee974b1c15fa267c36e9b00fc",
}


def _load_cert(data: bytes) -> x509.Certificate:
    if b"-----BEGIN CERTIFICATE-----" in data:
        return x509.load_pem_x509_certificate(data)
    return x509.load_der_x509_certificate(data)


def _fp(cert: x509.Certificate) -> str:
    from cryptography.hazmat.primitives import hashes

    return cert.fingerprint(hashes.SHA256()).hex()


def _spki_der(public_key: Any) -> bytes:
    return public_key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def _is_ca(cert: x509.Certificate) -> tuple[bool, Optional[int]]:
    try:
        bc = cert.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS).value
        return bool(bc.ca), bc.path_length
    except x509.ExtensionNotFound:
        return False, None


def der_to_pem(der: bytes) -> bytes:
    """Re-encode a DER certificate as PEM (in-process replacement for openssl x509)."""
    return x509.load_der_x509_certificate(der).public_bytes(serialization.Encoding.PEM)


def _verify_signature(child: x509.Certificate, issuer: x509.Certificate) -> None:
    """Verify child's signature with issuer's key.

    Not using Certificate.verify_directly_issued_by(): it compares the raw DER
    of issuer/subject names, and the Pluton DEVICE EKICA encodes its subject
    with different ASN.1 string types than the EK cert's issuer field
    (RFC 5280 section 7.1 says names compare after normalisation; the names
    above were already checked equal via x509.Name semantics).
    """
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa

    key = issuer.public_key()
    params = child.signature_algorithm_parameters
    algo = child.signature_hash_algorithm
    if isinstance(key, rsa.RSAPublicKey):
        if isinstance(params, padding.PSS):
            key.verify(child.signature, child.tbs_certificate_bytes, params, algo)
        else:
            key.verify(child.signature, child.tbs_certificate_bytes, padding.PKCS1v15(), algo)
    elif isinstance(key, ec.EllipticCurvePublicKey):
        key.verify(child.signature, child.tbs_certificate_bytes, ec.ECDSA(algo))
    elif isinstance(key, ed25519.Ed25519PublicKey):
        key.verify(child.signature, child.tbs_certificate_bytes)
    else:
        raise ValueError(f"unsupported issuer key type {type(key).__name__}")


def _within_validity(cert: x509.Certificate, now: datetime) -> bool:
    return cert.not_valid_before_utc <= now <= cert.not_valid_after_utc


def verify_ek_chain(
    ek_cert: bytes,
    intermediates: Iterable[bytes],
    root: bytes,
    *,
    tpm_ek_public_pem: Optional[bytes] = None,
    pinned_root_sha256: Optional[str] = None,
    now: Optional[datetime] = None,
) -> dict[str, Any]:
    """Verify leaf EK cert -> intermediates (leaf-most first) -> root."""
    now = now or datetime.now(timezone.utc)
    result: dict[str, Any] = {
        "verifier": "python-cryptography-in-process",
        "chain_verified": False,
        "spki_match": False,
        "chain": [],
    }
    try:
        leaf = _load_cert(ek_cert)
        chain = [leaf] + [_load_cert(c) for c in intermediates]
        anchor = _load_cert(root)
    except Exception as exc:  # malformed input
        result["reason"] = f"certificate_parse_failed: {exc}"
        return result

    anchor_fp = _fp(anchor)
    result["root_sha256"] = anchor_fp
    if pinned_root_sha256 and anchor_fp != pinned_root_sha256.lower():
        result["reason"] = "trust_anchor_fingerprint_mismatch"
        return result
    if anchor.issuer != anchor.subject:
        result["reason"] = "trust_anchor_not_self_signed"
        return result
    try:
        _verify_signature(anchor, anchor)
    except Exception as exc:
        result["reason"] = f"trust_anchor_self_signature_invalid: {exc}"
        return result

    # EKU on leaf must be TCG EK certificate when present.
    try:
        eku = leaf.extensions.get_extension_for_oid(ExtensionOID.EXTENDED_KEY_USAGE).value
        if TCG_EK_CERTIFICATE_EKU not in list(eku):
            result["reason"] = "leaf_not_ek_certificate"
            return result
    except x509.ExtensionNotFound:
        pass

    full = chain + [anchor]
    for depth, cert in enumerate(full):
        result["chain"].append(
            {
                "depth": depth,
                "subject": cert.subject.rfc4514_string(),
                "issuer": cert.issuer.rfc4514_string(),
                "sha256": _fp(cert),
                "not_after": cert.not_valid_after_utc.isoformat(),
            }
        )
        if not _within_validity(cert, now):
            result["reason"] = f"certificate_outside_validity:depth{depth}"
            return result

    for depth in range(len(full) - 1):
        child, issuer = full[depth], full[depth + 1]
        if child.issuer != issuer.subject:
            result["reason"] = f"issuer_name_mismatch:depth{depth}"
            return result
        is_ca, path_len = _is_ca(issuer)
        if not is_ca:
            result["reason"] = f"issuer_not_ca:depth{depth + 1}"
            return result
        # number of CA certs below this issuer (excluding leaf)
        below = depth
        if path_len is not None and below > path_len:
            result["reason"] = f"path_length_exceeded:depth{depth + 1}"
            return result
        try:
            _verify_signature(child, issuer)
        except Exception as exc:
            result["reason"] = f"signature_invalid:depth{depth}: {type(exc).__name__}: {exc}"
            return result

    result["chain_verified"] = True
    result["leaf_spki_sha256"] = hashlib.sha256(_spki_der(leaf.public_key())).hexdigest()
    if tpm_ek_public_pem is not None:
        try:
            tpm_key = serialization.load_pem_public_key(tpm_ek_public_pem)
            tpm_spki = hashlib.sha256(_spki_der(tpm_key)).hexdigest()
            result["tpm_ek_spki_sha256"] = tpm_spki
            result["spki_match"] = tpm_spki == result["leaf_spki_sha256"]
        except Exception as exc:
            result["spki_error"] = str(exc)
    if tpm_ek_public_pem is not None and not result["spki_match"]:
        result["reason"] = "ek_certificate_spki_mismatch"
    else:
        result["reason"] = "ok"
    return result


def verify_pluton_ek(
    ek_cert_path: str,
    device_ekica_path: str,
    tpm_ek_public_pem_path: Optional[str] = None,
    trust_dir: str = PLUTON_TRUST_DIR,
    *,
    enforce_pins: bool = True,
) -> dict[str, Any]:
    trust = Path(trust_dir)
    try:
        anchors = {name: (trust / name).read_bytes() for name in (PLUTON_ROOT, PLUTON_POLICY, PLUTON_FACTORY)}
    except OSError as exc:
        return {"chain_verified": False, "spki_match": False, "reason": f"pluton_trust_anchor_missing: {exc}"}
    if enforce_pins:
        for name, data in anchors.items():
            try:
                got = _fp(_load_cert(data))
            except Exception as exc:
                return {"chain_verified": False, "spki_match": False, "reason": f"anchor_parse_failed:{name}: {exc}"}
            if got != PINNED_ANCHOR_SHA256[name]:
                return {"chain_verified": False, "spki_match": False, "reason": f"anchor_pin_mismatch:{name}"}
    try:
        ek = Path(ek_cert_path).read_bytes()
        ekica = Path(device_ekica_path).read_bytes()
        tpm_pub = Path(tpm_ek_public_pem_path).read_bytes() if tpm_ek_public_pem_path else None
    except OSError as exc:
        return {"chain_verified": False, "spki_match": False, "reason": f"evidence_missing: {exc}"}
    return verify_ek_chain(
        ek,
        [ekica, anchors[PLUTON_FACTORY], anchors[PLUTON_POLICY]],
        anchors[PLUTON_ROOT],
        tpm_ek_public_pem=tpm_pub,
        pinned_root_sha256=PINNED_ANCHOR_SHA256[PLUTON_ROOT] if enforce_pins else None,
    )


if __name__ == "__main__":  # pragma: no cover - CLI for operators
    import argparse
    import json

    p = argparse.ArgumentParser(description="Verify a Pluton TPM EK certificate chain in-process")
    p.add_argument("--ek-cert", required=True)
    p.add_argument("--device-ekica", required=True)
    p.add_argument("--tpm-ek-public-pem")
    p.add_argument("--trust-dir", default=PLUTON_TRUST_DIR)
    a = p.parse_args()
    r = verify_pluton_ek(a.ek_cert, a.device_ekica, a.tpm_ek_public_pem, a.trust_dir)
    print(json.dumps(r, indent=2, sort_keys=True))
    ok = bool(r.get("chain_verified")) and (a.tpm_ek_public_pem is None or bool(r.get("spki_match")))
    raise SystemExit(0 if ok else 1)
