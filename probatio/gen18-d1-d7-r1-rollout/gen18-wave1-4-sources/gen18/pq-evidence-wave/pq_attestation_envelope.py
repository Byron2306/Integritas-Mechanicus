#!/usr/bin/env python3
"""ARDA GEN18.x (#4) — PQ Co-Signed TPM Attestation Envelope.

Host co-signs a length-prefixed transcript of:
  (tpm_quote_bytes || verifier_nonce || pcr_digest || boot_id)
using an enrolled, TPM-AK-bound ML-DSA-65 key.

Verifier strictly requires BOTH:
  1. Classical TPM ECDSA quote signature verification against the enrolled TPM AK public key
     (verified via OpenSSL ECDSA/SHA-256 or a caller-provided TPM quote verifier callback).
  2. ML-DSA-65 co-signature verification against the AK-pinned ML-DSA-65 public key AND
     AK-to-ML-DSA binding digest verification.

Honest trust boundary (explicitly recorded in every envelope):
  `trust_boundary = "os_protected_software_key_bound_to_tpm_ak"`
  `hardware_pq_claimed = False`
Because AMD Pluton fTPM 2.0 (rev 1.38) exposes RSA/ECC only (no hardware PQ primitives),
the ML-DSA-65 key resides in OS-protected storage and is bound to the TPM Attestation Key (AK).
This proves "this enrolled OS/host co-signed the TPM quote", NOT hardware-isolated TPM PQ.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from pq_hybrid_envelope import (
    sha256_bytes_hex,
    sign_raw_openssl,
    utc_now_iso,
    verify_raw_openssl,
)

SCHEMA_PQ_ATTESTATION = "arda.gen18.pq-tpm-attestation-envelope.v1"
DOMAIN_PQ_TPM_COSIGN = "arda.gen18.tpm-quote-mldsa65-cosign.v1"
TRUST_BOUNDARY_OS_AK_BOUND = "os_protected_software_key_bound_to_tpm_ak"
DEFAULT_COSIGN_ALG = "ML-DSA-65"


def _frame_field(data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + data


def build_cosign_transcript(
    *,
    tpm_quote_bytes: bytes,
    verifier_nonce: bytes,
    pcr_digest: bytes,
    boot_id: str,
) -> bytes:
    """Deterministic length-prefixed transcript: domain || quote || nonce || pcr_digest || boot_id."""
    if not tpm_quote_bytes:
        raise ValueError("tpm_quote_bytes must be non-empty")
    if not verifier_nonce:
        raise ValueError("verifier_nonce must be non-empty")
    if not pcr_digest:
        raise ValueError("pcr_digest must be non-empty")
    if not boot_id or not boot_id.strip():
        raise ValueError("boot_id must be non-empty")
    return (
        _frame_field(DOMAIN_PQ_TPM_COSIGN.encode("utf-8"))
        + _frame_field(tpm_quote_bytes)
        + _frame_field(verifier_nonce)
        + _frame_field(pcr_digest)
        + _frame_field(boot_id.strip().encode("utf-8"))
    )


def compute_ak_binding_sha256(tpm_ak_pub_pem: Path, mldsa_pub_pem: Path) -> str:
    """Bind the enrolled TPM AK public key PEM to the enrolled OS-protected ML-DSA-65 public key PEM."""
    ak_bytes = Path(tpm_ak_pub_pem).read_bytes()
    pq_bytes = Path(mldsa_pub_pem).read_bytes()
    return hashlib.sha256(
        b"arda.gen18.ak-mldsa-binding.v1\x00" + _frame_field(ak_bytes) + _frame_field(pq_bytes)
    ).hexdigest()


def verify_tpm_ecdsa_quote_openssl(
    tpm_quote_bytes: bytes,
    tpm_quote_sig_bytes: bytes,
    tpm_ak_pub_pem: Path,
    *,
    openssl_bin: str = "openssl",
) -> bool:
    """Verify a classical TPM ECDSA/SHA-256 quote signature against the TPM AK public key PEM."""
    ak_pub = Path(tpm_ak_pub_pem)
    if not ak_pub.is_file() or not tpm_quote_bytes or not tpm_quote_sig_bytes:
        return False
    with tempfile.TemporaryDirectory() as td:
        msg_p = Path(td) / "quote.bin"
        sig_p = Path(td) / "quote.sig"
        msg_p.write_bytes(tpm_quote_bytes)
        sig_p.write_bytes(tpm_quote_sig_bytes)
        res = subprocess.run(
            [
                openssl_bin,
                "dgst",
                "-sha256",
                "-verify",
                str(ak_pub),
                "-signature",
                str(sig_p),
                str(msg_p),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        return res.returncode == 0


def create_pq_attestation_envelope(
    *,
    tpm_quote_bytes: bytes,
    tpm_quote_sig_bytes: bytes,
    verifier_nonce: bytes,
    pcr_digest: bytes,
    boot_id: str,
    tpm_ak_pub_pem: Path,
    mldsa_priv_pem: Path,
    mldsa_pub_pem: Path,
    ak_key_id: str = "tpm-ak-ecdsa-p256",
    pq_key_id: str = "host-ak-bound-mldsa65",
    pq_alg: str = DEFAULT_COSIGN_ALG,
    openssl_bin: str = "openssl",
) -> Dict[str, Any]:
    """Host co-signs a TPM quote + nonce + PCR digest + boot_id with its AK-bound ML-DSA-65 key."""
    transcript = build_cosign_transcript(
        tpm_quote_bytes=tpm_quote_bytes,
        verifier_nonce=verifier_nonce,
        pcr_digest=pcr_digest,
        boot_id=boot_id,
    )
    pq_sig = sign_raw_openssl(
        Path(mldsa_priv_pem),
        transcript,
        expected_alg=pq_alg,
        openssl_bin=openssl_bin,
    )
    ak_pub_sha256 = sha256_bytes_hex(Path(tpm_ak_pub_pem).read_bytes())
    pq_pub_sha256 = sha256_bytes_hex(Path(mldsa_pub_pem).read_bytes())
    ak_binding_sha256 = compute_ak_binding_sha256(Path(tpm_ak_pub_pem), Path(mldsa_pub_pem))

    return {
        "schema": SCHEMA_PQ_ATTESTATION,
        "domain": DOMAIN_PQ_TPM_COSIGN,
        "trust_boundary": TRUST_BOUNDARY_OS_AK_BOUND,
        "hardware_pq_claimed": False,
        "ak_binding_note": (
            "AMD Pluton fTPM 2.0 (rev 1.38) exposes RSA/ECC only; ML-DSA-65 key is "
            "OS-protected and cryptographically bound to the enrolled TPM Attestation Key (AK)."
        ),
        "created_utc": utc_now_iso(),
        "boot_id": boot_id.strip(),
        "verifier_nonce_hex": verifier_nonce.hex(),
        "pcr_digest_hex": pcr_digest.hex(),
        "tpm_quote_b64": base64.b64encode(tpm_quote_bytes).decode("ascii"),
        "tpm_quote_sha256": sha256_bytes_hex(tpm_quote_bytes),
        "tpm_ecdsa": {
            "alg": "TPM2-ECDSA-SHA256",
            "key_id": ak_key_id,
            "ak_pub_sha256": ak_pub_sha256,
            "sig_b64": base64.b64encode(tpm_quote_sig_bytes).decode("ascii"),
        },
        "pq_cosign": {
            "alg": pq_alg,
            "key_id": pq_key_id,
            "pq_pub_sha256": pq_pub_sha256,
            "ak_binding_sha256": ak_binding_sha256,
            "transcript_sha256": sha256_bytes_hex(transcript),
            "sig_b64": base64.b64encode(pq_sig).decode("ascii"),
        },
    }


def verify_pq_attestation_envelope(
    envelope: Dict[str, Any],
    *,
    tpm_ak_pub_pem: Path,
    mldsa_pub_pem: Path,
    expected_nonce: Optional[bytes] = None,
    expected_pcr_digest: Optional[bytes] = None,
    expected_boot_id: Optional[str] = None,
    tpm_quote_verifier: Optional[Callable[[bytes, bytes, Path], bool]] = None,
    openssl_bin: str = "openssl",
) -> Dict[str, Any]:
    """Verify BOTH the classical TPM ECDSA quote AND the AK-bound ML-DSA-65 co-signature."""
    errors: List[str] = []
    tpm_ecdsa_ok = False
    pq_cosign_ok = False
    ak_binding_ok = False

    if not isinstance(envelope, dict) or envelope.get("schema") != SCHEMA_PQ_ATTESTATION:
        return {
            "ok": False,
            "errors": ["invalid_attestation_schema"],
            "tpm_ecdsa_ok": False,
            "pq_cosign_ok": False,
            "ak_binding_ok": False,
        }

    if envelope.get("trust_boundary") != TRUST_BOUNDARY_OS_AK_BOUND:
        errors.append(f"invalid_trust_boundary:{envelope.get('trust_boundary')}")
    if envelope.get("hardware_pq_claimed") is not False:
        errors.append("hardware_pq_claimed_must_be_false")

    try:
        tpm_quote_bytes = base64.b64decode(envelope["tpm_quote_b64"], validate=True)
        verifier_nonce = bytes.fromhex(envelope["verifier_nonce_hex"])
        pcr_digest = bytes.fromhex(envelope["pcr_digest_hex"])
        boot_id = str(envelope["boot_id"])
    except Exception as exc:
        return {
            "ok": False,
            "errors": [f"malformed_envelope_fields:{exc}"],
            "tpm_ecdsa_ok": False,
            "pq_cosign_ok": False,
            "ak_binding_ok": False,
        }

    if expected_nonce is not None and verifier_nonce != expected_nonce:
        errors.append("verifier_nonce_mismatch")
    if expected_pcr_digest is not None and pcr_digest != expected_pcr_digest:
        errors.append("pcr_digest_mismatch")
    if expected_boot_id is not None and boot_id != expected_boot_id:
        errors.append(f"boot_id_mismatch:{boot_id}!={expected_boot_id}")
    if envelope.get("tpm_quote_sha256") != sha256_bytes_hex(tpm_quote_bytes):
        errors.append("tpm_quote_sha256_mismatch")

    # 1. Verify TPM ECDSA quote signature
    tpm_block = envelope.get("tpm_ecdsa")
    if not isinstance(tpm_block, dict):
        errors.append("missing_tpm_ecdsa_block")
    else:
        try:
            tpm_sig = base64.b64decode(tpm_block.get("sig_b64", ""), validate=True)
        except Exception:
            tpm_sig = b""
            errors.append("invalid_tpm_ecdsa_sig_base64")
        if tpm_sig:
            verifier = tpm_quote_verifier or (
                lambda q, s, p: verify_tpm_ecdsa_quote_openssl(q, s, p, openssl_bin=openssl_bin)
            )
            tpm_ecdsa_ok = bool(verifier(tpm_quote_bytes, tpm_sig, Path(tpm_ak_pub_pem)))
            if not tpm_ecdsa_ok:
                errors.append("tpm_ecdsa_quote_verification_failed")

    # 2. Verify AK-to-ML-DSA binding & ML-DSA-65 co-signature
    pq_block = envelope.get("pq_cosign")
    if not isinstance(pq_block, dict):
        errors.append("missing_pq_cosign_block")
    else:
        expected_binding = compute_ak_binding_sha256(Path(tpm_ak_pub_pem), Path(mldsa_pub_pem))
        ak_binding_ok = pq_block.get("ak_binding_sha256") == expected_binding
        if not ak_binding_ok:
            errors.append("ak_mldsa_binding_mismatch")

        pq_alg = pq_block.get("alg")
        if pq_alg != DEFAULT_COSIGN_ALG:
            errors.append(f"unexpected_pq_cosign_alg:{pq_alg}")
        else:
            try:
                pq_sig = base64.b64decode(pq_block.get("sig_b64", ""), validate=True)
            except Exception:
                pq_sig = b""
                errors.append("invalid_pq_cosign_sig_base64")
            if pq_sig:
                transcript = build_cosign_transcript(
                    tpm_quote_bytes=tpm_quote_bytes,
                    verifier_nonce=verifier_nonce,
                    pcr_digest=pcr_digest,
                    boot_id=boot_id,
                )
                if pq_block.get("transcript_sha256") != sha256_bytes_hex(transcript):
                    errors.append("transcript_sha256_mismatch")
                pq_cosign_ok = verify_raw_openssl(
                    Path(mldsa_pub_pem),
                    transcript,
                    pq_sig,
                    expected_alg=DEFAULT_COSIGN_ALG,
                    openssl_bin=openssl_bin,
                )
                if not pq_cosign_ok:
                    errors.append("pq_cosign_verification_failed")

    ok = len(errors) == 0 and tpm_ecdsa_ok and pq_cosign_ok and ak_binding_ok
    return {
        "ok": ok,
        "errors": errors,
        "tpm_ecdsa_ok": tpm_ecdsa_ok,
        "pq_cosign_ok": pq_cosign_ok,
        "ak_binding_ok": ak_binding_ok,
        "trust_boundary": envelope.get("trust_boundary"),
        "hardware_pq_claimed": envelope.get("hardware_pq_claimed"),
    }


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="ARDA GEN18.x PQ Co-Signed TPM Attestation Envelope CLI")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_c = sub.add_parser("cosign", help="Create a PQ co-signed TPM attestation envelope")
    p_c.add_argument("--quote-file", required=True)
    p_c.add_argument("--quote-sig-file", required=True)
    p_c.add_argument("--nonce-hex", required=True)
    p_c.add_argument("--pcr-digest-hex", required=True)
    p_c.add_argument("--boot-id", required=True)
    p_c.add_argument("--tpm-ak-pub", required=True)
    p_c.add_argument("--mldsa-priv", required=True)
    p_c.add_argument("--mldsa-pub", required=True)
    p_c.add_argument("--out", required=True)

    p_v = sub.add_parser("verify", help="Verify a PQ co-signed TPM attestation envelope")
    p_v.add_argument("--envelope", required=True)
    p_v.add_argument("--tpm-ak-pub", required=True)
    p_v.add_argument("--mldsa-pub", required=True)
    p_v.add_argument("--nonce-hex", default=None)
    p_v.add_argument("--pcr-digest-hex", default=None)
    p_v.add_argument("--boot-id", default=None)

    args = ap.parse_args(argv)
    if args.cmd == "cosign":
        env = create_pq_attestation_envelope(
            tpm_quote_bytes=Path(args.quote_file).read_bytes(),
            tpm_quote_sig_bytes=Path(args.quote_sig_file).read_bytes(),
            verifier_nonce=bytes.fromhex(args.nonce_hex),
            pcr_digest=bytes.fromhex(args.pcr_digest_hex),
            boot_id=args.boot_id,
            tpm_ak_pub_pem=Path(args.tpm_ak_pub),
            mldsa_priv_pem=Path(args.mldsa_priv),
            mldsa_pub_pem=Path(args.mldsa_pub),
        )
        Path(args.out).write_text(json.dumps(env, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(json.dumps({"ok": True, "out": args.out, "trust_boundary": env["trust_boundary"]}))
        return 0

    env = json.loads(Path(args.envelope).read_text(encoding="utf-8"))
    res = verify_pq_attestation_envelope(
        env,
        tpm_ak_pub_pem=Path(args.tpm_ak_pub),
        mldsa_pub_pem=Path(args.mldsa_pub),
        expected_nonce=bytes.fromhex(args.nonce_hex) if args.nonce_hex else None,
        expected_pcr_digest=bytes.fromhex(args.pcr_digest_hex) if args.pcr_digest_hex else None,
        expected_boot_id=args.boot_id,
    )
    print(json.dumps(res, indent=2, sort_keys=True))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
