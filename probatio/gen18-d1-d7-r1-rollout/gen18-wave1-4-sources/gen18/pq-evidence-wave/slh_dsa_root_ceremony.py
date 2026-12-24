#!/usr/bin/env python3
"""ARDA GEN18.x (#5) — Long-Lived Offline SLH-DSA-SHA2-192s Root Ceremony Tool.

Strictly offline CLI for managing a stateless, hash-based FIPS 205 `SLH-DSA-SHA2-192s`
root trust anchor that:
  1. Initializes the offline root keypair (refuses to overwrite existing root keys unless
     `--force-overwrite-root` is explicitly passed).
  2. Cross-certifies operational Ed25519 or ML-DSA-65 public keys (`arda.gen18.slh-dsa-cross-cert.v1`).
  3. Signs generation promotion records (`arda.gen18.generation-promotion.v1`, e.g. Gen 17 -> Gen 18).
  4. Verifies cross-certificates and generation promotion records against the root public key PEM.

Why SLH-DSA-SHA2-192s for the offline root:
  - Stateless (no catastrophic state-reuse risk like stateful XMSS/LMS on offline backups)
  - Hash-only security assumption (SHA-256, independent of lattice assumptions in ML-DSA)
  - Signature size (~16 KB) and signing speed are negligible for infrequent offline ceremonies.
"""

from __future__ import annotations

import argparse
import base64
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from pq_hybrid_envelope import (
    canonical_json_bytes,
    domain_separated_input,
    inspect_key_algorithm,
    keygen,
    sha256_bytes_hex,
    sign_raw_openssl,
    utc_now_iso,
    verify_raw_openssl,
)

ROOT_ALG = "SLH-DSA-SHA2-192s"
SCHEMA_CROSS_CERT = "arda.gen18.slh-dsa-cross-cert.v1"
DOMAIN_CROSS_CERT = "arda.gen18.root.cross-cert.v1"

SCHEMA_GEN_PROMOTION = "arda.gen18.generation-promotion.v1"
DOMAIN_GEN_PROMOTION = "arda.gen18.root.generation-promotion.v1"


def init_offline_root(
    root_priv: Path,
    root_pub: Path,
    *,
    force_overwrite_root: bool = False,
    openssl_bin: str = "openssl",
) -> Dict[str, Any]:
    """Generate a long-lived offline SLH-DSA-SHA2-192s root keypair (refuses overwrite by default)."""
    priv = Path(root_priv)
    pub = Path(root_pub)
    if not force_overwrite_root and (priv.exists() or pub.exists()):
        raise FileExistsError(
            f"refusing to overwrite existing SLH-DSA root key ({priv} / {pub}); "
            "pass force_overwrite_root=True / --force-overwrite-root to override"
        )
    res = keygen(ROOT_ALG, priv, pub, overwrite=force_overwrite_root, openssl_bin=openssl_bin)
    res["offline_root_policy"] = "stateless-hash-based-fips205"
    return res


def cross_certify_operational_key(
    *,
    root_priv: Path,
    root_pub: Path,
    root_key_id: str,
    subject_pub: Path,
    subject_key_id: str,
    purpose: str,
    valid_from_utc: str,
    valid_until_utc: str,
    host_binding: str = "lenovo-valinor",
    openssl_bin: str = "openssl",
) -> Dict[str, Any]:
    """Sign a cross-certificate binding an operational Ed25519 or ML-DSA public key to the offline root."""
    subj_path = Path(subject_pub)
    subj_alg = inspect_key_algorithm(subj_path, is_public=True, openssl_bin=openssl_bin)
    if subj_alg == "UNKNOWN":
        raise ValueError(f"unsupported or unreadable subject public key: {subj_path}")

    cert_body: Dict[str, Any] = {
        "schema": SCHEMA_CROSS_CERT,
        "issuer_key_id": root_key_id,
        "issuer_alg": ROOT_ALG,
        "issuer_pub_sha256": sha256_bytes_hex(Path(root_pub).read_bytes()),
        "subject_key_id": subject_key_id,
        "subject_alg": subj_alg,
        "subject_pub_sha256": sha256_bytes_hex(subj_path.read_bytes()),
        "subject_pub_pem": subj_path.read_text(encoding="utf-8"),
        "purpose": purpose,
        "host_binding": host_binding,
        "valid_from_utc": valid_from_utc,
        "valid_until_utc": valid_until_utc,
        "issued_utc": utc_now_iso(),
    }
    signing_input = domain_separated_input(DOMAIN_CROSS_CERT, canonical_json_bytes(cert_body))
    sig = sign_raw_openssl(Path(root_priv), signing_input, expected_alg=ROOT_ALG, openssl_bin=openssl_bin)
    return {
        "schema": SCHEMA_CROSS_CERT,
        "cert": cert_body,
        "root_signature": {
            "alg": ROOT_ALG,
            "key_id": root_key_id,
            "domain": DOMAIN_CROSS_CERT,
            "sig_b64": base64.b64encode(sig).decode("ascii"),
        },
    }


def verify_cross_cert(
    cert_doc: Dict[str, Any],
    *,
    root_pub: Path,
    expected_subject_pub: Optional[Path] = None,
    openssl_bin: str = "openssl",
) -> Dict[str, Any]:
    """Verify an SLH-DSA-SHA2-192s operational key cross-certificate."""
    errors: List[str] = []
    if not isinstance(cert_doc, dict) or cert_doc.get("schema") != SCHEMA_CROSS_CERT:
        return {"ok": False, "errors": ["invalid_cross_cert_schema"]}
    cert = cert_doc.get("cert")
    sig_block = cert_doc.get("root_signature")
    if not isinstance(cert, dict) or not isinstance(sig_block, dict):
        return {"ok": False, "errors": ["missing_cert_or_signature"]}

    if sig_block.get("alg") != ROOT_ALG:
        errors.append(f"invalid_root_alg:{sig_block.get('alg')}")
    if sig_block.get("domain") != DOMAIN_CROSS_CERT:
        errors.append(f"invalid_domain:{sig_block.get('domain')}")

    root_sha = sha256_bytes_hex(Path(root_pub).read_bytes())
    if cert.get("issuer_pub_sha256") != root_sha:
        errors.append("issuer_pub_sha256_mismatch")

    if expected_subject_pub is not None:
        subj_sha = sha256_bytes_hex(Path(expected_subject_pub).read_bytes())
        if cert.get("subject_pub_sha256") != subj_sha:
            errors.append("subject_pub_sha256_mismatch")

    sig_ok = False
    try:
        sig_bytes = base64.b64decode(sig_block.get("sig_b64", ""), validate=True)
    except Exception:
        sig_bytes = b""
        errors.append("invalid_sig_base64")
    if sig_bytes:
        signing_input = domain_separated_input(DOMAIN_CROSS_CERT, canonical_json_bytes(cert))
        sig_ok = verify_raw_openssl(
            Path(root_pub),
            signing_input,
            sig_bytes,
            expected_alg=ROOT_ALG,
            openssl_bin=openssl_bin,
        )
        if not sig_ok:
            errors.append("slh_dsa_root_signature_failed")

    return {
        "ok": len(errors) == 0 and sig_ok,
        "errors": errors,
        "subject_key_id": cert.get("subject_key_id"),
        "subject_alg": cert.get("subject_alg"),
    }


def sign_generation_promotion(
    *,
    root_priv: Path,
    root_pub: Path,
    root_key_id: str,
    from_generation: int,
    to_generation: int,
    boot_id: str,
    qualification_seal_sha256: str,
    soak_hours: float,
    notes: str = "",
    openssl_bin: str = "openssl",
) -> Dict[str, Any]:
    """Sign a formal ARDA generation promotion record with the offline SLH-DSA-SHA2-192s root."""
    record: Dict[str, Any] = {
        "schema": SCHEMA_GEN_PROMOTION,
        "issuer_key_id": root_key_id,
        "issuer_alg": ROOT_ALG,
        "issuer_pub_sha256": sha256_bytes_hex(Path(root_pub).read_bytes()),
        "from_generation": int(from_generation),
        "to_generation": int(to_generation),
        "boot_id": boot_id.strip(),
        "qualification_seal_sha256": qualification_seal_sha256.strip(),
        "soak_hours": float(soak_hours),
        "promoted_utc": utc_now_iso(),
        "notes": notes,
    }
    signing_input = domain_separated_input(DOMAIN_GEN_PROMOTION, canonical_json_bytes(record))
    sig = sign_raw_openssl(Path(root_priv), signing_input, expected_alg=ROOT_ALG, openssl_bin=openssl_bin)
    return {
        "schema": SCHEMA_GEN_PROMOTION,
        "promotion": record,
        "root_signature": {
            "alg": ROOT_ALG,
            "key_id": root_key_id,
            "domain": DOMAIN_GEN_PROMOTION,
            "sig_b64": base64.b64encode(sig).decode("ascii"),
        },
    }


def verify_generation_promotion(
    promo_doc: Dict[str, Any],
    *,
    root_pub: Path,
    expected_to_generation: Optional[int] = None,
    openssl_bin: str = "openssl",
) -> Dict[str, Any]:
    """Verify an offline SLH-DSA-SHA2-192s signed generation promotion record."""
    errors: List[str] = []
    if not isinstance(promo_doc, dict) or promo_doc.get("schema") != SCHEMA_GEN_PROMOTION:
        return {"ok": False, "errors": ["invalid_promotion_schema"]}
    rec = promo_doc.get("promotion")
    sig_block = promo_doc.get("root_signature")
    if not isinstance(rec, dict) or not isinstance(sig_block, dict):
        return {"ok": False, "errors": ["missing_promotion_or_signature"]}

    if sig_block.get("alg") != ROOT_ALG:
        errors.append(f"invalid_root_alg:{sig_block.get('alg')}")
    if sig_block.get("domain") != DOMAIN_GEN_PROMOTION:
        errors.append(f"invalid_domain:{sig_block.get('domain')}")
    if rec.get("issuer_pub_sha256") != sha256_bytes_hex(Path(root_pub).read_bytes()):
        errors.append("issuer_pub_sha256_mismatch")
    if expected_to_generation is not None and rec.get("to_generation") != expected_to_generation:
        errors.append(f"to_generation_mismatch:{rec.get('to_generation')}!={expected_to_generation}")

    sig_ok = False
    try:
        sig_bytes = base64.b64decode(sig_block.get("sig_b64", ""), validate=True)
    except Exception:
        sig_bytes = b""
        errors.append("invalid_sig_base64")
    if sig_bytes:
        signing_input = domain_separated_input(DOMAIN_GEN_PROMOTION, canonical_json_bytes(rec))
        sig_ok = verify_raw_openssl(
            Path(root_pub),
            signing_input,
            sig_bytes,
            expected_alg=ROOT_ALG,
            openssl_bin=openssl_bin,
        )
        if not sig_ok:
            errors.append("slh_dsa_root_signature_failed")

    return {
        "ok": len(errors) == 0 and sig_ok,
        "errors": errors,
        "from_generation": rec.get("from_generation"),
        "to_generation": rec.get("to_generation"),
    }


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="ARDA GEN18.x Offline SLH-DSA-SHA2-192s Root Ceremony CLI")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init-root", help="Generate offline SLH-DSA-SHA2-192s root keypair")
    p_init.add_argument("--root-priv", required=True)
    p_init.add_argument("--root-pub", required=True)
    p_init.add_argument("--force-overwrite-root", action="store_true")

    p_cc = sub.add_parser("cross-certify", help="Cross-certify an operational public key")
    p_cc.add_argument("--root-priv", required=True)
    p_cc.add_argument("--root-pub", required=True)
    p_cc.add_argument("--root-key-id", default="arda-offline-root-slhdsa192s")
    p_cc.add_argument("--subject-pub", required=True)
    p_cc.add_argument("--subject-key-id", required=True)
    p_cc.add_argument("--purpose", required=True)
    p_cc.add_argument("--valid-from", required=True)
    p_cc.add_argument("--valid-until", required=True)
    p_cc.add_argument("--out", required=True)

    p_vc = sub.add_parser("verify-cert", help="Verify an operational key cross-certificate")
    p_vc.add_argument("--cert", required=True)
    p_vc.add_argument("--root-pub", required=True)
    p_vc.add_argument("--subject-pub", default=None)

    p_sp = sub.add_parser("sign-promotion", help="Sign a generation promotion record")
    p_sp.add_argument("--root-priv", required=True)
    p_sp.add_argument("--root-pub", required=True)
    p_sp.add_argument("--root-key-id", default="arda-offline-root-slhdsa192s")
    p_sp.add_argument("--from-gen", type=int, required=True)
    p_sp.add_argument("--to-gen", type=int, required=True)
    p_sp.add_argument("--boot-id", required=True)
    p_sp.add_argument("--seal-sha256", required=True)
    p_sp.add_argument("--soak-hours", type=float, default=72.0)
    p_sp.add_argument("--notes", default="")
    p_sp.add_argument("--out", required=True)

    p_vp = sub.add_parser("verify-promotion", help="Verify a generation promotion record")
    p_vp.add_argument("--promotion", required=True)
    p_vp.add_argument("--root-pub", required=True)
    p_vp.add_argument("--to-gen", type=int, default=None)

    args = ap.parse_args(argv)
    if args.cmd == "init-root":
        res = init_offline_root(Path(args.root_priv), Path(args.root_pub), force_overwrite_root=args.force_overwrite_root)
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0
    if args.cmd == "cross-certify":
        doc = cross_certify_operational_key(
            root_priv=Path(args.root_priv),
            root_pub=Path(args.root_pub),
            root_key_id=args.root_key_id,
            subject_pub=Path(args.subject_pub),
            subject_key_id=args.subject_key_id,
            purpose=args.purpose,
            valid_from_utc=args.valid_from,
            valid_until_utc=args.valid_until,
        )
        Path(args.out).write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(json.dumps({"ok": True, "out": args.out}))
        return 0
    if args.cmd == "verify-cert":
        doc = json.loads(Path(args.cert).read_text(encoding="utf-8"))
        res = verify_cross_cert(
            doc,
            root_pub=Path(args.root_pub),
            expected_subject_pub=Path(args.subject_pub) if args.subject_pub else None,
        )
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0 if res["ok"] else 1
    if args.cmd == "sign-promotion":
        doc = sign_generation_promotion(
            root_priv=Path(args.root_priv),
            root_pub=Path(args.root_pub),
            root_key_id=args.root_key_id,
            from_generation=args.from_gen,
            to_generation=args.to_gen,
            boot_id=args.boot_id,
            qualification_seal_sha256=args.seal_sha256,
            soak_hours=args.soak_hours,
            notes=args.notes,
        )
        Path(args.out).write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(json.dumps({"ok": True, "out": args.out}))
        return 0
    if args.cmd == "verify-promotion":
        doc = json.loads(Path(args.promotion).read_text(encoding="utf-8"))
        res = verify_generation_promotion(
            doc,
            root_pub=Path(args.root_pub),
            expected_to_generation=args.to_gen,
        )
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0 if res["ok"] else 1
    return 2


if __name__ == "__main__":
    sys.exit(main())
