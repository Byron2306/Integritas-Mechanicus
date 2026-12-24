#!/usr/bin/env python3
"""ARDA GEN18.x (#1) — Hybrid PQ Signing & Verification Adapters for Gen 18 Evidence Paths.

Wraps the 4 user-space Gen 18 evidence artifacts with strict hybrid Ed25519 + ML-DSA-65 /
SLH-DSA-SHA2-192s envelopes (both required), using distinct cryptographic domain separators:
  1. IETF RATS / RFC 9711 EAT bundles      (domain: arda.gen18.rats-eat.v1)
  2. CUSTODIA credential custody receipts  (domain: arda.gen18.custodia-receipt.v1)
  3. FOEDUS deployment envelopes / permits (domain: arda.gen18.foedus-permit.v1)
  4. Portable proof bundles                (domain: arda.gen18.portable-proof.v1)

Existing classical Ed25519 paths remain intact when hybrid PQ keys are omitted;
whenever hybrid mode is invoked, BOTH signatures are strictly required to verify.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from pq_hybrid_envelope import (
    DEFAULT_PQ_ALG,
    SUPPORTED_PQ_ALGS,
    sign_hybrid_json,
    verify_hybrid_json,
)

DOMAIN_RATS_EAT = "arda.gen18.rats-eat.v1"
DOMAIN_CUSTODIA_RECEIPT = "arda.gen18.custodia-receipt.v1"
DOMAIN_FOEDUS_PERMIT = "arda.gen18.foedus-permit.v1"
DOMAIN_PORTABLE_PROOF = "arda.gen18.portable-proof.v1"

EVIDENCE_DOMAINS = {
    "rats-eat": DOMAIN_RATS_EAT,
    "custodia-receipt": DOMAIN_CUSTODIA_RECEIPT,
    "foedus-permit": DOMAIN_FOEDUS_PERMIT,
    "portable-proof": DOMAIN_PORTABLE_PROOF,
}


def _strip_pq_envelope(doc: Dict[str, Any]) -> Dict[str, Any]:
    """Return a copy of the document without the attached pq_hybrid_signature field."""
    return {k: v for k, v in doc.items() if k != "pq_hybrid_signature"}


def _sign_evidence(
    doc: Dict[str, Any],
    *,
    payload_obj: Any,
    domain: str,
    classical_priv: Path,
    classical_key_id: str,
    pq_priv: Path,
    pq_key_id: str,
    pq_alg: str = DEFAULT_PQ_ALG,
    metadata: Optional[Dict[str, Any]] = None,
    openssl_bin: str = "openssl",
) -> Dict[str, Any]:
    env = sign_hybrid_json(
        payload_obj,
        classical_priv=classical_priv,
        classical_key_id=classical_key_id,
        pq_priv=pq_priv,
        pq_key_id=pq_key_id,
        pq_alg=pq_alg,
        domain=domain,
        metadata=metadata,
        openssl_bin=openssl_bin,
    )
    out = dict(doc)
    out["pq_hybrid_signature"] = env
    return out


def _verify_evidence(
    doc: Dict[str, Any],
    *,
    payload_obj: Any,
    domain: str,
    classical_pub: Path,
    pq_pub: Path,
    allowed_pq_algs: Sequence[str] = ("ML-DSA-65", "SLH-DSA-SHA2-192s"),
    openssl_bin: str = "openssl",
) -> Dict[str, Any]:
    env = doc.get("pq_hybrid_signature")
    if not isinstance(env, dict):
        return {
            "ok": False,
            "errors": ["missing_pq_hybrid_signature"],
            "classical_ok": False,
            "pq_ok": False,
            "domain": domain,
        }
    res = verify_hybrid_json(
        env,
        payload_obj,
        classical_pub=classical_pub,
        pq_pub=pq_pub,
        expected_domain=domain,
        allowed_pq_algs=allowed_pq_algs,
        openssl_bin=openssl_bin,
    )
    res["domain"] = domain
    return res


def sign_rats_eat_hybrid(
    eat_bundle: Dict[str, Any],
    *,
    classical_priv: Path,
    classical_key_id: str,
    pq_priv: Path,
    pq_key_id: str,
    pq_alg: str = DEFAULT_PQ_ALG,
    openssl_bin: str = "openssl",
) -> Dict[str, Any]:
    """Hybrid-sign the canonical `claims` object of an `arda.rats.eat.v1` bundle."""
    if "claims" not in eat_bundle or not isinstance(eat_bundle["claims"], dict):
        raise ValueError("eat_bundle missing dict 'claims'")
    return _sign_evidence(
        eat_bundle,
        payload_obj=eat_bundle["claims"],
        domain=DOMAIN_RATS_EAT,
        classical_priv=classical_priv,
        classical_key_id=classical_key_id,
        pq_priv=pq_priv,
        pq_key_id=pq_key_id,
        pq_alg=pq_alg,
        metadata={"artifact_type": "rats-eat", "schema": eat_bundle.get("schema", "")},
        openssl_bin=openssl_bin,
    )


def verify_rats_eat_hybrid(
    eat_bundle: Dict[str, Any],
    *,
    classical_pub: Path,
    pq_pub: Path,
    allowed_pq_algs: Sequence[str] = ("ML-DSA-65", "SLH-DSA-SHA2-192s"),
    openssl_bin: str = "openssl",
) -> Dict[str, Any]:
    if not isinstance(eat_bundle.get("claims"), dict):
        return {"ok": False, "errors": ["missing_claims"], "classical_ok": False, "pq_ok": False, "domain": DOMAIN_RATS_EAT}
    return _verify_evidence(
        eat_bundle,
        payload_obj=eat_bundle["claims"],
        domain=DOMAIN_RATS_EAT,
        classical_pub=classical_pub,
        pq_pub=pq_pub,
        allowed_pq_algs=allowed_pq_algs,
        openssl_bin=openssl_bin,
    )


def sign_custodia_receipt_hybrid(
    receipt: Dict[str, Any],
    *,
    classical_priv: Path,
    classical_key_id: str,
    pq_priv: Path,
    pq_key_id: str,
    pq_alg: str = DEFAULT_PQ_ALG,
    openssl_bin: str = "openssl",
) -> Dict[str, Any]:
    """Hybrid-sign a CUSTODIA credential custody receipt."""
    return _sign_evidence(
        receipt,
        payload_obj=_strip_pq_envelope(receipt),
        domain=DOMAIN_CUSTODIA_RECEIPT,
        classical_priv=classical_priv,
        classical_key_id=classical_key_id,
        pq_priv=pq_priv,
        pq_key_id=pq_key_id,
        pq_alg=pq_alg,
        metadata={"artifact_type": "custodia-receipt"},
        openssl_bin=openssl_bin,
    )


def verify_custodia_receipt_hybrid(
    receipt: Dict[str, Any],
    *,
    classical_pub: Path,
    pq_pub: Path,
    allowed_pq_algs: Sequence[str] = ("ML-DSA-65", "SLH-DSA-SHA2-192s"),
    openssl_bin: str = "openssl",
) -> Dict[str, Any]:
    return _verify_evidence(
        receipt,
        payload_obj=_strip_pq_envelope(receipt),
        domain=DOMAIN_CUSTODIA_RECEIPT,
        classical_pub=classical_pub,
        pq_pub=pq_pub,
        allowed_pq_algs=allowed_pq_algs,
        openssl_bin=openssl_bin,
    )


def sign_foedus_permit_hybrid(
    permit: Dict[str, Any],
    *,
    classical_priv: Path,
    classical_key_id: str,
    pq_priv: Path,
    pq_key_id: str,
    pq_alg: str = DEFAULT_PQ_ALG,
    openssl_bin: str = "openssl",
) -> Dict[str, Any]:
    """Hybrid-sign a FOEDUS deployment envelope or execution permit."""
    return _sign_evidence(
        permit,
        payload_obj=_strip_pq_envelope(permit),
        domain=DOMAIN_FOEDUS_PERMIT,
        classical_priv=classical_priv,
        classical_key_id=classical_key_id,
        pq_priv=pq_priv,
        pq_key_id=pq_key_id,
        pq_alg=pq_alg,
        metadata={"artifact_type": "foedus-permit"},
        openssl_bin=openssl_bin,
    )


def verify_foedus_permit_hybrid(
    permit: Dict[str, Any],
    *,
    classical_pub: Path,
    pq_pub: Path,
    allowed_pq_algs: Sequence[str] = ("ML-DSA-65", "SLH-DSA-SHA2-192s"),
    openssl_bin: str = "openssl",
) -> Dict[str, Any]:
    return _verify_evidence(
        permit,
        payload_obj=_strip_pq_envelope(permit),
        domain=DOMAIN_FOEDUS_PERMIT,
        classical_pub=classical_pub,
        pq_pub=pq_pub,
        allowed_pq_algs=allowed_pq_algs,
        openssl_bin=openssl_bin,
    )


def sign_portable_proof_hybrid(
    proof_bundle: Dict[str, Any],
    *,
    classical_priv: Path,
    classical_key_id: str,
    pq_priv: Path,
    pq_key_id: str,
    pq_alg: str = DEFAULT_PQ_ALG,
    openssl_bin: str = "openssl",
) -> Dict[str, Any]:
    """Hybrid-sign a Gen 18 portable proof manifest / bundle."""
    return _sign_evidence(
        proof_bundle,
        payload_obj=_strip_pq_envelope(proof_bundle),
        domain=DOMAIN_PORTABLE_PROOF,
        classical_priv=classical_priv,
        classical_key_id=classical_key_id,
        pq_priv=pq_priv,
        pq_key_id=pq_key_id,
        pq_alg=pq_alg,
        metadata={"artifact_type": "portable-proof"},
        openssl_bin=openssl_bin,
    )


def verify_portable_proof_hybrid(
    proof_bundle: Dict[str, Any],
    *,
    classical_pub: Path,
    pq_pub: Path,
    allowed_pq_algs: Sequence[str] = ("ML-DSA-65", "SLH-DSA-SHA2-192s"),
    openssl_bin: str = "openssl",
) -> Dict[str, Any]:
    return _verify_evidence(
        proof_bundle,
        payload_obj=_strip_pq_envelope(proof_bundle),
        domain=DOMAIN_PORTABLE_PROOF,
        classical_pub=classical_pub,
        pq_pub=pq_pub,
        allowed_pq_algs=allowed_pq_algs,
        openssl_bin=openssl_bin,
    )


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="ARDA GEN18.x Hybrid PQ Evidence Signer/Verifier")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_s = sub.add_parser("sign", help="Hybrid-sign a Gen 18 evidence JSON file")
    p_s.add_argument("--kind", required=True, choices=list(EVIDENCE_DOMAINS.keys()))
    p_s.add_argument("--in", dest="in_path", required=True)
    p_s.add_argument("--out", required=True)
    p_s.add_argument("--classical-priv", required=True)
    p_s.add_argument("--classical-key-id", default="arda-ed25519")
    p_s.add_argument("--pq-priv", required=True)
    p_s.add_argument("--pq-key-id", default="arda-mldsa65")
    p_s.add_argument("--pq-alg", default=DEFAULT_PQ_ALG, choices=list(SUPPORTED_PQ_ALGS))

    p_v = sub.add_parser("verify", help="Verify a hybrid-signed Gen 18 evidence JSON file")
    p_v.add_argument("--kind", required=True, choices=list(EVIDENCE_DOMAINS.keys()))
    p_v.add_argument("--in", dest="in_path", required=True)
    p_v.add_argument("--classical-pub", required=True)
    p_v.add_argument("--pq-pub", required=True)

    args = ap.parse_args(argv)
    doc = json.loads(Path(args.in_path).read_text(encoding="utf-8"))

    sign_fns = {
        "rats-eat": sign_rats_eat_hybrid,
        "custodia-receipt": sign_custodia_receipt_hybrid,
        "foedus-permit": sign_foedus_permit_hybrid,
        "portable-proof": sign_portable_proof_hybrid,
    }
    ver_fns = {
        "rats-eat": verify_rats_eat_hybrid,
        "custodia-receipt": verify_custodia_receipt_hybrid,
        "foedus-permit": verify_foedus_permit_hybrid,
        "portable-proof": verify_portable_proof_hybrid,
    }

    if args.cmd == "sign":
        signed = sign_fns[args.kind](
            doc,
            classical_priv=Path(args.classical_priv),
            classical_key_id=args.classical_key_id,
            pq_priv=Path(args.pq_priv),
            pq_key_id=args.pq_key_id,
            pq_alg=args.pq_alg,
        )
        Path(args.out).write_text(json.dumps(signed, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(json.dumps({"ok": True, "kind": args.kind, "out": args.out}))
        return 0

    res = ver_fns[args.kind](
        doc,
        classical_pub=Path(args.classical_pub),
        pq_pub=Path(args.pq_pub),
    )
    print(json.dumps(res, indent=2, sort_keys=True))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
