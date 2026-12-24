#!/usr/bin/env python3
"""ARDA GEN18.x (#3) — End-to-End PQ Quorum Votes (Acer Witness) & 56-Byte quorum_state_v1 Signing.

Provides:
1. Hybrid witness vote signing & verification (Ed25519 + ML-DSA-65 or SLH-DSA-SHA2-192s)
   to upgrade the Acer witness from Ed25519-only to end-to-end PQ hybrid quorum voting.
2. Detached hybrid signature wrapper over the exact 56-byte `quorum_state_v1.bin` payload
   (ABI `<5Q4I`, byte-identical to Gen 18 BPF LSM and PR #27's `publish --apply`) so the
   quorum state is cryptographically authenticated before publishing into `arda_quorum_state_map`.
"""

from __future__ import annotations

import argparse
import json
import struct
import sys
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from pq_hybrid_envelope import (
    DEFAULT_PQ_ALG,
    SUPPORTED_PQ_ALGS,
    sha256_bytes_hex,
    sign_hybrid_bytes,
    sign_hybrid_json,
    verify_hybrid_bytes,
    verify_hybrid_json,
)

SCHEMA_HYBRID_VOTE = "arda.gen18.witness-vote-pq.v1"
DOMAIN_ACER_WITNESS_VOTE = "arda.gen18.acer-witness-vote.v1"

SCHEMA_QUORUM_STATE_SIG = "arda.gen18.quorum-state-v1-pq-sig.v1"
DOMAIN_QUORUM_STATE_BIN = "arda.gen18.quorum-state-v1.bin"

QUORUM_STATE_STRUCT = struct.Struct("<5Q4I")
QUORUM_STATE_BYTES = 56
QUORUM_STATE_ABI_VERSION = 1


def decode_quorum_state_v1(raw: bytes) -> Dict[str, Any]:
    """Decode and validate the 56-byte Gen 18 quorum_state_v1 ABI (<5Q4I)."""
    if len(raw) != QUORUM_STATE_BYTES:
        raise ValueError(f"quorum_state_v1 must be {QUORUM_STATE_BYTES} bytes, got {len(raw)}")
    (
        updated_boottime_ns,
        expires_boottime_ns,
        active_generation,
        boot_id_hi,
        boot_id_lo,
        abi_version,
        quorum_ok,
        approvals_count,
        reserved,
    ) = QUORUM_STATE_STRUCT.unpack(raw)
    if abi_version != QUORUM_STATE_ABI_VERSION:
        raise ValueError(f"unexpected abi_version={abi_version} (expected {QUORUM_STATE_ABI_VERSION})")
    if quorum_ok not in (0, 1):
        raise ValueError(f"invalid quorum_ok={quorum_ok}")
    boot_uuid = uuid.UUID(int=(boot_id_hi << 64) | boot_id_lo)
    return {
        "updated_boottime_ns": updated_boottime_ns,
        "expires_boottime_ns": expires_boottime_ns,
        "active_generation": active_generation,
        "boot_id": str(boot_uuid),
        "abi_version": abi_version,
        "quorum_ok": bool(quorum_ok),
        "approvals_count": approvals_count,
        "reserved": reserved,
    }


def sign_witness_vote_hybrid(
    vote_claims: Dict[str, Any],
    *,
    classical_priv: Path,
    classical_key_id: str,
    pq_priv: Path,
    pq_key_id: str,
    pq_alg: str = DEFAULT_PQ_ALG,
    domain: str = DOMAIN_ACER_WITNESS_VOTE,
    openssl_bin: str = "openssl",
) -> Dict[str, Any]:
    """Sign a witness vote (e.g. Acer witness) with strict hybrid Ed25519 + ML-DSA/SLH-DSA."""
    required = ("witness_id", "witness_domain", "boot_id", "active_generation", "decision", "issued_at_epoch_s")
    for k in required:
        if k not in vote_claims:
            raise ValueError(f"vote_claims missing required field: {k}")
    envelope = sign_hybrid_json(
        vote_claims,
        classical_priv=Path(classical_priv),
        classical_key_id=classical_key_id,
        pq_priv=Path(pq_priv),
        pq_key_id=pq_key_id,
        pq_alg=pq_alg,
        domain=domain,
        metadata={"witness_id": str(vote_claims["witness_id"]), "witness_domain": str(vote_claims["witness_domain"])},
        openssl_bin=openssl_bin,
    )
    return {
        "schema": SCHEMA_HYBRID_VOTE,
        "vote": dict(vote_claims),
        "pq_hybrid_signature": envelope,
    }


def verify_witness_vote_hybrid(
    signed_vote: Dict[str, Any],
    *,
    classical_pub: Path,
    pq_pub: Path,
    expected_boot_id: Optional[str] = None,
    expected_generation: Optional[int] = None,
    expected_witness_domain: Optional[str] = None,
    now_epoch_s: Optional[int] = None,
    max_vote_age_s: int = 300,
    domain: str = DOMAIN_ACER_WITNESS_VOTE,
    allowed_pq_algs: Sequence[str] = ("ML-DSA-65", "SLH-DSA-SHA2-192s"),
    openssl_bin: str = "openssl",
) -> Dict[str, Any]:
    """Verify a hybrid witness vote (both classical & PQ signatures + freshness + binding)."""
    errors: List[str] = []
    if not isinstance(signed_vote, dict) or signed_vote.get("schema") != SCHEMA_HYBRID_VOTE:
        return {"ok": False, "errors": ["invalid_vote_schema"], "classical_ok": False, "pq_ok": False}
    vote = signed_vote.get("vote")
    env = signed_vote.get("pq_hybrid_signature")
    if not isinstance(vote, dict) or not isinstance(env, dict):
        return {"ok": False, "errors": ["missing_vote_or_signature"], "classical_ok": False, "pq_ok": False}

    sig_res = verify_hybrid_json(
        env,
        vote,
        classical_pub=Path(classical_pub),
        pq_pub=Path(pq_pub),
        expected_domain=domain,
        allowed_pq_algs=allowed_pq_algs,
        openssl_bin=openssl_bin,
    )
    if not sig_res["ok"]:
        errors.extend(sig_res["errors"])

    if expected_boot_id is not None and vote.get("boot_id") != expected_boot_id:
        errors.append(f"boot_id_mismatch:{vote.get('boot_id')}!={expected_boot_id}")
    if expected_generation is not None and vote.get("active_generation") != expected_generation:
        errors.append(f"generation_mismatch:{vote.get('active_generation')}!={expected_generation}")
    if expected_witness_domain is not None and vote.get("witness_domain") != expected_witness_domain:
        errors.append(f"witness_domain_mismatch:{vote.get('witness_domain')}!={expected_witness_domain}")
    if now_epoch_s is not None:
        iat = vote.get("issued_at_epoch_s")
        if not isinstance(iat, int):
            errors.append("invalid_issued_at_epoch_s")
        else:
            age = now_epoch_s - iat
            if age < 0 or age > max_vote_age_s:
                errors.append(f"vote_freshness_failed:age={age}s>max={max_vote_age_s}s")

    return {
        "ok": len(errors) == 0 and sig_res["ok"],
        "errors": errors,
        "classical_ok": sig_res["classical_ok"],
        "pq_ok": sig_res["pq_ok"],
        "decision": vote.get("decision"),
        "witness_domain": vote.get("witness_domain"),
    }


def sign_quorum_state_v1_payload(
    raw_state_bin: bytes,
    *,
    classical_priv: Path,
    classical_key_id: str,
    pq_priv: Path,
    pq_key_id: str,
    pq_alg: str = DEFAULT_PQ_ALG,
    openssl_bin: str = "openssl",
) -> Dict[str, Any]:
    """Produce a detached hybrid PQ signature wrapper over the 56-byte quorum_state_v1.bin payload."""
    decoded = decode_quorum_state_v1(raw_state_bin)
    envelope = sign_hybrid_bytes(
        raw_state_bin,
        classical_priv=Path(classical_priv),
        classical_key_id=classical_key_id,
        pq_priv=Path(pq_priv),
        pq_key_id=pq_key_id,
        pq_alg=pq_alg,
        domain=DOMAIN_QUORUM_STATE_BIN,
        metadata={
            "abi_version": decoded["abi_version"],
            "active_generation": decoded["active_generation"],
            "boot_id": decoded["boot_id"],
            "quorum_ok": decoded["quorum_ok"],
            "approvals_count": decoded["approvals_count"],
        },
        openssl_bin=openssl_bin,
    )
    return {
        "schema": SCHEMA_QUORUM_STATE_SIG,
        "payload_bytes": len(raw_state_bin),
        "payload_sha256": sha256_bytes_hex(raw_state_bin),
        "decoded_preview": decoded,
        "pq_hybrid_signature": envelope,
    }


def verify_quorum_state_v1_payload(
    sig_doc: Dict[str, Any],
    raw_state_bin: bytes,
    *,
    classical_pub: Path,
    pq_pub: Path,
    expected_boot_id: Optional[str] = None,
    expected_generation: Optional[int] = None,
    allowed_pq_algs: Sequence[str] = ("ML-DSA-65", "SLH-DSA-SHA2-192s"),
    openssl_bin: str = "openssl",
) -> Dict[str, Any]:
    """Verify the detached hybrid PQ signature over the 56-byte quorum_state_v1.bin before BPF publish."""
    errors: List[str] = []
    try:
        decoded = decode_quorum_state_v1(raw_state_bin)
    except Exception as exc:
        return {"ok": False, "errors": [f"invalid_quorum_state_bin:{exc}"], "classical_ok": False, "pq_ok": False}

    if not isinstance(sig_doc, dict) or sig_doc.get("schema") != SCHEMA_QUORUM_STATE_SIG:
        return {"ok": False, "errors": ["invalid_sig_doc_schema"], "classical_ok": False, "pq_ok": False}
    env = sig_doc.get("pq_hybrid_signature")
    if not isinstance(env, dict):
        return {"ok": False, "errors": ["missing_pq_hybrid_signature"], "classical_ok": False, "pq_ok": False}

    sig_res = verify_hybrid_bytes(
        env,
        raw_state_bin,
        classical_pub=Path(classical_pub),
        pq_pub=Path(pq_pub),
        expected_domain=DOMAIN_QUORUM_STATE_BIN,
        allowed_pq_algs=allowed_pq_algs,
        openssl_bin=openssl_bin,
    )
    if not sig_res["ok"]:
        errors.extend(sig_res["errors"])

    if sig_doc.get("payload_sha256") != sha256_bytes_hex(raw_state_bin):
        errors.append("wrapper_payload_sha256_mismatch")
    if expected_boot_id is not None and decoded["boot_id"] != expected_boot_id:
        errors.append(f"boot_id_mismatch:{decoded['boot_id']}!={expected_boot_id}")
    if expected_generation is not None and decoded["active_generation"] != expected_generation:
        errors.append(f"generation_mismatch:{decoded['active_generation']}!={expected_generation}")

    return {
        "ok": len(errors) == 0 and sig_res["ok"],
        "errors": errors,
        "classical_ok": sig_res["classical_ok"],
        "pq_ok": sig_res["pq_ok"],
        "decoded": decoded,
    }


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="ARDA GEN18.x PQ Quorum Votes & 56-Byte State Signer")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_sv = sub.add_parser("sign-vote", help="Hybrid-sign a witness vote JSON")
    p_sv.add_argument("--vote", required=True)
    p_sv.add_argument("--out", required=True)
    p_sv.add_argument("--classical-priv", required=True)
    p_sv.add_argument("--classical-key-id", default="acer-ed25519")
    p_sv.add_argument("--pq-priv", required=True)
    p_sv.add_argument("--pq-key-id", default="acer-mldsa65")
    p_sv.add_argument("--pq-alg", default=DEFAULT_PQ_ALG, choices=list(SUPPORTED_PQ_ALGS))

    p_vv = sub.add_parser("verify-vote", help="Verify a hybrid-signed witness vote JSON")
    p_vv.add_argument("--signed-vote", required=True)
    p_vv.add_argument("--classical-pub", required=True)
    p_vv.add_argument("--pq-pub", required=True)
    p_vv.add_argument("--boot-id", default=None)
    p_vv.add_argument("--generation", type=int, default=None)

    p_ss = sub.add_parser("sign-state-bin", help="Hybrid-sign a 56-byte quorum_state_v1.bin")
    p_ss.add_argument("--state-bin", required=True)
    p_ss.add_argument("--out", required=True)
    p_ss.add_argument("--classical-priv", required=True)
    p_ss.add_argument("--classical-key-id", default="quorum-ed25519")
    p_ss.add_argument("--pq-priv", required=True)
    p_ss.add_argument("--pq-key-id", default="quorum-mldsa65")
    p_ss.add_argument("--pq-alg", default=DEFAULT_PQ_ALG, choices=list(SUPPORTED_PQ_ALGS))

    p_vs = sub.add_parser("verify-state-bin", help="Verify detached hybrid sig over 56-byte quorum_state_v1.bin")
    p_vs.add_argument("--state-bin", required=True)
    p_vs.add_argument("--sig", required=True)
    p_vs.add_argument("--classical-pub", required=True)
    p_vs.add_argument("--pq-pub", required=True)
    p_vs.add_argument("--boot-id", default=None)
    p_vs.add_argument("--generation", type=int, default=None)

    args = ap.parse_args(argv)
    if args.cmd == "sign-vote":
        vote = json.loads(Path(args.vote).read_text(encoding="utf-8"))
        signed = sign_witness_vote_hybrid(
            vote,
            classical_priv=Path(args.classical_priv),
            classical_key_id=args.classical_key_id,
            pq_priv=Path(args.pq_priv),
            pq_key_id=args.pq_key_id,
            pq_alg=args.pq_alg,
        )
        Path(args.out).write_text(json.dumps(signed, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(json.dumps({"ok": True, "out": args.out}))
        return 0
    if args.cmd == "verify-vote":
        signed = json.loads(Path(args.signed_vote).read_text(encoding="utf-8"))
        res = verify_witness_vote_hybrid(
            signed,
            classical_pub=Path(args.classical_pub),
            pq_pub=Path(args.pq_pub),
            expected_boot_id=args.boot_id,
            expected_generation=args.generation,
        )
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0 if res["ok"] else 1
    if args.cmd == "sign-state-bin":
        raw = Path(args.state_bin).read_bytes()
        doc = sign_quorum_state_v1_payload(
            raw,
            classical_priv=Path(args.classical_priv),
            classical_key_id=args.classical_key_id,
            pq_priv=Path(args.pq_priv),
            pq_key_id=args.pq_key_id,
            pq_alg=args.pq_alg,
        )
        Path(args.out).write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(json.dumps({"ok": True, "out": args.out, "payload_sha256": doc["payload_sha256"]}))
        return 0
    if args.cmd == "verify-state-bin":
        raw = Path(args.state_bin).read_bytes()
        doc = json.loads(Path(args.sig).read_text(encoding="utf-8"))
        res = verify_quorum_state_v1_payload(
            doc,
            raw,
            classical_pub=Path(args.classical_pub),
            pq_pub=Path(args.pq_pub),
            expected_boot_id=args.boot_id,
            expected_generation=args.generation,
        )
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0 if res["ok"] else 1
    return 2


if __name__ == "__main__":
    sys.exit(main())
