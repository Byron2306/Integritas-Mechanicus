#!/usr/bin/env python3
"""ARDA GEN18.x (#8 / §16) — Honest Signed Cryptographic Inventory Across the Hardware Chain.

Emits `arda.gen18.crypto-inventory.v1` covering every layer of the Lenovo Valinor hardware
and software trust chain with zero overclaiming:
  - Hardware/firmware/kernel ceilings (UEFI Secure Boot, shim/GRUB/MOK, AMD Pluton fTPM 2.0,
    Linux 6.12 PKCS#7/modules/IPE, Rekor public log, Tailscale/WireGuard) are explicitly
    classified as `classical` or `hash_based` with exact technical reasons.
  - User-space evidence, ringbuf checkpoints, witness quorum voting, AK-bound TPM co-signing,
    offline SLH-DSA root, SSH/TLS 1.3 transport, and `quantum_security.py` are classified
    with their exact hybrid/PQ algorithms and trust boundaries.

The inventory is hybrid-signed (Ed25519 + ML-DSA-65 or SLH-DSA-SHA2-192s) under domain
`arda.gen18.crypto-inventory.v1`.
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
    detect_openssl_pq_support,
    sign_hybrid_json,
    utc_now_iso,
    verify_hybrid_json,
)

SCHEMA_CRYPTO_INVENTORY = "arda.gen18.crypto-inventory.v1"
DOMAIN_CRYPTO_INVENTORY = "arda.gen18.crypto-inventory.v1"


def build_crypto_inventory(
    *,
    host: str = "lenovo-valinor",
    kernel_release: str = "6.12.111-valinor",
    bios_version: str = "SUCN16WW",
    generation: int = 18,
    openssl_bin: str = "openssl",
) -> Dict[str, Any]:
    """Build the §16 cryptographic inventory with live OpenSSL probe metadata."""
    probe = detect_openssl_pq_support(openssl_bin)
    layers: List[Dict[str, Any]] = [
        {
            "layer": "uefi_secure_boot",
            "posture": "classical",
            "pq_protected": False,
            "algorithms": ["RSA-2048", "RSA-3072", "SHA-256"],
            "reason": f"Lenovo BIOS {bios_version} UEFI Secure Boot firmware only supports RSA signatures; cannot be upgraded to PQ on current firmware.",
            "mitigation": "Measured boot PCR extends are hash-based (SHA-256); forged boot artifacts alter PCR values and fail appraisal.",
        },
        {
            "layer": "shim_grub_mok",
            "posture": "classical",
            "pq_protected": False,
            "algorithms": ["RSA-2048", "SHA-256"],
            "reason": "Enrolled MOK certificates and shim/GRUB verification are RSA-only.",
            "mitigation": "PCR 4/8/9/14 hash chains detect unauthorized boot-loader modifications.",
        },
        {
            "layer": "tpm_ftpm_hardware",
            "posture": "classical",
            "pq_protected": False,
            "algorithms": ["ECDSA-P256", "RSA-2048", "SHA-256", "SHA-384", "AES", "HMAC"],
            "reason": "AMD Pluton fTPM 2.0 (rev 1.38) exposes no post-quantum primitives; hardware quotes cannot be PQ-signed inside the TPM.",
            "mitigation": "PCR extends are SHA-256 hash-based; Gen 18.x adds an OS-protected AK-bound ML-DSA-65 co-signature envelope.",
        },
        {
            "layer": "kernel_6_12_pkcs7_modules_ipe",
            "posture": "classical",
            "pq_protected": False,
            "algorithms": ["RSA", "SHA-256", "PKCS#7"],
            "reason": f"Linux {kernel_release} PKCS#7, kernel module signing, IMA, and Wave 3 IPE are RSA-only. Upstream ML-DSA PKCS#7/module signing requires Linux 7.0+.",
            "mitigation": "Wave 3 IPE stays RSA MOK-signed in Gen 18; Linux 7.0+ kernel PQ is tracked as a separate post-Gen-18 programme.",
        },
        {
            "layer": "fs_verity_dm_verity",
            "posture": "hash_based",
            "pq_protected": True,
            "algorithms": ["SHA-256 Merkle Tree"],
            "reason": "Hash-based integrity trees retain ~128-bit collision/second-preimage resistance against quantum (Grover) adversaries.",
            "mitigation": "None required; hash-based.",
        },
        {
            "layer": "rekor_transparency_log",
            "posture": "classical_with_hash_proofs",
            "pq_protected": False,
            "algorithms": ["ECDSA-P256", "SHA-256 RFC 6962 Merkle Tree"],
            "reason": "Public Sigstore Rekor PQ instance is targeted for mid-2027; current checkpoint signatures are ECDSA while inclusion proofs are SHA-256 hash-based.",
            "mitigation": "Gen 18.x adds local hybrid Ed25519 + ML-DSA-65 / SLH-DSA-SHA2-192s STH checkpoints alongside Rekor anchors.",
        },
        {
            "layer": "tailscale_wireguard_mesh",
            "posture": "classical",
            "pq_protected": False,
            "algorithms": ["Curve25519", "ChaCha20-Poly1305", "BLAKE2s"],
            "reason": "Tailscale/WireGuard uses classical Curve25519 Noise_IKpsk2 without a standard PQ KEM; explicitly NOT claimed as PQ.",
            "mitigation": "Enforce hybrid PQ SSH (mlkem768x25519-sha256) and TLS 1.3 (X25519MLKEM768) inside the mesh.",
        },
        {
            "layer": "witness_quorum_voting",
            "posture": "hybrid_pq",
            "pq_protected": True,
            "algorithms": ["Ed25519", "SLH-DSA-SHA2-192s", "ML-DSA-65", "HSS-LMS"],
            "reason": "Remote witnesses + upgraded Acer witness require both classical Ed25519 and PQ signatures; 56-byte quorum_state_v1.bin carries detached hybrid PQ signature prior to BPF map publish.",
            "mitigation": "Hybrid both-required policy enforced.",
        },
        {
            "layer": "gen18_evidence_envelopes",
            "posture": "hybrid_pq",
            "pq_protected": True,
            "algorithms": ["Ed25519", "ML-DSA-65", "SLH-DSA-SHA2-192s"],
            "reason": "EAT/RATS exports, CUSTODIA receipts, FOEDUS permits, and portable proofs use detached JSON hybrid envelopes via OpenSSL 3.5.7 (not PKCS#7).",
            "mitigation": "Both classical and PQ signatures required.",
        },
        {
            "layer": "wave1_ringbuf_checkpoints",
            "posture": "hybrid_pq",
            "pq_protected": True,
            "algorithms": ["Ed25519", "ML-DSA-65", "SLH-DSA-SHA2-192s", "SHA-256 RFC 6962"],
            "reason": "Wave 1 audit ringbuf archive STH checkpoints are hybrid-signed over per-segment SHA-256 Merkle roots.",
            "mitigation": "Both classical and PQ signatures required.",
        },
        {
            "layer": "tpm_attestation_cosign_envelope",
            "posture": "hybrid_os_bound_pq",
            "pq_protected": True,
            "algorithms": ["TPM2-ECDSA-SHA256", "ML-DSA-65"],
            "trust_boundary": "os_protected_software_key_bound_to_tpm_ak",
            "reason": "Host co-signs (TPM quote || nonce || PCR digest || boot_id) with an OS-protected AK-bound ML-DSA-65 key; verifier requires both.",
            "mitigation": "Explicitly records hardware_pq_claimed=false.",
        },
        {
            "layer": "offline_trust_root",
            "posture": "pq_stateless_hash",
            "pq_protected": True,
            "algorithms": ["SLH-DSA-SHA2-192s"],
            "reason": "Offline stateless hash-based FIPS 205 root cross-certifies operational Ed25519/ML-DSA keys and signs generation promotions.",
            "mitigation": "Offline custody; refuses overwrite without explicit flag.",
        },
        {
            "layer": "ssh_host_witness_transport",
            "posture": "hybrid_pq",
            "pq_protected": True,
            "algorithms": ["mlkem768x25519-sha256", "sntrup761x25519-sha512"],
            "reason": "Staged OpenSSH 10.0p2 KEX policy for Lenovo <-> Acer <-> witnesses.",
            "mitigation": "Opt-in drop-in config staged for post-Wave-1 cut-in.",
        },
        {
            "layer": "tls13_verifier_https_transport",
            "posture": "hybrid_pq",
            "pq_protected": True,
            "algorithms": ["X25519MLKEM768", "TLSv1.3"],
            "reason": "Staged OpenSSL 3.5.7 / nginx TLS 1.3 hybrid KEM config for SERAPH :3443 and verifier HTTPS.",
            "mitigation": "Opt-in drop-in config + s_client probe script.",
        },
        {
            "layer": "arda_quantum_security_service",
            "posture": "real_pq_fail_closed",
            "pq_protected": True,
            "algorithms": ["ML-DSA-65", "ML-KEM-768"],
            "reason": "quantum_security.py upgraded to OpenSSL 3.5.7 native ML-DSA-65 and ML-KEM-768; fails closed with PQUnavailableError instead of silent SHA3/XOR simulation.",
            "mitigation": "Simulation mode quarantined behind explicit opt-in flag.",
        },
    ]

    summary = {
        "total_layers": len(layers),
        "pq_or_hash_protected": sum(1 for x in layers if x["pq_protected"]),
        "classical_ceiling_layers": [x["layer"] for x in layers if not x["pq_protected"]],
    }
    return {
        "schema": SCHEMA_CRYPTO_INVENTORY,
        "generated_utc": utc_now_iso(),
        "host": host,
        "kernel_release": kernel_release,
        "bios_version": bios_version,
        "generation": int(generation),
        "openssl_probe": probe,
        "summary": summary,
        "layers": layers,
    }


def sign_crypto_inventory(
    inventory: Dict[str, Any],
    *,
    classical_priv: Path,
    classical_key_id: str,
    pq_priv: Path,
    pq_key_id: str,
    pq_alg: str = DEFAULT_PQ_ALG,
    openssl_bin: str = "openssl",
) -> Dict[str, Any]:
    env = sign_hybrid_json(
        inventory,
        classical_priv=Path(classical_priv),
        classical_key_id=classical_key_id,
        pq_priv=Path(pq_priv),
        pq_key_id=pq_key_id,
        pq_alg=pq_alg,
        domain=DOMAIN_CRYPTO_INVENTORY,
        metadata={"host": inventory.get("host", ""), "generation": inventory.get("generation", 18)},
        openssl_bin=openssl_bin,
    )
    return {
        "schema": SCHEMA_CRYPTO_INVENTORY,
        "inventory": inventory,
        "pq_hybrid_signature": env,
    }


def verify_crypto_inventory(
    signed_doc: Dict[str, Any],
    *,
    classical_pub: Path,
    pq_pub: Path,
    allowed_pq_algs: Sequence[str] = ("ML-DSA-65", "SLH-DSA-SHA2-192s"),
    openssl_bin: str = "openssl",
) -> Dict[str, Any]:
    if not isinstance(signed_doc, dict) or signed_doc.get("schema") != SCHEMA_CRYPTO_INVENTORY:
        return {"ok": False, "errors": ["invalid_inventory_schema"], "classical_ok": False, "pq_ok": False}
    inv = signed_doc.get("inventory")
    env = signed_doc.get("pq_hybrid_signature")
    if not isinstance(inv, dict) or not isinstance(env, dict):
        return {"ok": False, "errors": ["missing_inventory_or_signature"], "classical_ok": False, "pq_ok": False}
    return verify_hybrid_json(
        env,
        inv,
        classical_pub=Path(classical_pub),
        pq_pub=Path(pq_pub),
        expected_domain=DOMAIN_CRYPTO_INVENTORY,
        allowed_pq_algs=allowed_pq_algs,
        openssl_bin=openssl_bin,
    )


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="ARDA GEN18.x §16 Signed Cryptographic Inventory CLI")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_g = sub.add_parser("generate", help="Generate (and optionally hybrid-sign) the §16 crypto inventory")
    p_g.add_argument("--out", required=True)
    p_g.add_argument("--classical-priv", default=None)
    p_g.add_argument("--classical-key-id", default="arda-inv-ed25519")
    p_g.add_argument("--pq-priv", default=None)
    p_g.add_argument("--pq-key-id", default="arda-inv-mldsa65")
    p_g.add_argument("--pq-alg", default=DEFAULT_PQ_ALG, choices=list(SUPPORTED_PQ_ALGS))

    p_v = sub.add_parser("verify", help="Verify a hybrid-signed §16 crypto inventory")
    p_v.add_argument("--in", dest="in_path", required=True)
    p_v.add_argument("--classical-pub", required=True)
    p_v.add_argument("--pq-pub", required=True)

    args = ap.parse_args(argv)
    if args.cmd == "generate":
        inv = build_crypto_inventory()
        if args.classical_priv and args.pq_priv:
            out_doc = sign_crypto_inventory(
                inv,
                classical_priv=Path(args.classical_priv),
                classical_key_id=args.classical_key_id,
                pq_priv=Path(args.pq_priv),
                pq_key_id=args.pq_key_id,
                pq_alg=args.pq_alg,
            )
        elif args.classical_priv or args.pq_priv:
            raise SystemExit("ERROR: both --classical-priv and --pq-priv are required for hybrid signing")
        else:
            out_doc = inv
        Path(args.out).write_text(json.dumps(out_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(json.dumps({"ok": True, "out": args.out, "signed": bool(args.classical_priv and args.pq_priv)}))
        return 0

    doc = json.loads(Path(args.in_path).read_text(encoding="utf-8"))
    res = verify_crypto_inventory(doc, classical_pub=Path(args.classical_pub), pq_pub=Path(args.pq_pub))
    print(json.dumps(res, indent=2, sort_keys=True))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
