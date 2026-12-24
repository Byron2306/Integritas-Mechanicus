#!/usr/bin/env python3
"""ARDA GEN18.x Shared Hybrid Post-Quantum Envelope Engine (OpenSSL 3.5.7).

Pure Python 3 stdlib + OpenSSL 3.5.7 `pkeyutl` via `subprocess.run` (list args, no shell=True).
Uses detached/JSON envelopes (`arda.pq.hybrid-envelope.v1`) rather than CMS/PKCS#7,
because OpenSSL 3.5.x rejects PQ algorithms in PKCS#7/CMS structures.

Security invariants (fail-closed):
- Every hybrid envelope requires BOTH a classical Ed25519 signature AND a PQ signature
  (ML-DSA-65 or SLH-DSA-SHA2-192s, FIPS 204 / FIPS 205).
- Domain separation is cryptographically bound: `domain.encode("utf-8") + b"\x00" + payload_bytes`.
- Key algorithm is verified from the PEM structure before signing and verifying so an Ed25519
  key can never be substituted into the PQ slot or vice versa.
- Verification fails if either signature is missing, tampered, wrong algorithm, wrong domain,
  wrong key, or payload SHA-256 mismatches.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

SCHEMA_HYBRID_ENVELOPE = "arda.pq.hybrid-envelope.v1"
POLICY_BOTH_REQUIRED = "hybrid-both-required"

CLASSICAL_ALG = "Ed25519"
SUPPORTED_PQ_ALGS: Tuple[str, ...] = (
    "ML-DSA-65",
    "SLH-DSA-SHA2-192s",
    "ML-DSA-44",
    "ML-DSA-87",
)
DEFAULT_PQ_ALG = "ML-DSA-65"

_ALG_TO_OPENSSL = {
    "Ed25519": "ED25519",
    "ED25519": "ED25519",
    "ML-DSA-44": "ML-DSA-44",
    "ML-DSA-65": "ML-DSA-65",
    "ML-DSA-87": "ML-DSA-87",
    "SLH-DSA-SHA2-192s": "SLH-DSA-SHA2-192s",
}

_CANONICAL_ALG = {
    "ED25519": "Ed25519",
    "Ed25519": "Ed25519",
    "ML-DSA-44": "ML-DSA-44",
    "ML-DSA-65": "ML-DSA-65",
    "ML-DSA-87": "ML-DSA-87",
    "SLH-DSA-SHA2-192s": "SLH-DSA-SHA2-192s",
}


class PQHybridError(RuntimeError):
    """Raised when an OpenSSL PQ hybrid operation fails."""


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def canonical_sha256_hex(obj: Any) -> str:
    return hashlib.sha256(canonical_json_bytes(obj)).hexdigest()


def sha256_bytes_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def domain_separated_input(domain: str, payload_bytes: bytes) -> bytes:
    if not domain or "\x00" in domain:
        raise ValueError("domain must be a non-empty string without NUL bytes")
    return domain.encode("utf-8") + b"\x00" + payload_bytes


def openssl_version(openssl_bin: str = "openssl") -> str:
    res = subprocess.run(
        [openssl_bin, "version"],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        raise PQHybridError(f"openssl version failed: {res.stderr.strip()}")
    return res.stdout.strip()


def detect_openssl_pq_support(openssl_bin: str = "openssl") -> Dict[str, Any]:
    """Probe the installed OpenSSL binary for native Ed25519, ML-DSA-65, SLH-DSA-SHA2-192s, ML-KEM-768."""
    try:
        ver = openssl_version(openssl_bin)
    except Exception as exc:
        return {"available": False, "version": "", "algorithms": {}, "error": str(exc)}

    res = subprocess.run(
        [openssl_bin, "list", "-signature-algorithms"],
        capture_output=True,
        text=True,
        check=False,
    )
    sig_out = res.stdout if res.returncode == 0 else ""
    kem_res = subprocess.run(
        [openssl_bin, "list", "-kem-algorithms"],
        capture_output=True,
        text=True,
        check=False,
    )
    kem_out = kem_res.stdout if kem_res.returncode == 0 else ""

    algs = {
        "Ed25519": "ED25519" in sig_out or "Ed25519" in sig_out,
        "ML-DSA-65": "ML-DSA-65" in sig_out,
        "SLH-DSA-SHA2-192s": "SLH-DSA-SHA2-192s" in sig_out,
        "ML-KEM-768": "ML-KEM-768" in kem_out,
    }
    return {
        "available": all(algs.values()),
        "version": ver,
        "algorithms": algs,
    }


def inspect_key_algorithm(key_pem: Path, *, is_public: bool, openssl_bin: str = "openssl") -> str:
    """Inspect a PEM key via openssl pkey -text -noout and return its canonical algorithm name."""
    cmd = [openssl_bin, "pkey", "-in", str(key_pem), "-text", "-noout"]
    if is_public:
        cmd.insert(2, "-pubin")
    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if res.returncode != 0:
        raise PQHybridError(f"failed to inspect PEM key {key_pem}: {res.stderr.strip()}")
    first_lines = "\n".join(res.stdout.splitlines()[:4])
    if "ED25519" in first_lines or "Ed25519" in first_lines:
        return "Ed25519"
    for pq_alg in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-192s"):
        if pq_alg in first_lines:
            return pq_alg
    if "ML-KEM-768" in first_lines:
        return "ML-KEM-768"
    return "UNKNOWN"


def keygen(
    algorithm: str,
    private_key_path: Path,
    public_key_path: Path,
    *,
    overwrite: bool = False,
    openssl_bin: str = "openssl",
) -> Dict[str, Any]:
    """Generate a PEM keypair (0600 private, 0644 public) via OpenSSL 3.5+."""
    if algorithm not in _ALG_TO_OPENSSL:
        raise ValueError(f"unsupported algorithm: {algorithm}")
    ossl_alg = _ALG_TO_OPENSSL[algorithm]
    priv = Path(private_key_path)
    pub = Path(public_key_path)
    if not overwrite and (priv.exists() or pub.exists()):
        raise FileExistsError(f"refusing to overwrite existing key file: {priv} / {pub}")
    priv.parent.mkdir(parents=True, exist_ok=True)
    pub.parent.mkdir(parents=True, exist_ok=True)

    res = subprocess.run(
        [openssl_bin, "genpkey", "-algorithm", ossl_alg, "-out", str(priv)],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        raise PQHybridError(f"openssl genpkey {ossl_alg} failed: {res.stderr.strip()}")
    os.chmod(priv, 0o600)

    res_pub = subprocess.run(
        [openssl_bin, "pkey", "-in", str(priv), "-pubout", "-out", str(pub)],
        capture_output=True,
        text=True,
        check=False,
    )
    if res_pub.returncode != 0:
        raise PQHybridError(f"openssl pkey -pubout failed: {res_pub.stderr.strip()}")
    os.chmod(pub, 0o644)

    pub_sha256 = sha256_bytes_hex(pub.read_bytes())
    return {
        "algorithm": _CANONICAL_ALG[algorithm],
        "private_key": str(priv),
        "public_key": str(pub),
        "public_key_sha256": pub_sha256,
    }


def sign_raw_openssl(
    private_key_pem: Path,
    payload_bytes: bytes,
    *,
    expected_alg: Optional[str] = None,
    openssl_bin: str = "openssl",
) -> bytes:
    """Sign raw bytes with Ed25519, ML-DSA-*, or SLH-DSA-* via openssl pkeyutl -rawin."""
    priv = Path(private_key_pem)
    actual_alg = inspect_key_algorithm(priv, is_public=False, openssl_bin=openssl_bin)
    if expected_alg is not None:
        canon = _CANONICAL_ALG.get(expected_alg, expected_alg)
        if actual_alg != canon:
            raise PQHybridError(f"key algorithm mismatch: expected {canon}, got {actual_alg}")
    with tempfile.TemporaryDirectory() as td:
        msg_p = Path(td) / "msg.bin"
        sig_p = Path(td) / "sig.bin"
        msg_p.write_bytes(payload_bytes)
        res = subprocess.run(
            [
                openssl_bin,
                "pkeyutl",
                "-sign",
                "-inkey",
                str(priv),
                "-rawin",
                "-in",
                str(msg_p),
                "-out",
                str(sig_p),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode != 0:
            raise PQHybridError(f"openssl pkeyutl -sign failed: {res.stderr.strip()}")
        return sig_p.read_bytes()


def verify_raw_openssl(
    public_key_pem: Path,
    payload_bytes: bytes,
    sig_bytes: bytes,
    *,
    expected_alg: Optional[str] = None,
    openssl_bin: str = "openssl",
) -> bool:
    """Verify raw signature via openssl pkeyutl -verify -pubin -rawin."""
    pub = Path(public_key_pem)
    if not pub.is_file() or not sig_bytes:
        return False
    try:
        actual_alg = inspect_key_algorithm(pub, is_public=True, openssl_bin=openssl_bin)
    except PQHybridError:
        return False
    if expected_alg is not None:
        canon = _CANONICAL_ALG.get(expected_alg, expected_alg)
        if actual_alg != canon:
            return False
    with tempfile.TemporaryDirectory() as td:
        msg_p = Path(td) / "msg.bin"
        sig_p = Path(td) / "sig.bin"
        msg_p.write_bytes(payload_bytes)
        sig_p.write_bytes(sig_bytes)
        res = subprocess.run(
            [
                openssl_bin,
                "pkeyutl",
                "-verify",
                "-pubin",
                "-inkey",
                str(pub),
                "-rawin",
                "-in",
                str(msg_p),
                "-sigfile",
                str(sig_p),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        return res.returncode == 0


def sign_hybrid_bytes(
    payload_bytes: bytes,
    *,
    classical_priv: Path,
    classical_key_id: str,
    pq_priv: Path,
    pq_key_id: str,
    pq_alg: str = DEFAULT_PQ_ALG,
    domain: str = "arda.pq.hybrid.v1",
    metadata: Optional[Dict[str, Any]] = None,
    openssl_bin: str = "openssl",
) -> Dict[str, Any]:
    """Create a strict hybrid (Ed25519 + ML-DSA/SLH-DSA) detached JSON signature envelope."""
    if pq_alg not in SUPPORTED_PQ_ALGS:
        raise ValueError(f"unsupported pq_alg {pq_alg!r}; allowed={SUPPORTED_PQ_ALGS}")
    signing_input = domain_separated_input(domain, payload_bytes)
    c_sig = sign_raw_openssl(
        Path(classical_priv),
        signing_input,
        expected_alg=CLASSICAL_ALG,
        openssl_bin=openssl_bin,
    )
    pq_sig = sign_raw_openssl(
        Path(pq_priv),
        signing_input,
        expected_alg=pq_alg,
        openssl_bin=openssl_bin,
    )
    env: Dict[str, Any] = {
        "schema": SCHEMA_HYBRID_ENVELOPE,
        "policy": POLICY_BOTH_REQUIRED,
        "domain": domain,
        "payload_sha256": sha256_bytes_hex(payload_bytes),
        "payload_bytes_len": len(payload_bytes),
        "created_utc": utc_now_iso(),
        "classical": {
            "alg": CLASSICAL_ALG,
            "key_id": str(classical_key_id),
            "sig_b64": base64.b64encode(c_sig).decode("ascii"),
        },
        "pq": {
            "alg": pq_alg,
            "key_id": str(pq_key_id),
            "sig_b64": base64.b64encode(pq_sig).decode("ascii"),
        },
    }
    if metadata:
        env["metadata"] = dict(metadata)
    return env


def sign_hybrid_json(
    obj: Any,
    *,
    classical_priv: Path,
    classical_key_id: str,
    pq_priv: Path,
    pq_key_id: str,
    pq_alg: str = DEFAULT_PQ_ALG,
    domain: str = "arda.pq.hybrid.v1",
    metadata: Optional[Dict[str, Any]] = None,
    openssl_bin: str = "openssl",
) -> Dict[str, Any]:
    return sign_hybrid_bytes(
        canonical_json_bytes(obj),
        classical_priv=classical_priv,
        classical_key_id=classical_key_id,
        pq_priv=pq_priv,
        pq_key_id=pq_key_id,
        pq_alg=pq_alg,
        domain=domain,
        metadata=metadata,
        openssl_bin=openssl_bin,
    )


def verify_hybrid_bytes(
    envelope: Dict[str, Any],
    payload_bytes: bytes,
    *,
    classical_pub: Path,
    pq_pub: Path,
    expected_domain: Optional[str] = None,
    allowed_pq_algs: Sequence[str] = ("ML-DSA-65", "SLH-DSA-SHA2-192s"),
    openssl_bin: str = "openssl",
) -> Dict[str, Any]:
    """Strictly verify a hybrid envelope: BOTH Ed25519 AND PQ signatures MUST pass."""
    errors: List[str] = []
    classical_ok = False
    pq_ok = False
    pq_alg: Optional[str] = None

    if not isinstance(envelope, dict):
        return {"ok": False, "errors": ["envelope_not_dict"], "classical_ok": False, "pq_ok": False, "pq_alg": None}

    if envelope.get("schema") != SCHEMA_HYBRID_ENVELOPE:
        errors.append(f"invalid_schema:{envelope.get('schema')}")
    if envelope.get("policy") != POLICY_BOTH_REQUIRED:
        errors.append(f"invalid_policy:{envelope.get('policy')}")

    domain = envelope.get("domain")
    if not isinstance(domain, str) or not domain:
        errors.append("missing_domain")
    elif expected_domain is not None and domain != expected_domain:
        errors.append(f"domain_mismatch:{domain}!={expected_domain}")

    actual_sha = sha256_bytes_hex(payload_bytes)
    if envelope.get("payload_sha256") != actual_sha:
        errors.append("payload_sha256_mismatch")
    if envelope.get("payload_bytes_len") != len(payload_bytes):
        errors.append("payload_bytes_len_mismatch")

    signing_input = domain_separated_input(domain, payload_bytes) if isinstance(domain, str) and domain else b""

    # 1. Verify classical Ed25519 signature
    c_block = envelope.get("classical")
    if not isinstance(c_block, dict):
        errors.append("missing_classical_signature")
    else:
        c_alg = c_block.get("alg")
        c_b64 = c_block.get("sig_b64")
        if c_alg != CLASSICAL_ALG:
            errors.append(f"invalid_classical_alg:{c_alg}")
        if not isinstance(c_b64, str) or not c_b64:
            errors.append("missing_classical_sig_b64")
        elif signing_input:
            try:
                c_sig = base64.b64decode(c_b64, validate=True)
            except Exception:
                errors.append("invalid_classical_sig_base64")
                c_sig = b""
            if c_sig:
                classical_ok = verify_raw_openssl(
                    Path(classical_pub),
                    signing_input,
                    c_sig,
                    expected_alg=CLASSICAL_ALG,
                    openssl_bin=openssl_bin,
                )
                if not classical_ok:
                    errors.append("classical_signature_verification_failed")

    # 2. Verify PQ signature
    p_block = envelope.get("pq")
    if not isinstance(p_block, dict):
        errors.append("missing_pq_signature")
    else:
        pq_alg = p_block.get("alg")
        p_b64 = p_block.get("sig_b64")
        if not isinstance(pq_alg, str) or pq_alg not in allowed_pq_algs:
            errors.append(f"disallowed_or_invalid_pq_alg:{pq_alg}")
        if not isinstance(p_b64, str) or not p_b64:
            errors.append("missing_pq_sig_b64")
        elif signing_input and isinstance(pq_alg, str) and pq_alg in allowed_pq_algs:
            try:
                p_sig = base64.b64decode(p_b64, validate=True)
            except Exception:
                errors.append("invalid_pq_sig_base64")
                p_sig = b""
            if p_sig:
                pq_ok = verify_raw_openssl(
                    Path(pq_pub),
                    signing_input,
                    p_sig,
                    expected_alg=pq_alg,
                    openssl_bin=openssl_bin,
                )
                if not pq_ok:
                    errors.append("pq_signature_verification_failed")

    ok = len(errors) == 0 and classical_ok and pq_ok
    return {
        "ok": ok,
        "errors": errors,
        "classical_ok": classical_ok,
        "pq_ok": pq_ok,
        "pq_alg": pq_alg,
        "payload_sha256": actual_sha,
    }


def verify_hybrid_json(
    envelope: Dict[str, Any],
    obj: Any,
    *,
    classical_pub: Path,
    pq_pub: Path,
    expected_domain: Optional[str] = None,
    allowed_pq_algs: Sequence[str] = ("ML-DSA-65", "SLH-DSA-SHA2-192s"),
    openssl_bin: str = "openssl",
) -> Dict[str, Any]:
    return verify_hybrid_bytes(
        envelope,
        canonical_json_bytes(obj),
        classical_pub=classical_pub,
        pq_pub=pq_pub,
        expected_domain=expected_domain,
        allowed_pq_algs=allowed_pq_algs,
        openssl_bin=openssl_bin,
    )


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="ARDA GEN18.x Hybrid PQ Envelope CLI (OpenSSL 3.5.7)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("probe", help="Probe OpenSSL PQ algorithm support")

    p_kg = sub.add_parser("keygen", help="Generate an Ed25519 / ML-DSA-65 / SLH-DSA-SHA2-192s keypair")
    p_kg.add_argument("--alg", required=True, choices=["Ed25519", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-192s"])
    p_kg.add_argument("--priv", required=True)
    p_kg.add_argument("--pub", required=True)
    p_kg.add_argument("--overwrite", action="store_true")

    p_sign = sub.add_parser("sign", help="Hybrid-sign a raw file into a detached JSON envelope")
    p_sign.add_argument("--in", dest="in_path", required=True)
    p_sign.add_argument("--out", required=True)
    p_sign.add_argument("--classical-priv", required=True)
    p_sign.add_argument("--classical-key-id", default="ed25519-op")
    p_sign.add_argument("--pq-priv", required=True)
    p_sign.add_argument("--pq-key-id", default="mldsa65-op")
    p_sign.add_argument("--pq-alg", default=DEFAULT_PQ_ALG, choices=list(SUPPORTED_PQ_ALGS))
    p_sign.add_argument("--domain", default="arda.pq.hybrid.v1")

    p_ver = sub.add_parser("verify", help="Verify a detached hybrid JSON envelope against a raw file")
    p_ver.add_argument("--in", dest="in_path", required=True)
    p_ver.add_argument("--envelope", required=True)
    p_ver.add_argument("--classical-pub", required=True)
    p_ver.add_argument("--pq-pub", required=True)
    p_ver.add_argument("--domain", default=None)

    args = ap.parse_args(argv)
    if args.cmd == "probe":
        info = detect_openssl_pq_support()
        print(json.dumps(info, indent=2, sort_keys=True))
        return 0 if info.get("available") else 1
    if args.cmd == "keygen":
        res = keygen(args.alg, Path(args.priv), Path(args.pub), overwrite=args.overwrite)
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0
    if args.cmd == "sign":
        payload = Path(args.in_path).read_bytes()
        env = sign_hybrid_bytes(
            payload,
            classical_priv=Path(args.classical_priv),
            classical_key_id=args.classical_key_id,
            pq_priv=Path(args.pq_priv),
            pq_key_id=args.pq_key_id,
            pq_alg=args.pq_alg,
            domain=args.domain,
        )
        Path(args.out).write_text(json.dumps(env, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(json.dumps({"ok": True, "out": args.out, "payload_sha256": env["payload_sha256"]}))
        return 0
    if args.cmd == "verify":
        payload = Path(args.in_path).read_bytes()
        env = json.loads(Path(args.envelope).read_text(encoding="utf-8"))
        res = verify_hybrid_bytes(
            env,
            payload,
            classical_pub=Path(args.classical_pub),
            pq_pub=Path(args.pq_pub),
            expected_domain=args.domain,
        )
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0 if res["ok"] else 1
    return 2


if __name__ == "__main__":
    sys.exit(main())
