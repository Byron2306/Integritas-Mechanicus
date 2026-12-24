#!/usr/bin/env python3
"""ARDA GEN18 Wave 4 (P7) — IETF RATS / RFC 9711 EAT Attestation Exporter.

Pure Python 3 stdlib. Offline-safe: converts an ARDA qualification/soak snapshot into a canonical
RFC 9711 Entity Attestation Token (EAT) JSON claims bundle (arda.rats.eat.v1) with explicit
freshness, boot_id, and active_generation binding, deterministic canonical SHA-256 commitment,
and optional offline Ed25519 signature envelope.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional

SCHEMA_RATS_EAT = "arda.rats.eat.v1"
EAT_PROFILE_URN = "urn:arda:foedus:gen18:rats-eat-v1"


def canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def canonical_sha256_hex(obj: Any) -> str:
    return hashlib.sha256(canonical_json_bytes(obj)).hexdigest()


def build_rats_eat_claims(
    snapshot: Dict[str, Any],
    *,
    iat: int,
    ttl_seconds: int = 3600,
    ueid: Optional[str] = None,
    hwmodel: str = "lenovo-ryzen5-150-rtx3050",
    swname: str = "ARDA-FOEDUS-GEN18",
    swversion: str = "18.4.0",
) -> Dict[str, Any]:
    """Convert an ARDA operational/soak snapshot into canonical RFC 9711 EAT claims (arda.rats.eat.v1)."""
    boot_id = str(snapshot.get("boot_id", "")).strip()
    active_generation = int(snapshot.get("active_generation", 0))
    quorum = snapshot.get("quorum_state") or {}
    archive = snapshot.get("aeternitas_archive") or {}
    bpf_topo = snapshot.get("bpf_lsm_topology") or {}
    tpm = snapshot.get("tpm_pcr11") or {}

    derived_ueid = ueid or ("02" + hashlib.sha256(f"{hwmodel}:{boot_id}".encode("utf-8")).hexdigest()[:32])
    bootseed = hashlib.sha256(boot_id.encode("utf-8")).hexdigest() if boot_id else ""
    overall_pass = bool(snapshot.get("overall_pass", True)) and bool(quorum.get("quorum_ok", False))

    claims: Dict[str, Any] = {
        "schema": SCHEMA_RATS_EAT,
        "eat_profile": EAT_PROFILE_URN,
        "ueid": derived_ueid,
        "hwmodel": hwmodel,
        "swname": swname,
        "swversion": swversion,
        "measres": "pass" if overall_pass else "fail",
        "bootseed": bootseed,
        "boot_id": boot_id,
        "active_generation": active_generation,
        "iat": int(iat),
        "exp": int(iat) + int(ttl_seconds),
        "submods": {
            "tpm_pcr11": {
                "pcr11_sha256": str(tpm.get("pcr11_sha256", "")),
                "kernel_release": str(tpm.get("kernel_release", "6.12.111-valinor")),
            },
            "quorum_state": {
                "quorum_ok": bool(quorum.get("quorum_ok", False)),
                "distinct_domains": sorted(str(d) for d in (quorum.get("distinct_domains") or [])),
                "approvals_count": len(quorum.get("distinct_domains") or []),
                "boot_id": str(quorum.get("boot_id", boot_id)),
                "active_generation": int(quorum.get("active_generation", active_generation)),
                "max_vote_age_s": int(quorum.get("max_vote_age_s", 300)),
                "oldest_counted_vote_age_s": int(quorum.get("oldest_counted_vote_age_s", 0)),
            },
            "aeternitas_archive": {
                "segments": int(archive.get("segments", 0)),
                "sealed_segments": int(archive.get("sealed_segments", 0)),
                "total_entries": int(archive.get("total_entries", 0)),
                "last_entry_sha256": str(archive.get("last_entry_sha256", "")),
            },
            "bpf_lsm_topology": {
                "hooks": int(bpf_topo.get("hooks", 6)),
                "maps": int(bpf_topo.get("maps", 21)),
                "protected_inodes_resident": int(bpf_topo.get("protected_inodes_resident", 0)),
                "protected_inodes_max": int(bpf_topo.get("protected_inodes_max", 256)),
            },
        },
    }
    bundle: Dict[str, Any] = {
        "schema": SCHEMA_RATS_EAT,
        "claims": claims,
        "claims_sha256": canonical_sha256_hex(claims),
    }
    return bundle


def sign_eat_bundle_ed25519_openssl(bundle: Dict[str, Any], private_key_pem: Path, key_id: str) -> Dict[str, Any]:
    """Optional offline Ed25519 signature using openssl pkeyutl (for test/offline keys only)."""
    payload = canonical_json_bytes(bundle["claims"])
    with tempfile.TemporaryDirectory() as td:
        msg_p = Path(td) / "msg.bin"
        sig_p = Path(td) / "sig.bin"
        msg_p.write_bytes(payload)
        subprocess.run(
            ["openssl", "pkeyutl", "-sign", "-inkey", str(private_key_pem), "-rawin", "-in", str(msg_p), "-out", str(sig_p)],
            check=True,
            capture_output=True,
        )
        sig_b64 = base64.b64encode(sig_p.read_bytes()).decode("ascii")
    out = dict(bundle)
    out["signature"] = {"alg": "Ed25519", "key_id": key_id, "sig_b64": sig_b64}
    return out



def sign_eat_bundle_hybrid_openssl(
    bundle: Dict[str, Any],
    *,
    classical_private_key_pem: Path,
    classical_key_id: str,
    pq_private_key_pem: Path,
    pq_key_id: str,
    pq_alg: str = "ML-DSA-65",
    openssl_bin: str = "openssl",
) -> Dict[str, Any]:
    """Attach a strict hybrid (Ed25519 + ML-DSA-65/SLH-DSA-SHA2-192s) signature envelope."""
    domain = "arda.gen18.rats-eat.v1"
    payload = canonical_json_bytes(bundle["claims"])
    signing_input = domain.encode("utf-8") + b"\x00" + payload
    with tempfile.TemporaryDirectory() as td:
        msg_p = Path(td) / "msg.bin"
        c_sig_p = Path(td) / "c.sig"
        pq_sig_p = Path(td) / "pq.sig"
        msg_p.write_bytes(signing_input)
        subprocess.run(
            [openssl_bin, "pkeyutl", "-sign", "-inkey", str(classical_private_key_pem), "-rawin", "-in", str(msg_p), "-out", str(c_sig_p)],
            check=True,
            capture_output=True,
        )
        subprocess.run(
            [openssl_bin, "pkeyutl", "-sign", "-inkey", str(pq_private_key_pem), "-rawin", "-in", str(msg_p), "-out", str(pq_sig_p)],
            check=True,
            capture_output=True,
        )
        c_b64 = base64.b64encode(c_sig_p.read_bytes()).decode("ascii")
        pq_b64 = base64.b64encode(pq_sig_p.read_bytes()).decode("ascii")
    out = dict(bundle)
    out["pq_hybrid_signature"] = {
        "schema": "arda.pq.hybrid-envelope.v1",
        "policy": "hybrid-both-required",
        "domain": domain,
        "payload_sha256": hashlib.sha256(payload).hexdigest(),
        "payload_bytes_len": len(payload),
        "classical": {"alg": "Ed25519", "key_id": classical_key_id, "sig_b64": c_b64},
        "pq": {"alg": pq_alg, "key_id": pq_key_id, "sig_b64": pq_b64},
    }
    return out


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="ARDA GEN18 Wave 4 RATS/RFC 9711 EAT exporter")
    ap.add_argument("--snapshot", required=True, help="Input ARDA snapshot JSON")
    ap.add_argument("--out", required=True, help="Output arda.rats.eat.v1 JSON path")
    ap.add_argument("--iat", type=int, required=True, help="Issued-at UNIX epoch seconds")
    ap.add_argument("--ttl", type=int, default=3600, help="Token TTL in seconds")
    ap.add_argument("--classical-key", default=None, help="Optional Ed25519 private key PEM for hybrid PQ signing")
    ap.add_argument("--pq-key", default=None, help="Optional ML-DSA-65/SLH-DSA-SHA2-192s private key PEM for hybrid PQ signing")
    ap.add_argument("--pq-alg", default="ML-DSA-65", help="PQ signature algorithm (default: ML-DSA-65)")
    ap.add_argument("--key-id", default="arda-eat-op", help="Signer key ID prefix")
    args = ap.parse_args(argv)
    snap = json.loads(Path(args.snapshot).read_text(encoding="utf-8"))
    bundle = build_rats_eat_claims(snap, iat=args.iat, ttl_seconds=args.ttl)
    if args.pq_key or args.classical_key:
        if not (args.pq_key and args.classical_key):
            raise SystemExit("ERROR: hybrid signing requires both --classical-key and --pq-key")
        bundle = sign_eat_bundle_hybrid_openssl(
            bundle,
            classical_private_key_pem=Path(args.classical_key),
            classical_key_id=f"{args.key_id}-ed25519",
            pq_private_key_pem=Path(args.pq_key),
            pq_key_id=f"{args.key_id}-{args.pq_alg.lower()}",
            pq_alg=args.pq_alg,
        )
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(bundle, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"ok": True, "out": str(out_path), "claims_sha256": bundle["claims_sha256"]}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
