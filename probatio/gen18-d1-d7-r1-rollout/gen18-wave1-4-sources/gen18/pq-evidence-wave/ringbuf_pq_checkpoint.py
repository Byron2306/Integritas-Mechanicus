#!/usr/bin/env python3
"""ARDA GEN18.x (#2) — PQ Signed Tree Head (STH) Checkpoints for Wave 1 Audit RingBuf Archive.

Computes a deterministic Signed Tree Head over an AETERNITAS Wave 1 audit ringbuf archive
directory (`segment-*.jsonl`), binding:
  - Per-segment SHA-256 digests, byte lengths, entry counts, and last entry/chain hash
  - RFC 6962-style Merkle tree root over the ordered segment commitments
  - `boot_id`, `active_generation`, and optional Rekor transparency log anchor reference
  - Strict hybrid Ed25519 + ML-DSA-65 / SLH-DSA-SHA2-192s signature (`arda.gen18.ringbuf-sth.v1`)

Fail-closed: rejects torn (non-newline-terminated) segment tails, corrupt JSONL lines,
empty archives (unless explicitly allowed), tampered segments, boot_id mismatch, or any
classical/PQ signature failure.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from pq_hybrid_envelope import (
    DEFAULT_PQ_ALG,
    SUPPORTED_PQ_ALGS,
    canonical_json_bytes,
    sha256_bytes_hex,
    sign_hybrid_json,
    utc_now_iso,
    verify_hybrid_json,
)

SCHEMA_RINGBUF_CHECKPOINT = "arda.gen18.ringbuf-pq-checkpoint.v1"
DOMAIN_RINGBUF_STH = "arda.gen18.ringbuf-sth.v1"


def _hash_leaf(data: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + data).digest()


def _hash_children(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _largest_pow2_lt(n: int) -> int:
    return 1 << ((n - 1).bit_length() - 1)


def merkle_root_hex(leaves: Sequence[bytes]) -> str:
    """Compute RFC 6962 Merkle Tree Hash over leaf payloads."""
    n = len(leaves)
    if n == 0:
        return hashlib.sha256(b"").hexdigest()
    hashes = [_hash_leaf(x) for x in leaves]

    def _rec(items: Sequence[bytes]) -> bytes:
        k_len = len(items)
        if k_len == 1:
            return items[0]
        split = _largest_pow2_lt(k_len)
        return _hash_children(_rec(items[:split]), _rec(items[split:]))

    return _rec(hashes).hex()


def scan_ringbuf_archive(archive_dir: Path, *, allow_empty: bool = False) -> Dict[str, Any]:
    """Deterministically scan all segment-*.jsonl files in an AETERNITAS ringbuf archive."""
    adir = Path(archive_dir)
    if not adir.is_dir():
        raise FileNotFoundError(f"archive_dir not found: {adir}")

    seg_files = sorted(adir.glob("segment-*.jsonl"))
    if not seg_files and not allow_empty:
        raise ValueError(f"no segment-*.jsonl files found in {adir}")

    segments: List[Dict[str, Any]] = []
    total_entries = 0
    last_chain_hash = ""
    leaf_payloads: List[bytes] = []

    for seg in seg_files:
        raw = seg.read_bytes()
        if raw and not raw.endswith(b"\n"):
            raise ValueError(f"torn_segment_tail:{seg.name}")
        lines = [ln for ln in raw.decode("utf-8").splitlines() if ln.strip()]
        seg_last_hash = ""
        for idx, ln in enumerate(lines):
            try:
                rec = json.loads(ln)
            except json.JSONDecodeError as exc:
                raise ValueError(f"corrupt_jsonl:{seg.name}:line={idx + 1}:{exc}") from exc
            if not isinstance(rec, dict):
                raise ValueError(f"non_object_jsonl:{seg.name}:line={idx + 1}")
            h = rec.get("entry_hash") or rec.get("chain_hash") or rec.get("sha256") or ""
            if isinstance(h, str) and h:
                seg_last_hash = h
                last_chain_hash = h

        seg_info = {
            "name": seg.name,
            "bytes": len(raw),
            "entries": len(lines),
            "sha256": sha256_bytes_hex(raw),
            "last_chain_hash": seg_last_hash,
        }
        segments.append(seg_info)
        total_entries += len(lines)
        leaf_payloads.append(canonical_json_bytes(seg_info))

    return {
        "segment_count": len(segments),
        "total_entries": total_entries,
        "last_chain_hash": last_chain_hash,
        "merkle_root_sha256": merkle_root_hex(leaf_payloads),
        "segments": segments,
    }


def create_ringbuf_pq_checkpoint(
    archive_dir: Path,
    *,
    boot_id: str,
    active_generation: int,
    classical_priv: Path,
    classical_key_id: str,
    pq_priv: Path,
    pq_key_id: str,
    pq_alg: str = DEFAULT_PQ_ALG,
    rekor_anchor_ref: Optional[str] = None,
    checkpoint_seq: int = 1,
    allow_empty: bool = False,
    openssl_bin: str = "openssl",
) -> Dict[str, Any]:
    """Build and hybrid-sign a Signed Tree Head over the Wave 1 ringbuf archive."""
    if not boot_id or not boot_id.strip():
        raise ValueError("boot_id must be non-empty")
    scan = scan_ringbuf_archive(Path(archive_dir), allow_empty=allow_empty)
    sth: Dict[str, Any] = {
        "schema": SCHEMA_RINGBUF_CHECKPOINT,
        "checkpoint_seq": int(checkpoint_seq),
        "boot_id": boot_id.strip(),
        "active_generation": int(active_generation),
        "timestamp_utc": utc_now_iso(),
        "segment_count": scan["segment_count"],
        "total_entries": scan["total_entries"],
        "last_chain_hash": scan["last_chain_hash"],
        "merkle_root_sha256": scan["merkle_root_sha256"],
        "segments": scan["segments"],
        "rekor_anchor_ref": rekor_anchor_ref or "",
    }
    envelope = sign_hybrid_json(
        sth,
        classical_priv=Path(classical_priv),
        classical_key_id=classical_key_id,
        pq_priv=Path(pq_priv),
        pq_key_id=pq_key_id,
        pq_alg=pq_alg,
        domain=DOMAIN_RINGBUF_STH,
        metadata={"boot_id": sth["boot_id"], "checkpoint_seq": sth["checkpoint_seq"]},
        openssl_bin=openssl_bin,
    )
    return {
        "schema": SCHEMA_RINGBUF_CHECKPOINT,
        "sth": sth,
        "pq_hybrid_signature": envelope,
    }


def verify_ringbuf_pq_checkpoint(
    checkpoint: Dict[str, Any],
    *,
    classical_pub: Path,
    pq_pub: Path,
    archive_dir: Optional[Path] = None,
    expected_boot_id: Optional[str] = None,
    expected_generation: Optional[int] = None,
    allowed_pq_algs: Sequence[str] = ("ML-DSA-65", "SLH-DSA-SHA2-192s"),
    openssl_bin: str = "openssl",
) -> Dict[str, Any]:
    """Verify a Wave 1 ringbuf PQ checkpoint's hybrid signature and (optionally) live archive match."""
    errors: List[str] = []
    if not isinstance(checkpoint, dict) or checkpoint.get("schema") != SCHEMA_RINGBUF_CHECKPOINT:
        return {"ok": False, "errors": ["invalid_checkpoint_schema"], "classical_ok": False, "pq_ok": False}
    sth = checkpoint.get("sth")
    env = checkpoint.get("pq_hybrid_signature")
    if not isinstance(sth, dict) or not isinstance(env, dict):
        return {"ok": False, "errors": ["missing_sth_or_signature"], "classical_ok": False, "pq_ok": False}

    sig_res = verify_hybrid_json(
        env,
        sth,
        classical_pub=Path(classical_pub),
        pq_pub=Path(pq_pub),
        expected_domain=DOMAIN_RINGBUF_STH,
        allowed_pq_algs=allowed_pq_algs,
        openssl_bin=openssl_bin,
    )
    if not sig_res["ok"]:
        errors.extend(sig_res["errors"])

    if expected_boot_id is not None and sth.get("boot_id") != expected_boot_id:
        errors.append(f"boot_id_mismatch:{sth.get('boot_id')}!={expected_boot_id}")
    if expected_generation is not None and sth.get("active_generation") != expected_generation:
        errors.append(f"generation_mismatch:{sth.get('active_generation')}!={expected_generation}")

    if archive_dir is not None:
        try:
            live = scan_ringbuf_archive(Path(archive_dir), allow_empty=(sth.get("segment_count") == 0))
            if live["merkle_root_sha256"] != sth.get("merkle_root_sha256"):
                errors.append("archive_merkle_root_mismatch")
            if live["total_entries"] != sth.get("total_entries"):
                errors.append("archive_total_entries_mismatch")
            if live["last_chain_hash"] != sth.get("last_chain_hash"):
                errors.append("archive_last_chain_hash_mismatch")
        except Exception as exc:
            errors.append(f"archive_scan_error:{exc}")

    return {
        "ok": len(errors) == 0 and sig_res["ok"],
        "errors": errors,
        "classical_ok": sig_res["classical_ok"],
        "pq_ok": sig_res["pq_ok"],
        "merkle_root_sha256": sth.get("merkle_root_sha256"),
    }


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="ARDA GEN18.x Wave 1 Audit RingBuf PQ Checkpoint CLI")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_s = sub.add_parser("sign-archive", help="Compute and hybrid-sign a ringbuf archive STH checkpoint")
    p_s.add_argument("--archive-dir", required=True)
    p_s.add_argument("--boot-id", required=True)
    p_s.add_argument("--generation", type=int, default=18)
    p_s.add_argument("--seq", type=int, default=1)
    p_s.add_argument("--rekor-anchor-ref", default="")
    p_s.add_argument("--classical-priv", required=True)
    p_s.add_argument("--classical-key-id", default="arda-ringbuf-ed25519")
    p_s.add_argument("--pq-priv", required=True)
    p_s.add_argument("--pq-key-id", default="arda-ringbuf-mldsa65")
    p_s.add_argument("--pq-alg", default=DEFAULT_PQ_ALG, choices=list(SUPPORTED_PQ_ALGS))
    p_s.add_argument("--out", required=True)

    p_v = sub.add_parser("verify-archive", help="Verify a ringbuf PQ checkpoint against keys and archive")
    p_v.add_argument("--checkpoint", required=True)
    p_v.add_argument("--archive-dir", default=None)
    p_v.add_argument("--boot-id", default=None)
    p_v.add_argument("--generation", type=int, default=None)
    p_v.add_argument("--classical-pub", required=True)
    p_v.add_argument("--pq-pub", required=True)

    args = ap.parse_args(argv)
    if args.cmd == "sign-archive":
        cp = create_ringbuf_pq_checkpoint(
            Path(args.archive_dir),
            boot_id=args.boot_id,
            active_generation=args.generation,
            classical_priv=Path(args.classical_priv),
            classical_key_id=args.classical_key_id,
            pq_priv=Path(args.pq_priv),
            pq_key_id=args.pq_key_id,
            pq_alg=args.pq_alg,
            rekor_anchor_ref=args.rekor_anchor_ref or None,
            checkpoint_seq=args.seq,
        )
        Path(args.out).write_text(json.dumps(cp, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(json.dumps({"ok": True, "out": args.out, "merkle_root_sha256": cp["sth"]["merkle_root_sha256"]}))
        return 0

    cp = json.loads(Path(args.checkpoint).read_text(encoding="utf-8"))
    res = verify_ringbuf_pq_checkpoint(
        cp,
        classical_pub=Path(args.classical_pub),
        pq_pub=Path(args.pq_pub),
        archive_dir=Path(args.archive_dir) if args.archive_dir else None,
        expected_boot_id=args.boot_id,
        expected_generation=args.generation,
    )
    print(json.dumps(res, indent=2, sort_keys=True))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
