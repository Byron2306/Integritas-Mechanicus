#!/usr/bin/env python3
"""Zero-ARDA-import clean-room verifier for arda.rats.eat.v1 and C2SP tlog-tiles directories.

STRICT CLEAN-ROOM INVARIANT: Imports ONLY Python 3 standard library modules.
Contains ZERO imports from arda*, foedus*, gen16, gen17, or gen18.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

TILE_WIDTH = 256
REQUIRED_EAT_CLAIMS = (
    "schema",
    "ueid",
    "hwmodel",
    "swname",
    "swversion",
    "measres",
    "bootseed",
    "boot_id",
    "active_generation",
    "iat",
    "exp",
    "submods",
)
REQUIRED_SUBMODS = ("tpm_pcr11", "quorum_state", "aeternitas_archive", "bpf_lsm_topology")


def _canonical_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _hash_leaf(data: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + data).digest()


def _hash_children(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _largest_pow2_lt(n: int) -> int:
    return 1 << ((n - 1).bit_length() - 1)


def _merkle_root(hashes: Sequence[bytes]) -> bytes:
    n = len(hashes)
    if n == 0:
        return hashlib.sha256(b"").digest()
    if n == 1:
        return hashes[0]
    k = _largest_pow2_lt(n)
    return _hash_children(_merkle_root(hashes[:k]), _merkle_root(hashes[k:]))


def _format_tile_index(index: int) -> str:
    parts: List[str] = []
    rem = index
    while True:
        parts.append(f"{rem % 1000:03d}")
        rem //= 1000
        if rem == 0:
            break
    parts.reverse()
    for i in range(len(parts) - 1):
        parts[i] = "x" + parts[i]
    return "/".join(parts)


def verify_eat_bundle(
    bundle: Dict[str, Any],
    *,
    now_epoch: int,
    expected_boot_id: Optional[str] = None,
    expected_generation: Optional[int] = None,
    max_vote_age_s: int = 300,
) -> Dict[str, Any]:
    """Independently verify an arda.rats.eat.v1 bundle (schema, digest, freshness, boot_id, generation)."""
    errors: List[str] = []
    if not isinstance(bundle, dict):
        return {"ok": False, "errors": ["bundle_not_dict"]}
    if bundle.get("schema") != "arda.rats.eat.v1":
        errors.append(f"invalid_bundle_schema:{bundle.get('schema')!r}")
    claims = bundle.get("claims")
    if not isinstance(claims, dict):
        return {"ok": False, "errors": errors + ["claims_missing_or_not_dict"]}

    # Verify canonical digest
    expected_sha = hashlib.sha256(_canonical_bytes(claims)).hexdigest()
    if bundle.get("claims_sha256") != expected_sha:
        errors.append("claims_sha256_mismatch")

    # Verify mandatory RFC 9711 EAT claims
    for key in REQUIRED_EAT_CLAIMS:
        if key not in claims or claims[key] in (None, ""):
            errors.append(f"missing_required_claim:{key}")

    if claims.get("measres") != "pass":
        errors.append(f"measres_not_pass:{claims.get('measres')!r}")

    iat = claims.get("iat")
    exp = claims.get("exp")
    if isinstance(iat, int) and isinstance(exp, int):
        if now_epoch < iat:
            errors.append(f"eat_not_yet_valid:{now_epoch}<{iat}")
        if now_epoch >= exp:
            errors.append(f"eat_expired:{now_epoch}>={exp}")
    else:
        errors.append("invalid_iat_or_exp")

    submods = claims.get("submods")
    if not isinstance(submods, dict):
        errors.append("submods_not_dict")
    else:
        for sm in REQUIRED_SUBMODS:
            if sm not in submods or not isinstance(submods[sm], dict):
                errors.append(f"missing_submod:{sm}")
        qs = submods.get("quorum_state") or {}
        if isinstance(qs, dict):
            if qs.get("quorum_ok") is not True:
                errors.append("quorum_not_ok")
            if len(qs.get("distinct_domains") or []) < 2:
                errors.append("insufficient_quorum_domains")
            age = qs.get("oldest_counted_vote_age_s")
            eff_max = min(max_vote_age_s, int(qs.get("max_vote_age_s", max_vote_age_s)))
            if not isinstance(age, int) or age < 0 or age > eff_max:
                errors.append(f"stale_quorum_vote:{age}>{eff_max}")
            if expected_boot_id and qs.get("boot_id") != expected_boot_id:
                errors.append(f"quorum_boot_id_mismatch:{qs.get('boot_id')}!={expected_boot_id}")
            if expected_generation is not None and qs.get("active_generation") != expected_generation:
                errors.append(f"quorum_generation_mismatch:{qs.get('active_generation')}!={expected_generation}")

    if expected_boot_id and claims.get("boot_id") != expected_boot_id:
        errors.append(f"boot_id_mismatch:{claims.get('boot_id')}!={expected_boot_id}")
    if expected_generation is not None and claims.get("active_generation") != expected_generation:
        errors.append(f"active_generation_mismatch:{claims.get('active_generation')}!={expected_generation}")

    return {"ok": len(errors) == 0, "errors": errors, "claims_sha256": expected_sha}


def verify_inclusion_proof(
    leaf_bytes: bytes,
    index: int,
    tree_size: int,
    proof: Sequence[bytes],
    root_hash: bytes,
) -> bool:
    """Pure RFC 6962 §2.1.3 Merkle inclusion proof verifier."""
    if index < 0 or index >= tree_size:
        return False
    fn = index
    sn = tree_size - 1
    r = _hash_leaf(leaf_bytes)
    for p in proof:
        if sn == 0:
            return False
        if (fn & 1) == 1 or fn == sn:
            r = _hash_children(p, r)
            while (fn & 1) == 0 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            r = _hash_children(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == root_hash


def verify_consistency_proof(
    old_size: int,
    new_size: int,
    old_root: bytes,
    new_root: bytes,
    proof: Sequence[bytes],
) -> bool:
    """Pure RFC 6962 §2.1.4 Merkle consistency proof verifier."""
    if old_size < 0 or new_size < old_size:
        return False
    if old_size == new_size:
        return len(proof) == 0 and old_root == new_root
    if old_size == 0:
        return len(proof) == 0
    if not proof:
        return False
    fn = old_size - 1
    sn = new_size - 1
    while (fn & 1) == 1:
        fn >>= 1
        sn >>= 1
    proof_list = list(proof)
    if (old_size & (old_size - 1)) == 0:
        fr = old_root
        sr = old_root
    else:
        fr = proof_list.pop(0)
        sr = fr
    for c in proof_list:
        if sn == 0:
            return False
        if (fn & 1) == 1 or fn == sn:
            fr = _hash_children(c, fr)
            sr = _hash_children(c, sr)
            while (fn & 1) == 0 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            sr = _hash_children(sr, c)
        fn >>= 1
        sn >>= 1
    return sn == 0 and fr == old_root and sr == new_root


def verify_tlog_tiles_dir(tiles_dir: Path) -> Dict[str, Any]:
    """Independently verify C2SP tlog-tiles directory: entries -> tile/0 hashes -> Merkle root == checkpoint."""
    errors: List[str] = []
    cp_path = tiles_dir / "checkpoint"
    if not cp_path.is_file():
        return {"ok": False, "errors": ["checkpoint_missing"]}
    lines = cp_path.read_text(encoding="utf-8").splitlines()
    if len(lines) < 3:
        return {"ok": False, "errors": ["checkpoint_malformed"]}
    origin = lines[0].strip()
    try:
        tree_size = int(lines[1].strip())
        expected_root = base64.b64decode(lines[2].strip(), validate=True)
    except Exception as exc:
        return {"ok": False, "errors": [f"checkpoint_parse_error:{exc}"]}
    if len(expected_root) != 32:
        return {"ok": False, "errors": ["checkpoint_root_not_32_bytes"]}

    tile_count = (tree_size + TILE_WIDTH - 1) // TILE_WIDTH
    all_hashes: List[bytes] = []
    for t_idx in range(tile_count):
        start = t_idx * TILE_WIDTH
        end = min(tree_size, start + TILE_WIDTH)
        width = end - start
        suffix = "" if width == TILE_WIDTH else f".p/{width}"
        idx_path = _format_tile_index(t_idx)

        h_path = tiles_dir / f"tile/0/{idx_path}{suffix}"
        e_path = tiles_dir / f"tile/entries/{idx_path}{suffix}"
        if not h_path.is_file():
            errors.append(f"missing_hash_tile:{h_path.name}")
            continue
        if not e_path.is_file():
            errors.append(f"missing_entry_tile:{e_path.name}")
            continue
        h_bytes = h_path.read_bytes()
        if len(h_bytes) != width * 32:
            errors.append(f"hash_tile_length_mismatch:{t_idx}")
            continue
        # Decode length-prefixed entry tile and cross-check every leaf hash against tile/0
        e_bytes = e_path.read_bytes()
        pos = 0
        for i in range(width):
            if pos + 4 > len(e_bytes):
                errors.append(f"entry_tile_truncated:{t_idx}:{i}")
                break
            rec_len = int.from_bytes(e_bytes[pos : pos + 4], "big")
            pos += 4
            if pos + rec_len > len(e_bytes):
                errors.append(f"entry_record_truncated:{t_idx}:{i}")
                break
            rec = e_bytes[pos : pos + rec_len]
            pos += rec_len
            tile_hash = h_bytes[i * 32 : (i + 1) * 32]
            computed = _hash_leaf(rec)
            if computed != tile_hash:
                errors.append(f"leaf_hash_mismatch:{t_idx}:{i}")
            all_hashes.append(tile_hash)
        if pos != len(e_bytes):
            errors.append(f"entry_tile_trailing_bytes:{t_idx}")

    computed_root = _merkle_root(all_hashes) if not errors else b""
    if not errors and computed_root != expected_root:
        errors.append("checkpoint_root_mismatch")

    return {
        "ok": len(errors) == 0,
        "origin": origin,
        "tree_size": tree_size,
        "root_hash_hex": computed_root.hex() if computed_root else "",
        "errors": errors,
    }


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Clean-room zero-ARDA-import verifier for EAT and C2SP tlog-tiles")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_eat = sub.add_parser("verify-eat")
    p_eat.add_argument("--eat", required=True)
    p_eat.add_argument("--now", type=int, required=True)
    p_eat.add_argument("--expected-boot-id", default=None)
    p_eat.add_argument("--expected-generation", type=int, default=None)
    p_eat.add_argument("--max-vote-age-s", type=int, default=300)

    p_tiles = sub.add_parser("verify-tiles")
    p_tiles.add_argument("--tiles-dir", required=True)

    args = ap.parse_args(argv)
    if args.cmd == "verify-eat":
        bundle = json.loads(Path(args.eat).read_text(encoding="utf-8"))
        res = verify_eat_bundle(
            bundle,
            now_epoch=args.now,
            expected_boot_id=args.expected_boot_id,
            expected_generation=args.expected_generation,
            max_vote_age_s=args.max_vote_age_s,
        )
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0 if res["ok"] else 1
    if args.cmd == "verify-tiles":
        res = verify_tlog_tiles_dir(Path(args.tiles_dir))
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0 if res["ok"] else 1
    return 2


if __name__ == "__main__":
    sys.exit(main())
