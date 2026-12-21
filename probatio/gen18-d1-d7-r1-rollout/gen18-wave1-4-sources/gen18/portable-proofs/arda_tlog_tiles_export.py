#!/usr/bin/env python3
"""ARDA GEN18 Wave 4 (P7) — C2SP tlog-tiles Static Merkle Tile & Checkpoint Exporter.

Pure Python 3 stdlib. Offline-safe: consumes sealed AETERNITAS EvidenceArchive segments
(segment-NNNNNN.jsonl + segment-NNNNNN.seal.json), computes an RFC 6962 / C2SP tlog-tiles
SHA-256 Merkle tree (0x00 leaf prefix, 0x01 node prefix), writes static tile/<L>/<N>[.p/<W>],
tile/entries/<N>[.p/<W>], and C2SP checkpoint note, and generates inclusion & consistency proofs.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

TILE_WIDTH = 256
TILE_HEIGHT = 8  # 2**8 == 256
DEFAULT_ORIGIN = "arda.byron.local/foedus/archive"
SEG_RE = re.compile(r"^segment-(\d{6})\.jsonl$")


def hash_leaf(data: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + data).digest()


def hash_children(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _largest_power_of_two_less_than(n: int) -> int:
    return 1 << ((n - 1).bit_length() - 1)


def merkle_root_from_hashes(hashes: Sequence[bytes]) -> bytes:
    n = len(hashes)
    if n == 0:
        return hashlib.sha256(b"").digest()
    if n == 1:
        return hashes[0]
    k = _largest_power_of_two_less_than(n)
    return hash_children(merkle_root_from_hashes(hashes[:k]), merkle_root_from_hashes(hashes[k:]))


def merkle_root(leaves: Sequence[bytes]) -> bytes:
    return merkle_root_from_hashes([hash_leaf(leaf) for leaf in leaves])


def generate_inclusion_proof(leaves: Sequence[bytes], index: int) -> List[bytes]:
    """RFC 6962 §2.1.3 audit path for leaf at `index` in `leaves`."""
    n = len(leaves)
    if index < 0 or index >= n:
        raise ValueError(f"index_out_of_range:{index}/{n}")
    hashes = [hash_leaf(x) for x in leaves]

    def _path(m: int, lo: int, hi: int) -> List[bytes]:
        size = hi - lo
        if size <= 1:
            return []
        k = _largest_power_of_two_less_than(size)
        if m < k:
            return _path(m, lo, lo + k) + [merkle_root_from_hashes(hashes[lo + k : hi])]
        return _path(m - k, lo + k, hi) + [merkle_root_from_hashes(hashes[lo : lo + k])]

    return _path(index, 0, n)


def generate_consistency_proof(leaves: Sequence[bytes], old_size: int, new_size: int) -> List[bytes]:
    """RFC 6962 §2.1.4 consistency proof from `old_size` to `new_size`."""
    if old_size < 0 or new_size < old_size or new_size > len(leaves):
        raise ValueError(f"invalid_consistency_sizes:{old_size}->{new_size}/{len(leaves)}")
    if old_size == 0 or old_size == new_size:
        return []
    hashes = [hash_leaf(x) for x in leaves[:new_size]]

    def _subproof(m: int, lo: int, hi: int, complete: bool) -> List[bytes]:
        n = hi - lo
        if m == n:
            return [] if complete else [merkle_root_from_hashes(hashes[lo:hi])]
        k = _largest_power_of_two_less_than(n)
        if m <= k:
            return _subproof(m, lo, lo + k, complete) + [merkle_root_from_hashes(hashes[lo + k : hi])]
        return _subproof(m - k, lo + k, hi, False) + [merkle_root_from_hashes(hashes[lo : lo + k])]

    return _subproof(old_size, 0, new_size, True)


def format_tile_index(index: int) -> str:
    """C2SP tlog-tiles base-1000 path encoding (e.g. 0 -> '000', 1234 -> 'x001/234')."""
    if index < 0:
        raise ValueError("negative_tile_index")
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


def load_sealed_archive_entries(archive_dir: Path) -> List[bytes]:
    """Load canonical JSONL entry lines from all sealed AETERNITAS segments in ascending segment order."""
    seg_ids: List[Tuple[int, Path]] = []
    for p in sorted(archive_dir.iterdir()):
        m = SEG_RE.match(p.name)
        if not m:
            continue
        sid = int(m.group(1))
        seal_p = archive_dir / f"segment-{sid:06d}.seal.json"
        if seal_p.is_file():
            seg_ids.append((sid, p))
    seg_ids.sort(key=lambda t: t[0])
    leaves: List[bytes] = []
    for _, seg_p in seg_ids:
        for line in seg_p.read_bytes().splitlines():
            if line.strip():
                leaves.append(line)
    return leaves


def export_tlog_tiles(
    leaves: Sequence[bytes],
    out_dir: Path,
    *,
    origin: str = DEFAULT_ORIGIN,
) -> Dict[str, Any]:
    """Write C2SP tlog-tiles static directory (tile/0/*, tile/entries/*, checkpoint)."""
    out_dir.mkdir(parents=True, exist_ok=True)
    tree_size = len(leaves)
    leaf_hashes = [hash_leaf(x) for x in leaves]
    root = merkle_root_from_hashes(leaf_hashes)
    root_b64 = base64.b64encode(root).decode("ascii")

    # Write level-0 hash tiles (each tile holds up to 256 x 32-byte hashes) and data entry tiles
    tile_count = (tree_size + TILE_WIDTH - 1) // TILE_WIDTH
    written_tiles: List[str] = []
    for t_idx in range(tile_count):
        start = t_idx * TILE_WIDTH
        end = min(tree_size, start + TILE_WIDTH)
        width = end - start
        suffix = "" if width == TILE_WIDTH else f".p/{width}"
        idx_path = format_tile_index(t_idx)

        h_rel = f"tile/0/{idx_path}{suffix}"
        h_path = out_dir / h_rel
        h_path.parent.mkdir(parents=True, exist_ok=True)
        h_path.write_bytes(b"".join(leaf_hashes[start:end]))
        written_tiles.append(h_rel)

        e_rel = f"tile/entries/{idx_path}{suffix}"
        e_path = out_dir / e_rel
        e_path.parent.mkdir(parents=True, exist_ok=True)
        # Length-prefixed binary records (4-byte big-endian length + raw entry bytes) for exact framing
        framed = b"".join(len(item).to_bytes(4, "big") + item for item in leaves[start:end])
        e_path.write_bytes(framed)
        written_tiles.append(e_rel)

    # Write C2SP checkpoint note
    checkpoint_text = f"{origin}\n{tree_size}\n{root_b64}\n"
    (out_dir / "checkpoint").write_text(checkpoint_text, encoding="utf-8")

    return {
        "ok": True,
        "origin": origin,
        "tree_size": tree_size,
        "root_hash_b64": root_b64,
        "root_hash_hex": root.hex(),
        "tile_count": tile_count,
        "written_tiles": written_tiles,
        "checkpoint": str(out_dir / "checkpoint"),
    }


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="ARDA GEN18 Wave 4 C2SP tlog-tiles static exporter")
    ap.add_argument("--archive-dir", required=True, help="AETERNITAS evidence archive directory")
    ap.add_argument("--out-dir", required=True, help="Output static tlog-tiles directory")
    ap.add_argument("--origin", default=DEFAULT_ORIGIN, help="C2SP checkpoint origin string")
    args = ap.parse_args(argv)
    leaves = load_sealed_archive_entries(Path(args.archive_dir))
    res = export_tlog_tiles(leaves, Path(args.out_dir), origin=args.origin)
    print(json.dumps(res, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
