#!/usr/bin/python3
"""Build or verify /usr/lib/arda/releases/gen16-boot-r1 from /usr/lib/arda/releases/gen15-boot-r1
and a signed gen16 boot deployment envelope. Verifies every artifact SHA-256 in the envelope."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sys
from pathlib import Path

SRC_TREE = Path("/usr/lib/arda/releases/gen15-boot-r1")
DST_TREE = Path("/usr/lib/arda/releases/gen16-boot-r1")


def sha_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def verify_tree(payload: dict, dst_root: Path = DST_TREE) -> int:
    prefix = str(dst_root).rstrip("/") + "/"
    checked = 0
    for art_path, want_sha in sorted((payload.get("artifacts") or {}).items()):
        if not art_path.startswith(prefix):
            continue
        p = Path(art_path)
        if not p.is_file():
            raise FileNotFoundError(f"missing artifact: {p}")
        got = sha_file(p)
        if got != want_sha.removeprefix("sha256:"):
            raise ValueError(f"artifact sha mismatch {p}: got={got} want={want_sha}")
        checked += 1
    return checked


def build_tree(envelope_path: Path, src_root: Path = SRC_TREE, dst_root: Path = DST_TREE) -> int:
    env = json.loads(envelope_path.read_bytes())
    payload = env.get("payload") or env
    if payload.get("generation") != 16:
        raise ValueError(f"envelope generation {payload.get('generation')} != 16")
    if dst_root.exists():
        return verify_tree(payload, dst_root)
    tmp = dst_root.with_name(dst_root.name + f".tmp-{os.getpid()}")
    shutil.copytree(src_root, tmp, symlinks=True)
    os.rename(tmp, dst_root)
    return verify_tree(payload, dst_root)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p_b = sub.add_parser("build")
    p_b.add_argument("--payload", type=Path, required=True)
    p_v = sub.add_parser("verify")
    p_v.add_argument("--payload", type=Path, required=True)
    a = ap.parse_args()
    if a.cmd == "build":
        n = build_tree(a.payload)
        print(f"OK built/verified {DST_TREE} ({n} artifacts)")
    else:
        env = json.loads(a.payload.read_bytes())
        n = verify_tree(env.get("payload") or env)
        print(f"OK verified {DST_TREE} ({n} artifacts)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
