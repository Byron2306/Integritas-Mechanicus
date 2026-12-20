#!/usr/bin/python3
"""Build or verify /usr/lib/arda/releases/gen17-foedus-r1 (4 files) against a gen17 boot deployment payload.

Files: arda_physical_lsm.foedus-gen17.{c,o}, foedus_gen17_loader(.c). Every artifact SHA-256 in the payload
under the gen17-foedus-r1 prefix is checked; the payload must point bpf_object_path/loader_path there and
keep generation 16.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sys
from pathlib import Path

DST_BPF = Path("/usr/lib/arda/releases/gen17-foedus-r1/arda_os/backend/services/bpf")
PREFIX = "/usr/lib/arda/releases/gen17-foedus-r1/"
NAMES = ("arda_physical_lsm.foedus-gen17.c", "arda_physical_lsm.foedus-gen17.o", "foedus_gen17_loader", "foedus_gen17_loader.c")


def sha_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def payload_of(p: Path) -> dict:
    env = json.loads(p.read_bytes())
    return env.get("deployment_fields") or env.get("payload") or env


def check_payload(payload: dict) -> None:
    if payload.get("generation") != 16:
        raise ValueError(f"payload generation {payload.get('generation')} != 16 (gen17 rollout stays measured generation 16)")
    if payload.get("bpf_object_path") != str(DST_BPF / "arda_physical_lsm.foedus-gen17.o"):
        raise ValueError(f"bpf_object_path is not the gen17 object: {payload.get('bpf_object_path')}")
    if payload.get("loader_path") != str(DST_BPF / "foedus_gen17_loader"):
        raise ValueError(f"loader_path is not foedus_gen17_loader: {payload.get('loader_path')}")
    arts = payload.get("artifacts") or {}
    if any("gen15-foedus-r1" in k for k in arts):
        raise ValueError("payload still lists gen15-foedus-r1 artifacts")
    missing = [str(DST_BPF / n) for n in NAMES if str(DST_BPF / n) not in arts]
    if missing:
        raise ValueError(f"payload lacks gen17 artifacts: {missing}")


def verify_tree(payload: dict, dst_bpf: Path = DST_BPF) -> int:
    checked = 0
    for art_path, want in sorted((payload.get("artifacts") or {}).items()):
        if not art_path.startswith(PREFIX):
            continue
        p = dst_bpf / Path(art_path).name
        if not p.is_file():
            raise FileNotFoundError(f"missing artifact: {p}")
        got = sha_file(p)
        if got != want.removeprefix("sha256:"):
            raise ValueError(f"artifact sha mismatch {p}: got={got} want={want}")
        checked += 1
    return checked


def build_tree(payload: dict, src_dir: Path, dst_bpf: Path = DST_BPF) -> int:
    check_payload(payload)
    if not dst_bpf.exists():
        tmp = dst_bpf.with_name(dst_bpf.name + f".tmp-{os.getpid()}")
        tmp.mkdir(parents=True)
        for n in NAMES:
            shutil.copy2(src_dir / n, tmp / n)
            os.chmod(tmp / n, 0o755 if n == "foedus_gen17_loader" else 0o644)
        os.makedirs(dst_bpf.parent, exist_ok=True)
        os.rename(tmp, dst_bpf)
    return verify_tree(payload, dst_bpf)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build")
    b.add_argument("--payload", type=Path, required=True)
    b.add_argument("--src-dir", type=Path, required=True)
    b.add_argument("--dst-bpf", type=Path, default=DST_BPF)
    v = sub.add_parser("verify")
    v.add_argument("--payload", type=Path, required=True)
    v.add_argument("--dst-bpf", type=Path, default=DST_BPF)
    a = ap.parse_args()
    payload = payload_of(a.payload)
    check_payload(payload)
    n = build_tree(payload, a.src_dir, a.dst_bpf) if a.cmd == "build" else verify_tree(payload, a.dst_bpf)
    print(f"OK {a.cmd} {a.dst_bpf} ({n} gen17 artifacts verified)")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ValueError, OSError) as exc:
        print(f"REFUSE: {exc}", file=sys.stderr)
        raise SystemExit(1)
