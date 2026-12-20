#!/usr/bin/python3
"""Build gen17-boot-template.json from the signed-input gen16 boot template (pin 2213da40...).

GEN17 lsm/file_open rollout under MEASURED GENERATION 16. Changes ONLY:
  * loader_path / bpf_object_path -> gen17-foedus-r1 (foedus_gen17_loader + arda_physical_lsm.foedus-gen17.o)
  * the 4 gen15-foedus-r1 artifact entries are replaced by the 4 gen17-foedus-r1 entries with their SHA-256.
Keeps generation 16, manifest_id measured-6524e9b6..., manifest_digest sha256:bb449535..., kernel, initrd,
policy bundle, projection plan, R13 pins, machine/scope, capacities and every other artifact identical, so
PCR 11 stays 7c4919b6... . Signs nothing. Checks zlib+b64 size <= 48000 bytes.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
import zlib
from pathlib import Path

G16_TEMPLATE_PIN = "2213da404bbd5bafc30a3dd6996d8757646063b7c1cf92ae608625998b6d69ec"
G16_GENERATION = 16
G16_MANIFEST_ID = "measured-6524e9b6e6264525a57af8a4636cdda9"
G16_MANIFEST_DIGEST = "sha256:bb449535afa0cf7a1633f82088f684b51b3b769234395a2d4bc07362784356fe"
G15F = "/usr/lib/arda/releases/gen15-foedus-r1/arda_os/backend/services/bpf/"
G17F = "/usr/lib/arda/releases/gen17-foedus-r1/arda_os/backend/services/bpf/"
G15_FILES = {
    "arda_physical_lsm.foedus-gen15.c": "fa0fb46480c0618812625436c708da195f955fa2ebec218d443a29e8e415e342",
    "arda_physical_lsm.foedus-gen15.o": "ca9aac7a64092d7555a4ca40d09df798b2c1824d463af14c8290fe4490e035fe",
    "foedus_gen15_loader": "797af04879e61e46b9bebd40d741377c44ae246a9bd7ec928485a1d73e9cd2e3",
    "foedus_gen15_loader.c": "441fd6b7574d2130e05d02381df74bb74260cdf686179402ff1bbb9560012a3a",
}
G17_NAMES = ("arda_physical_lsm.foedus-gen17.c", "arda_physical_lsm.foedus-gen17.o",
             "foedus_gen17_loader", "foedus_gen17_loader.c")
MAX_ZLIB_B64 = 48000


def canonical(obj: object) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha_file(path: Path) -> str:
    return sha(Path(path).read_bytes())


def build_template(g16_raw: bytes, gen17_hashes: dict, *, check_pin: bool = True) -> tuple[bytes, str, int]:
    if check_pin and sha(g16_raw) != G16_TEMPLATE_PIN:
        raise ValueError(f"g16 template pin mismatch: {sha(g16_raw)} != {G16_TEMPLATE_PIN}")
    t = json.loads(g16_raw)
    if canonical(t) != g16_raw:
        raise ValueError("g16 template is not canonical JSON")
    if t.get("generation") != G16_GENERATION or t.get("manifest_id") != G16_MANIFEST_ID \
            or t.get("manifest_digest") != G16_MANIFEST_DIGEST:
        raise ValueError("source template is not the live gen16 boot template")
    if t.get("bpf_object_path") != G15F + "arda_physical_lsm.foedus-gen15.o" \
            or t.get("loader_path") != G15F + "foedus_gen15_loader":
        raise ValueError("source template does not point at gen15-foedus-r1")
    if set(gen17_hashes) != set(G17_NAMES):
        raise ValueError(f"gen17 hashes must cover exactly {G17_NAMES}")
    for n, h in gen17_hashes.items():
        if not (isinstance(h, str) and len(h) == 64 and all(c in "0123456789abcdef" for c in h)):
            raise ValueError(f"bad sha256 for {n}")

    arts = dict(t["artifacts"])
    for name, want in G15_FILES.items():
        key = G15F + name
        if arts.get(key) != want:
            raise ValueError(f"g16 artifact mismatch or missing: {key}")
        del arts[key]
    for name in G17_NAMES:
        arts[G17F + name] = gen17_hashes[name]
    if len(arts) != len(t["artifacts"]):
        raise ValueError("artifact count changed")

    out = dict(t)
    out["artifacts"] = arts
    out["bpf_object_path"] = G17F + "arda_physical_lsm.foedus-gen17.o"
    out["loader_path"] = G17F + "foedus_gen17_loader"

    # Invariants: everything except the three intended areas is byte-identical.
    for k in t:
        if k not in ("artifacts", "bpf_object_path", "loader_path") and out[k] != t[k]:
            raise ValueError(f"unexpected change in {k}")
    unchanged_old = {k: v for k, v in t["artifacts"].items() if not k.startswith(G15F)}
    unchanged_new = {k: v for k, v in arts.items() if not k.startswith(G17F)}
    if unchanged_old != unchanged_new:
        raise ValueError("non-FOEDUS artifacts changed")

    raw = canonical(out)
    z = base64.b64encode(zlib.compress(raw, level=9))
    if len(z) > MAX_ZLIB_B64:
        raise ValueError(f"zlib+b64 size {len(z)} exceeds limit {MAX_ZLIB_B64}")
    return raw, sha(raw), len(z)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--g16-template", type=Path, required=True)
    ap.add_argument("--gen17-dir", type=Path, required=True,
                    help="directory holding the 4 gen17 files (source .c, built .o, built loader, loader .c)")
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--dry-run", action="store_true", help="compute and print; do not write --out")
    ap.add_argument("--no-pin-check", action="store_true")
    a = ap.parse_args()
    hashes = {n: sha_file(a.gen17_dir / n) for n in G17_NAMES}
    raw, digest, zlen = build_template(a.g16_template.read_bytes(), hashes, check_pin=not a.no_pin_check)
    if not a.dry_run:
        a.out.parent.mkdir(parents=True, exist_ok=True)
        a.out.write_bytes(raw)
    t = json.loads(raw)
    print(json.dumps({
        "mode": "dry-run" if a.dry_run else "write",
        "template": None if a.dry_run else str(a.out),
        "template_pin": digest,
        "zlib_b64_bytes": zlen,
        "generation": t["generation"],
        "manifest_id": t["manifest_id"],
        "manifest_digest": t["manifest_digest"],
        "bpf_object_path": t["bpf_object_path"],
        "loader_path": t["loader_path"],
        "artifacts": len(t["artifacts"]),
        "gen17_hashes": hashes,
    }, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ValueError, OSError) as exc:
        print(f"REFUSE: {exc}", file=sys.stderr)
        raise SystemExit(1)
