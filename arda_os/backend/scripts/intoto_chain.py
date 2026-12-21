#!/usr/bin/env python3
"""Record and verify in-toto supply-chain links for Arda build steps.

Usage:
  intoto_chain.py record --step build --key builder.pem \
      --material kernel.c --product kernel.img --out links/build.json
  intoto_chain.py verify --layout layout.json --links-dir links/ \
      --owner-key owner=owner.pub --key builder=builder.pub --key packager=packager.pub
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

_SERVICES = Path(__file__).resolve().parents[1] / "services"
if str(_SERVICES) not in sys.path:
    sys.path.insert(0, str(_SERVICES))

from intoto_attestation import (  # noqa: E402
    hash_artifacts,
    key_id_from_public_pem,
    record_link,
    verify_layout,
)


def _cmd_record(args: argparse.Namespace) -> int:
    key_pem = Path(args.key).read_bytes()
    materials = hash_artifacts(args.material or [], base=args.base)
    products = hash_artifacts(args.product or [], base=args.base)
    link = record_link(args.step, args.command.split() if args.command else [], key_pem, materials, products)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(link, indent=2, sort_keys=True), encoding="utf-8")
    print(f"recorded link step={args.step} by={link['by']} -> {out}")
    return 0


def _load_key_map(specs: list[str]) -> dict[str, str]:
    keys: dict[str, str] = {}
    for spec in specs:
        _name, _, pub_path = spec.partition("=")
        pub_pem = Path(pub_path or _name).read_bytes()
        keys[key_id_from_public_pem(pub_pem)] = pub_pem.decode()
    return keys


def _cmd_verify(args: argparse.Namespace) -> int:
    layout = json.loads(Path(args.layout).read_text(encoding="utf-8"))
    links = [
        json.loads(p.read_text(encoding="utf-8"))
        for p in sorted(Path(args.links_dir).glob("*.json"))
    ]
    keys = _load_key_map(args.key or [])
    owner_keys = _load_key_map(args.owner_key or [])
    result = verify_layout(layout, links, keys, owner_keys=owner_keys)
    print(json.dumps(result, indent=2))
    return 0 if result["ok"] else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    rec = sub.add_parser("record")
    rec.add_argument("--step", required=True)
    rec.add_argument("--key", required=True, help="functionary private key PEM")
    rec.add_argument("--command", default="")
    rec.add_argument("--material", action="append", default=[])
    rec.add_argument("--product", action="append", default=[])
    rec.add_argument("--base", default=".")
    rec.add_argument("--out", required=True)
    rec.set_defaults(fn=_cmd_record)
    ver = sub.add_parser("verify")
    ver.add_argument("--layout", required=True)
    ver.add_argument("--links-dir", required=True)
    ver.add_argument("--owner-key", action="append", default=[], required=True, help="name=owner_public.pem (repeatable)")
    ver.add_argument("--key", action="append", default=[], help="name=public.pem (repeatable)")
    ver.set_defaults(fn=_cmd_verify)
    args = parser.parse_args()
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())
