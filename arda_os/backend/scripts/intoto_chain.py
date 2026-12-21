"""in-toto build-lane CLI for Arda artifacts.

Records signed links for Valinor build steps and verifies a full
layout chain before an artifact (kernel / UKI / ISO) is blessed:

  # at build step: record materials -> products
  python3 intoto_chain.py record --step build-kernel \
      --key builder.key --command "make kernel" \
      --material src/kernel.c --product out/bzImage --out links/build-kernel.link.json

  # at release: verify layout + links + functionary keys
  python3 intoto_chain.py verify --layout layout.json \
      --links-dir links/ --key build-kernel.pub=pkeys/builder.pub \
      --key package.pub=pkeys/packager.pub

Keys are PEM files supplied by the operator (TPM/HSM-exported or offline
builder keys); nothing is generated or committed by this script.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "services"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

try:
    from backend.services.intoto_attestation import (
        hash_artifacts, key_id_from_public_pem, record_link, verify_layout,
    )
except Exception:  # direct-module fallback
    from intoto_attestation import (  # type: ignore
        hash_artifacts, key_id_from_public_pem, record_link, verify_layout,
    )


def _cmd_record(args: argparse.Namespace) -> int:
    private_pem = Path(args.key).read_bytes()
    link = record_link(
        args.step, args.command.split() if args.command else [],
        private_pem,
        hash_artifacts(args.material or [], base=args.base),
        hash_artifacts(args.product or [], base=args.base),
    )
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(link, indent=2), encoding="utf-8")
    print(f"recorded link step={args.step} by={link['by']} -> {out}")
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    layout = json.loads(Path(args.layout).read_text(encoding="utf-8"))
    links = [json.loads(p.read_text(encoding="utf-8"))
             for p in sorted(Path(args.links_dir).glob("*.json"))]
    keys: dict[str, str] = {}
    for spec in args.key or []:
        _name, _, pub_path = spec.partition("=")
        pub_pem = Path(pub_path or _name).read_bytes()
        keys[key_id_from_public_pem(pub_pem)] = pub_pem.decode()
    result = verify_layout(layout, links, keys)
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
    ver.add_argument("--key", action="append", default=[], help="name=public.pem (repeatable)")
    ver.set_defaults(fn=_cmd_verify)
    args = parser.parse_args()
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())
