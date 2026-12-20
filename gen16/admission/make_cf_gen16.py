#!/usr/bin/python3
"""Apply the gen16 Cloudflare witness stage pin (generation 15 -> 16) to a SCRATCH copy of the
live gen16-quorum CF deploy bundle (which already ships /v1/renew-existing-cf and /v1/quorum-vote).

    python3 make_cf_gen16.py <scratch-bundle-copy> [--check] [--deploy-bundle]
"""
import sys
from pathlib import Path

EDITS = {
    "cloudflare/release-config.mjs": [
        ("need(c.expected.generation===15&&", "need(c.expected.generation===16&&", 1),
    ],
}
REQUIRED_ROUTES = (
    ("providers/cloudflare/worker.mjs", "/v1/renew-existing-cf"),
    ("providers/cloudflare/worker.mjs", "/v1/quorum-vote"),
    ("cloudflare/hss-enrollment.mjs", "/v1/renew-existing-cf"),
)


def apply(root, check=False, bundle=False):
    root = Path(root)
    for rel, needle in REQUIRED_ROUTES:
        txt = (root / rel).read_text()
        if needle not in txt:
            raise SystemExit(f"{rel}: required route {needle!r} missing from CF bundle")
    out = {}
    for rel, edits in EDITS.items():
        t = (root / rel).read_text()
        for old, new, n in edits:
            c = t.count(old)
            if c != n:
                raise SystemExit(f"{rel}: expected {n} x {old[:60]!r}, found {c}")
            t = t.replace(old, new)
        out[rel] = t
    if check:
        print("CF_GEN16_CHECK_OK", len(out), "(routes preserved: /v1/renew-existing-cf, /v1/quorum-vote)")
        return
    for rel, t in out.items():
        (root / rel).write_text(t)
    print("CF_GEN16_APPLIED", len(out), "file(s)" + (" (deploy bundle)" if bundle else ""))


if __name__ == "__main__":
    apply(sys.argv[1], check="--check" in sys.argv[2:], bundle="--deploy-bundle" in sys.argv[2:])
