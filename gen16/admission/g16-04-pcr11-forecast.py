#!/usr/bin/python3
"""GEN16 K+ PCR 11 forecast calculator (byron, read-only).

Computes both:
  - same_boot_double_extend: H(H(prior_pcr11 || md16) || H(policy_generation))
    (explains why os-grade goes red on PCR 11 right after live admission X before reboot)
  - next_boot_fresh_pcr11:   H(H(0^32 || md16) || H(policy_generation))
    (the exact PCR 11 value after rebooting into 'Valinor TPM log-budget test')
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gen16_common import G15_PCR11_LIVE, POLICY_GENERATION


def extend(current_hex: str, digests: list[bytes]) -> str:
    acc = bytes.fromhex(current_hex)
    for d in digests:
        acc = hashlib.sha256(acc + d).digest()
    return acc.hex()


def pcr11_components(manifest_digest: str, policy_generation: str = POLICY_GENERATION) -> list[bytes]:
    return [
        bytes.fromhex(manifest_digest.removeprefix("sha256:")),
        hashlib.sha256(policy_generation.encode("utf-8")).digest(),
    ]


def forecast_pcr11(
    manifest_digest: str,
    *,
    prior_pcr11: str = G15_PCR11_LIVE,
    policy_generation: str = POLICY_GENERATION,
) -> dict:
    comps = pcr11_components(manifest_digest, policy_generation)
    return {
        "manifest_digest": manifest_digest,
        "policy_generation": policy_generation,
        "prior_pcr11": prior_pcr11,
        "same_boot_double_extend": extend(prior_pcr11, comps),
        "next_boot_fresh_pcr11": extend("00" * 32, comps),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--manifest-digest", required=True, help="sha256:<64-hex> of the staged gen16 manifest")
    ap.add_argument("--prior-pcr11", default=G15_PCR11_LIVE)
    ap.add_argument("--policy-generation", default=POLICY_GENERATION)
    a = ap.parse_args()
    print(json.dumps(forecast_pcr11(
        a.manifest_digest,
        prior_pcr11=a.prior_pcr11,
        policy_generation=a.policy_generation,
    ), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
