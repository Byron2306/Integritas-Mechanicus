#!/usr/bin/python3
"""GEN16 G6b (byron, read-only except OUT). Build approved-context.json (+ .sha256) for the sealed
gen16 request, matching production_admission.admission_context() (schema arda.gen16.admission_context.v1),
pinned to epoch-2 enrollment (607934f2...) and prior gen15 boot deployment (22403d6a...).
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gen16_common import (
    APPROVAL_G15,
    CF_EXPECTED_NEXT_LEAF,
    EPOCH2_ENROLLMENT_SHA256,
    G15_DEPLOYMENT_SHA256,
    PLAN_FIELDS,
    canonical,
    sha,
    write_out,
)

CONTEXT_SCHEMA = "arda.gen16.admission_context.v1"


def build_context(
    req_raw: bytes,
    permit_pub_pem: bytes,
    rekor_policy_raw: bytes,
    *,
    enrollment_sha256: str = EPOCH2_ENROLLMENT_SHA256,
    deployment_sha256: str = G15_DEPLOYMENT_SHA256,
) -> tuple[bytes, str, dict]:
    req = json.loads(req_raw)
    plan = req["activation_plan"]
    if frozenset(plan.keys()) != PLAN_FIELDS:
        raise ValueError(f"activation_plan keys {sorted(plan.keys())} != {sorted(PLAN_FIELDS)}")
    if b"BEGIN PUBLIC KEY" not in permit_pub_pem:
        raise ValueError("permit public key is not a PEM public key")
    ctx = {
        "schema": CONTEXT_SCHEMA,
        "request_sha256": sha(req_raw),
        "current_boot_deployment_sha256": deployment_sha256,
        "enrollment_sha256": enrollment_sha256,
        "rekor_policy_sha256": sha(rekor_policy_raw),
        "release_key_pem_sha256": sha(permit_pub_pem),
    }
    raw = canonical(ctx)
    return raw, sha(raw), plan


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--request", type=Path, required=True)
    ap.add_argument("--permit-public-key", type=Path, required=True)
    ap.add_argument("--rekor-policy", type=Path, default=APPROVAL_G15 / "rekor-policy.json")
    ap.add_argument("--enrollment-sha256", default=EPOCH2_ENROLLMENT_SHA256)
    ap.add_argument("--deployment-sha256", default=G15_DEPLOYMENT_SHA256)
    ap.add_argument("--out", type=Path, default=None)
    a = ap.parse_args()

    req_raw = a.request.read_bytes()
    req = json.loads(req_raw)
    raw, pin, plan = build_context(
        req_raw,
        a.permit_public_key.read_bytes(),
        a.rekor_policy.read_bytes(),
        enrollment_sha256=a.enrollment_sha256,
        deployment_sha256=a.deployment_sha256,
    )
    write_out("g16-approved-context.json", raw, mode=0o644, out=a.out)
    write_out("g16-approved-context.sha256", (pin + "\n").encode(), mode=0o644, out=a.out)
    plan_sha = sha(canonical(plan))
    boot = req.get("boot_id") or plan.get("boot_id")
    print(json.dumps({
        "context": json.loads(raw),
        "context_sha256": pin,
        "plan_sha256": plan_sha,
        "boot_id": boot,
        "cf_leaf_index": CF_EXPECTED_NEXT_LEAF,
        "permit_env": {
            "ARDA_GEN14_PERMIT_PLAN_SHA256": plan_sha,
            "ARDA_GEN14_PERMIT_CONTEXT_SHA256": pin,
            "ARDA_GEN14_PERMIT_BOOT_ID": boot,
        },
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
