#!/usr/bin/python3
"""GEN16 G6a (byron, read-only except OUT). Seal the gen16 admission request for the staged
gen16 manifest, live boot_id, and live ring0 scope (3260), bound to prior generation 15.

  python3 g16-40-make-request.py --manifest /var/lib/arda/projection/measured-<gen16>.json
  python3 g16-40-make-request.py --manifest <path> --offline-fixture   # for unit tests
"""
from __future__ import annotations

import argparse
import json
import shutil
import sqlite3
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gen16_common import (
    CF_EXPECTED_NEXT_LEAF,
    EPOCH2_ENROLLMENT_SHA256,
    G15_DEPLOYMENT_SHA256,
    GEN,
    POLICY_GENERATION,
    PROJ,
    boot_id,
    canonical,
    manifest_digest,
    restore_receipt,
    ring_scope,
    sha,
    write_out,
)


def seal_request(
    staged: dict,
    *,
    boot: str,
    scope: int,
    now: int,
    prior_generation: int = GEN["prior"],
    prior_deployment_sha256: str = G15_DEPLOYMENT_SHA256,
    cf_leaf_index: int = CF_EXPECTED_NEXT_LEAF,
) -> tuple[bytes, dict]:
    if staged.get("generation") != GEN["target"]:
        raise ValueError(f"manifest generation {staged.get('generation')} != {GEN['target']}")
    if len(staged.get("entries") or []) != GEN["entries"]:
        raise ValueError(f"manifest entries {len(staged.get('entries') or [])} != {GEN['entries']}")
    unsigned_manifest = {k: v for k, v in staged.items() if k != "signature"}
    md = manifest_digest(unsigned_manifest)
    plan = {
        "schema": "arda.foedus.gen16.activation_plan.v1",
        "node_id": unsigned_manifest["node_id"],
        "target_generation": GEN["target"],
        "prior_generation": prior_generation,
        "boot_generation": GEN["boot_generation"],
        "boot_id": boot,
        "scope_id": scope,
        "cgroup_id": unsigned_manifest["cgroup_id"],
        "manifest_id": unsigned_manifest["manifest_id"],
        "manifest_digest": md,
        "policy_generation": POLICY_GENERATION,
        "prior_deployment_sha256": prior_deployment_sha256,
        "cf_leaf_index": cf_leaf_index,
        "enrollment_sha256": EPOCH2_ENROLLMENT_SHA256,
        "sealed_at": now,
    }
    req = {
        "schema": "arda.foedus.gen16.admission_request.v1",
        "activation_plan": plan,
        "manifest": unsigned_manifest,
    }
    return canonical(req), plan


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--manifest", type=Path, required=True)
    ap.add_argument("--out", type=Path, default=None)
    ap.add_argument("--offline-fixture", action="store_true")
    a = ap.parse_args()

    staged = json.loads(a.manifest.read_bytes())
    now = int(time.time())
    if a.offline_fixture:
        scope = int(staged.get("cgroup_kernel_id") or 3260)
        boot = "00000000-0000-4000-8000-000000000016"
    else:
        scope = ring_scope()
        boot = boot_id()
        r = restore_receipt()
        if r.get("boot_id") != boot or r.get("current_cgroup_kernel_id") != scope or r.get("generation") != GEN["prior"]:
            sys.exit(f"REFUSE: restore receipt {r} does not match boot={boot} scope={scope} prior={GEN['prior']}")
        td = tempfile.mkdtemp(prefix="g16-ledger-")
        try:
            shutil.copy(PROJ / "arda_measured_generation.sqlite3", td + "/l.sqlite3")
            row = sqlite3.connect(td + "/l.sqlite3").execute(
                "select generation,state,manifest_digest,cgroup_id from arda_measured_staging where manifest_id=?",
                (staged["manifest_id"],),
            ).fetchone()
        finally:
            shutil.rmtree(td)
        md = manifest_digest(staged)
        if not row or row[0] != 16 or row[1] != "staged" or row[2] != md:
            sys.exit(f"REFUSE: ledger record {row} != staged gen16 {md}")

    raw, plan = seal_request(staged, boot=boot, scope=scope, now=now)
    p = write_out("g16-request.json", raw, mode=0o600, out=a.out)
    write_out("g16-plan.json", canonical(plan), mode=0o600, out=a.out)
    print(json.dumps({
        "request": str(p),
        "request_sha256": sha(raw),
        "plan_sha256": sha(canonical(plan)),
        "manifest_id": plan["manifest_id"],
        "manifest_digest": plan["manifest_digest"],
        "cf_leaf_index": plan["cf_leaf_index"],
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
