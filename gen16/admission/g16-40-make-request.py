#!/usr/bin/python3
"""GEN16 G6a (byron, read-only except OUT). Seal the gen16 admission request for the staged
gen16 manifest, live boot_id, and live ring0 scope (3260), bound to prior generation 15.

Aligned with arda.campaign_d.staging_request.v1 + 8-field PLAN_FIELDS so witness
proposal.validate_request and the gen16 permit authority accept it identically to gen15.

  python3 g16-40-make-request.py --manifest /var/lib/arda/projection/measured-<gen16>.json
  python3 g16-40-make-request.py --manifest <path> --offline-fixture   # for unit tests
"""
from __future__ import annotations

import argparse
import json
import secrets
import shutil
import sqlite3
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gen16_common import (
    CF_EXPECTED_NEXT_LEAF,
    G15_MANIFEST_ID,
    G16_R13_POLICY_SHA256,
    GEN,
    GEN15_DRAFT,
    MANIFEST_UNSIGNED_FIELDS,
    PLAN_FIELDS,
    PROJ,
    RING,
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
    draft_raw: bytes | None = None,
    deployment_id: str | None = None,
    r13_policy_sha256: str = G16_R13_POLICY_SHA256,
) -> tuple[bytes, dict]:
    if staged.get("generation") != GEN["target"]:
        raise ValueError(f"manifest generation {staged.get('generation')} != {GEN['target']}")
    if staged.get("node_id") != "debian":
        raise ValueError(f"manifest node_id {staged.get('node_id')} != debian")
    if staged.get("cgroup_id") != "/system.slice/arda-ring0.service":
        raise ValueError(f"manifest cgroup_id {staged.get('cgroup_id')} != /system.slice/arda-ring0.service")
    if len(staged.get("entries") or []) != GEN["entries"]:
        raise ValueError(f"manifest entries {len(staged.get('entries') or [])} != {GEN['entries']}")

    req = json.loads(draft_raw if draft_raw is not None else GEN15_DRAFT.read_bytes())
    unsigned_manifest = {k: staged[k] for k in MANIFEST_UNSIGNED_FIELDS if k in staged}
    if "signature" in unsigned_manifest:
        unsigned_manifest.pop("signature")
    md = manifest_digest(unsigned_manifest)
    if unsigned_manifest.get("cgroup_kernel_id") != scope:
        raise ValueError(f"manifest scope {unsigned_manifest.get('cgroup_kernel_id')} != plan scope {scope}")

    d = dict(req["deployment"])
    d.update(
        generation=GEN["target"],
        manifest_id=unsigned_manifest["manifest_id"],
        manifest_digest=md,
        deployment_id=deployment_id or secrets.token_hex(16),
        issued_at=now,
        expires_at=now + 7 * 86400,
        r13_policy_sha256=r13_policy_sha256,
        production_admission_authorized=False,
    )

    prior_gens = list(req.get("prior_generations") or [])
    if not any(g.get("generation") == GEN["prior"] for g in prior_gens):
        prior_gens.append({
            "disposition": "PRESERVE_HISTORY_NO_AUTOMATIC_SCOPE_REBIND",
            "generation": GEN["prior"],
            "manifest_id": G15_MANIFEST_ID,
        })

    plan = {
        "action": "activate",
        "generation": GEN["target"],
        "manifest_digest": md,
        "manifest_id": unsigned_manifest["manifest_id"],
        "node_id": "debian",
        "prior_generation": prior_generation,
        "scope_id": scope,
        "scope_path": RING,
    }
    assert frozenset(plan.keys()) == PLAN_FIELDS, "plan fields mismatch"

    req.update(
        schema="arda.campaign_d.staging_request.v1",
        status="SEALED_UNSIGNED",
        production_authorized=False,
        interlock="KEEP_CLOSED",
        generation=GEN["target"],
        manifest=unsigned_manifest,
        manifest_id=unsigned_manifest["manifest_id"],
        manifest_digest=md,
        measured_entry_count=len(unsigned_manifest["entries"]),
        boot_id=boot,
        deployment=d,
        prior_generations=prior_gens,
        activation_plan=plan,
        blockers=[
            b for b in (req.get("blockers") or [])
            if b not in ("GEN15_MANIFEST_G4_PENDING", "GEN15_QUALIFICATION_RUN_PASS_REQUIRED")
        ],
    )
    raw = canonical(req) + b"\n"
    return raw, plan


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
            sys.exit(f"REFUSE: ledger row {row} != staged gen16 {md}")

    raw, plan = seal_request(staged, boot=boot, scope=scope, now=now)
    req_path = write_out("g16-request.json", raw, out=a.out)
    write_out("g16-plan.json", canonical(plan), out=a.out)
    print(json.dumps({
        "request": str(req_path),
        "request_sha256": sha(raw),
        "plan": plan,
        "plan_sha256": sha(canonical(plan)),
        "boot_id": boot,
        "manifest_id": plan["manifest_id"],
        "manifest_digest": plan["manifest_digest"],
        "cf_leaf_index": CF_EXPECTED_NEXT_LEAF,
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
