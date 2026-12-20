#!/usr/bin/python3 -I -S -B
"""GEN16 HARD PRE-FLIGHT GATE (READ-ONLY). MUST EXIT 0 WITH ZERO FAILURES BEFORE SPENDING CF LEAF 11 OR REKOR.

Checks all 3 gen15 attempt lessons + fs-verity across all 137 entries + CF next_leaf == 11:
  (a) /var/lib/arda/gen16-admission exists (0700 root:root)
  (b) /var/lib/arda/gen16-admission/review.sqlite3 exists, fresh/empty (0600 root:root)
  (c) Exactly ONE *.json in /var/lib/arda/projection with manifest_id, and canonical(file) == canonical(request.manifest)
  (d) All 137 manifest paths exist on disk with matching SHA-256 AND live FS_IOC_MEASURE_VERITY digest
  (e) Ledger row state=='staged', generation==16, monotonic guard < 16
  (f) Approval dir /etc/arda/gen16-admission pins (request, context, enrollment 607934f2..., 8-field PLAN_FIELDS)
  (g) Optional --cf-status-json verifying CF HSS next_leaf == 11 (supports both top-level and nested key.next_leaf)
"""
from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
import sqlite3
import stat
import struct
import sys
import time
from pathlib import Path

FS_IOC_MEASURE_VERITY = 0xC0046686
MANIFEST_FIELDS = (
    "schema_version", "manifest_id", "generation", "node_id", "policy_generation",
    "audience", "attestation_result_id", "attestation_evidence_digest",
    "issued_at", "expires_at", "entries",
)
PLAN_FIELDS = frozenset({
    "action", "scope_id", "scope_path", "generation", "prior_generation",
    "node_id", "manifest_id", "manifest_digest",
})
RING = "/sys/fs/cgroup/system.slice/arda-ring0.service"
EXPECTED_CF_LEAF = 11
EXPECTED_ENROLLMENT_SHA = "607934f23fc0e031bfe4dffff9b4a0c6ad209164e1f16631d7604e9e8c31db84"
EXPECTED_DEPLOYMENT_SHA = "22403d6a4dd3e812672dda4f4d4f132d9548bcdad2825e79ce87da3a68b4264a"

canon = lambda o: json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode()
sha = lambda b: hashlib.sha256(b).hexdigest()


def extract_cf_next_leaf(cf: dict):
    """Support both top-level next_leaf and nested key.next_leaf (live /v1/enrollment-status shape)."""
    if "next_leaf" in cf and cf["next_leaf"] is not None:
        return cf["next_leaf"]
    key = cf.get("key")
    if isinstance(key, dict):
        return key.get("next_leaf")
    return None


def run_precheck(
    *,
    approval_dir: Path,
    proj_dir: Path,
    review_dir: Path,
    cf_status_json: Path | None = None,
    skip_root_ownership: bool = False,
    skip_fsverity_ioctl: bool = False,
) -> tuple[int, list[tuple[bool | None, str, str]]]:
    results: list[tuple[bool | None, str, str]] = []

    def rep(ok: bool | None, name: str, detail: str = "") -> None:
        results.append((ok, name, detail))
        tag = "OK  " if ok is True else "FAIL" if ok is False else "UNK "
        print(f"{tag} {name}" + (f"  -- {detail}" if detail else ""))

    def mode_ok(p: Path, *, private: bool = False, is_dir: bool = False) -> tuple[bool, str]:
        try:
            s = p.lstat()
        except FileNotFoundError:
            return False, f"MISSING {p}"
        if is_dir:
            if not stat.S_ISDIR(s.st_mode):
                return False, f"not a dir: {p}"
        else:
            if not stat.S_ISREG(s.st_mode) or s.st_nlink != 1:
                return False, f"not regular nlink=1: {p}"
        if not skip_root_ownership and s.st_uid != 0:
            return False, f"uid={s.st_uid} (expected 0): {p}"
        mask = 0o077 if private else 0o022
        if s.st_mode & mask:
            return False, f"mode={oct(s.st_mode & 0o777)} too permissive: {p}"
        return True, ""

    print(f"== g16 precheck @ {time.strftime('%F %T %Z')}  uid={os.geteuid()}")

    # 1. Request + context pins (aligned with arda.campaign_d.staging_request.v1 + 8-field PLAN_FIELDS)
    try:
        raw_req = (approval_dir / "reviewed-request.json").read_bytes()
        raw_ctx = (approval_dir / "approved-context.json").read_bytes()
        pin_ctx = (approval_dir / "approved-context.sha256").read_text().strip()
        req = json.loads(raw_req)
        ctx = json.loads(raw_ctx)
        plan = req["activation_plan"]
        m = req["manifest"]
        mid = plan["manifest_id"]
        rep(sha(raw_ctx) == pin_ctx, "approved-context.json sha == approved-context.sha256", pin_ctx[:12])
        rep(sha(raw_req) == ctx["request_sha256"], "reviewed-request.json sha == context.request_sha256", ctx["request_sha256"][:12])
        rep(req.get("schema") == "arda.campaign_d.staging_request.v1", "request schema == arda.campaign_d.staging_request.v1", str(req.get("schema")))
        rep(frozenset(plan.keys()) == PLAN_FIELDS, "activation_plan matches exact 8-field PLAN_FIELDS", str(sorted(plan.keys())))
        rep(
            plan.get("action") == "activate"
            and plan.get("generation") == 16
            and plan.get("prior_generation") == 15
            and plan.get("scope_path") == RING
            and plan.get("node_id") == "debian",
            "plan action=activate gen=16 prior=15 scope=ring0 node=debian",
        )
        rep(ctx.get("schema") == "arda.gen16.admission_context.v1", "context schema == arda.gen16.admission_context.v1", str(ctx.get("schema")))
        rep(ctx.get("current_boot_deployment_sha256") == EXPECTED_DEPLOYMENT_SHA, "context current_boot_deployment_sha256 == gen15 boot (22403d6a...)")
        enr_raw = (approval_dir / "enrollment.json").read_bytes()
        enr_ok = sha(enr_raw) == ctx["enrollment_sha256"] or sha(enr_raw + b"\n") == ctx["enrollment_sha256"]
        rep(enr_ok, "enrollment.json sha == context.enrollment_sha256", ctx["enrollment_sha256"][:12])
        rep(ctx["enrollment_sha256"] == EXPECTED_ENROLLMENT_SHA, "enrollment is epoch-2 (607934f2...)")
    except Exception as e:
        rep(False, "request/context load", f"{type(e).__name__}: {e}")
        return 1, results

    # 2. Gen15 lessons (a) & (b): /var/lib/arda/gen16-admission + empty review.sqlite3
    ok, why = mode_ok(review_dir, private=True, is_dir=True)
    rep(ok, f"[lesson-a] {review_dir} exists (0700 root:root)", why)
    rdb = review_dir / "review.sqlite3"
    ok, why = mode_ok(rdb, private=True, is_dir=False)
    rep(ok, f"[lesson-b] {rdb} exists (0600 root:root)", why)
    if rdb.is_file():
        sz = rdb.stat().st_size
        rep(sz == 0, "[lesson-b] review.sqlite3 is fresh/empty (size==0)", f"size={sz}")

    # 3. Gen15 lesson (c): exactly ONE canonical unsigned manifest in projection/
    hits = []
    for f in sorted(proj_dir.glob("*.json")):
        if f.is_symlink() or not f.is_file():
            continue
        try:
            d = json.loads(f.read_text())
        except Exception:
            continue
        if isinstance(d, dict) and d.get("schema_version") == "arda.measured_manifest.v1" and d.get("manifest_id") == mid:
            hits.append((f, d))
    rep(len(hits) == 1, f"[lesson-c] exactly ONE *.json in projection/ with manifest_id {mid[-8:]}", str([h[0].name for h in hits]))
    for f, d in hits:
        extra = sorted(set(d) - set(m))
        miss = sorted(set(m) - set(d))
        rep(canon(d) == canon(m), f"[lesson-c] canonical({f.name}) == canonical(request.manifest)", f"extra={extra} miss={miss}" if extra or miss else "")
        dig = "sha256:" + sha(canon({k: d.get(k) for k in MANIFEST_FIELDS}))
        rep(dig == plan["manifest_digest"], f"manifest_digest({f.name}) == plan.manifest_digest")

    # 4. Ledger staged row & monotonic guard (< 16)
    ledger_path = proj_dir / "arda_measured_generation.sqlite3"
    try:
        c = sqlite3.connect(f"file:{ledger_path}?mode=ro&immutable=1", uri=True)
        row = c.execute(
            "select node_id,generation,cgroup_id,manifest_digest,state,payload_json from arda_measured_staging where manifest_id=?",
            (mid,),
        ).fetchone()
        rep(row is not None, f"ledger staging row exists for {mid}")
        if row is not None:
            node, gen, _cg, md, state, pj = row
            pl = json.loads(pj)
            rep(state == "staged" and gen == 16 and node == plan["node_id"] and md == plan["manifest_digest"],
                "ledger state=staged gen=16 node/digest match plan", f"state={state} gen={gen} node={node}")
            rep(pl.get("cgroup_kernel_id") == plan["scope_id"], "ledger cgroup_kernel_id == plan.scope_id", str(pl.get("cgroup_kernel_id")))
        cur = c.execute("select generation from arda_measured_generation where node_id=?", (plan["node_id"],)).fetchone()
        rep(cur is None or int(cur[0]) < 16, f"monotonic guard: arda_measured_generation[{plan['node_id']}] < 16", str(cur))
    except Exception as e:
        rep(False, "ledger check", f"{type(e).__name__}: {e}")

    # 5. All 137 manifest paths: regular file, sha256 match, AND live fs-verity digest match
    bad = []
    entries = m.get("entries") or []
    rep(len(entries) == 137, "manifest entry count == 137", str(len(entries)))
    for e in entries:
        p = e["path"]
        try:
            fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
            try:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    bad.append((p, "not_regular"))
                    continue
                h = hashlib.sha256()
                for b in iter(lambda: os.read(fd, 1 << 20), b""):
                    h.update(b)
                if h.hexdigest() != e["workload_digest"].removeprefix("sha256:"):
                    bad.append((p, "sha256_drift"))
                    continue
                if not skip_fsverity_ioctl:
                    buf = bytearray(struct.pack("=HH", 0, 64) + bytes(64))
                    fcntl.ioctl(fd, FS_IOC_MEASURE_VERITY, buf, True)
                    alg, size = struct.unpack("=HH", buf[:4])
                    vd = bytes(buf[4:4 + size]).hex()
                    if (alg, vd) != (e["fs_verity_algorithm_id"], e["fs_verity_digest"].lower()):
                        bad.append((p, "fsverity_digest_mismatch"))
            finally:
                os.close(fd)
        except OSError as exc:
            bad.append((p, f"{exc.strerror or exc}"))
    rep(not bad, f"[lesson-d] all {len(entries)} manifest paths present, sha256 + fs-verity match", str(bad[:5]) if bad else "")

    # 6. Optional CF Worker next_leaf == 11 gate (supports both top-level and key.next_leaf)
    if cf_status_json is not None:
        try:
            cf = json.loads(cf_status_json.read_text())
            nl = extract_cf_next_leaf(cf)
            rep(nl == EXPECTED_CF_LEAF, f"CF HSS next_leaf == {EXPECTED_CF_LEAF}", f"next_leaf={nl}")
        except Exception as e:
            rep(False, "CF status json check", f"{type(e).__name__}: {e}")

    fails = sum(1 for ok, _, _ in results if ok is False)
    unks = sum(1 for ok, _, _ in results if ok is None)
    print(f"== SUMMARY: {len(results)} checks | FAIL={fails} UNK={unks} ==")
    return (0 if fails == 0 and unks == 0 else 1), results


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--approval-dir", type=Path, default=Path("/etc/arda/gen16-admission"))
    ap.add_argument("--proj-dir", type=Path, default=Path("/var/lib/arda/projection"))
    ap.add_argument("--review-dir", type=Path, default=Path("/var/lib/arda/gen16-admission"))
    ap.add_argument("--cf-status-json", type=Path, default=None)
    a = ap.parse_args()
    rc, _ = run_precheck(
        approval_dir=a.approval_dir,
        proj_dir=a.proj_dir,
        review_dir=a.review_dir,
        cf_status_json=a.cf_status_json,
    )
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
