#!/usr/bin/python3 -I -S -B
"""GEN16 G6e (ROOT, dry-run by default; APPLY=1 to apply).

Bakes in gen15 lesson (c):
  (1) Refuses unless every matching manifest file in /var/lib/arda/projection differs from
      reviewed-request.json's manifest ONLY by the top-level "signature" key;
  (2) Moves signed twins (e.g. measured-critical-v16-*.json) OUT of /var/lib/arda/projection
      into /var/lib/arda/gen16-builder (0700 root:root);
  (3) Backs up the signed canonical file into /var/lib/arda/gen16-builder, then atomically
      rewrites measured-<id>.json as canonical(request.manifest) (0644 root:root).
"""
import glob
import hashlib
import json
import os
import sys

P = os.environ.get("G16_PROJ", "/var/lib/arda/projection")
A = os.environ.get("G16_APPROVAL", "/etc/arda/gen16-admission")
BK = os.environ.get("G16_BK", "/var/lib/arda/gen16-builder")
APPLY = os.environ.get("APPLY") == "1"
EXPECT_REQ_SHA = os.environ.get("G16_REQUEST_SHA256", "")

canon = lambda o: json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode()


def main() -> int:
    raw = open(os.path.join(A, "reviewed-request.json"), "rb").read()
    if EXPECT_REQ_SHA:
        got = hashlib.sha256(raw).hexdigest()
        if got != EXPECT_REQ_SHA:
            sys.exit(f"REFUSE: request sha {got} != expected {EXPECT_REQ_SHA}")
    req = json.loads(raw)
    m = req["manifest"]
    mid = req["activation_plan"]["manifest_id"]
    canonical_path = os.path.join(P, f"{mid}.json")

    hits = []
    for f in sorted(glob.glob(os.path.join(P, "*.json"))):
        if os.path.islink(f) or not os.path.isfile(f):
            continue
        try:
            d = json.load(open(f, "rb"))
        except Exception:
            continue
        if isinstance(d, dict) and d.get("schema_version") == "arda.measured_manifest.v1" and d.get("manifest_id") == mid:
            hits.append((f, d))

    print(f"files with manifest_id {mid}: {[h[0] for h in hits]}")
    if canonical_path not in [h[0] for h in hits]:
        sys.exit(f"REFUSE: canonical file missing: {canonical_path}")

    for f, d in hits:
        stripped = {k: v for k, v in d.items() if k != "signature"}
        if canon(stripped) != canon(m):
            sys.exit(f"REFUSE: {f} differs from request.manifest beyond 'signature'")

    twins = [f for f, _ in hits if f != canonical_path]
    canon_ok = canon(json.load(open(canonical_path, "rb"))) == canon(m)
    print(f"canonical already == request.manifest: {canon_ok} | twins to move: {twins}")

    if not APPLY:
        print("DRY RUN. Re-run with APPLY=1 to apply.")
        return 0

    os.makedirs(BK, mode=0o700, exist_ok=True)
    os.chmod(BK, 0o700)
    rollback_cmds = []
    for t in twins:
        dst = os.path.join(BK, os.path.basename(t))
        if os.path.exists(dst):
            sys.exit(f"REFUSE: backup already exists: {dst}")
        os.rename(t, dst)
        print(f"MOVED {t} -> {dst}")
        rollback_cmds.append(f"mv {dst} {t}")

    if not canon_ok:
        dst = os.path.join(BK, f"{mid}.signed.json.bak")
        if os.path.exists(dst):
            sys.exit(f"REFUSE: signed backup already exists: {dst}")
        fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(fd, open(canonical_path, "rb").read())
            os.fsync(fd)
        finally:
            os.close(fd)
        tmp = canonical_path + ".tmp-g16-51"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        try:
            os.write(fd, canon(m))
            os.fsync(fd)
        finally:
            os.close(fd)
        if os.geteuid() == 0:
            os.chown(tmp, 0, 0)
        os.chmod(tmp, 0o644)
        os.replace(tmp, canonical_path)
        print(f"REWROTE canonical file; signed backup: {dst}")
        rollback_cmds.append(f"cp --preserve=mode,ownership {dst} {canonical_path}")

    left = [
        f for f in sorted(glob.glob(os.path.join(P, "*.json")))
        if not os.path.islink(f) and os.path.isfile(f)
        and isinstance((d := json.load(open(f, "rb"))), dict)
        and d.get("manifest_id") == mid
    ]
    assert left == [canonical_path] and canon(json.load(open(canonical_path, "rb"))) == canon(m)
    stamp = os.path.join(BK, f"g16-51-{mid}.ROLLBACK-STAMP")
    open(stamp, "w").write("\n".join(rollback_cmds) + "\n")
    print(f"OK: exactly one file, == request.manifest: {left} | rollback stamp: {stamp}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
