#!/usr/bin/env python3
"""GEN15 boot deployment: build or verify the gen15-boot-r1 python tree. ROOT when used for real; PREPARED, NOT RUN.

The tree /usr/lib/arda/releases/gen15-boot-r1/arda_os is driven only by the SIGNED deployment payload: every artifact
under that prefix is copied from the same relative path in .../campaign-d-...-gen12-link-r1/arda_os, except
backend/services/arda_bpf_authority.py, which comes from the root-owned gen15-foedus-r1 copy. Every source byte string is
hashed against the signed digest before it is written. The tree is built in a sibling temp dir and renamed into place,
so a failure leaves nothing behind. An existing tree is reused only if it holds exactly the planned files, all matching.

  python3 g15_boot_tree.py check  --payload <deployment.signed.json>     # plan + source hashes + unlisted files, no writes
  python3 g15_boot_tree.py build  --payload <deployment.signed.json>     # (root) build or reuse, then verify
  python3 g15_boot_tree.py verify --payload <deployment.signed.json>     # verify an existing tree only
--prefix/--owner exist only for the offline tests (temp dir, non-root owner).
"""
import argparse
import hashlib
import json
import os
import shutil
import stat
import sys
from pathlib import Path

GEN12_REL = "/usr/lib/arda/releases/campaign-d-6e3159ece165402e-gen12-link-r1/arda_os/"
GEN15_TOP = "/usr/lib/arda/releases/gen15-boot-r1"
GEN15_BOOT_REL = GEN15_TOP + "/arda_os/"
AUTHORITY = "backend/services/arda_bpf_authority.py"
AUTHORITY_SRC = "/usr/lib/arda/releases/gen15-foedus-r1/arda_os/backend/services/arda_bpf_authority.py"
TREE_FILES = 564
CAP = 512 * 1024 * 1024


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def read_protected(path, owner):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as f:
        info = os.fstat(f.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == owner and not info.st_mode & 0o022
                and info.st_size <= CAP, "unprotected_source:" + str(path))
        return f.read(CAP + 1), stat.S_IMODE(info.st_mode)


def plan(payload, prefix=""):
    items = []
    for name, digest in sorted(payload["artifacts"].items()):
        if not name.startswith(GEN15_BOOT_REL):
            continue
        rel = name[len(GEN15_BOOT_REL):]
        require(rel and ".." not in Path(rel).parts and not rel.startswith("/"), "bad_relative_path:" + rel)
        src = AUTHORITY_SRC if rel == AUTHORITY else GEN12_REL + rel
        items.append({"rel": rel, "src": prefix + src, "dst": prefix + name, "sha256": digest})
    require(len(items) == TREE_FILES, "tree_file_count:%d" % len(items))
    require(any(i["rel"] == AUTHORITY for i in items), "authority_not_in_tree")
    return items


def unlisted(items, prefix=""):
    root = Path(prefix + GEN12_REL)
    planned = {i["rel"] for i in items}
    extra = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d != "__pycache__")
        for fn in sorted(filenames):
            rel = os.path.relpath(os.path.join(dirpath, fn), root)
            if fn.endswith(".pyc") or rel in planned:
                continue
            extra.append(rel)
    return extra


def check_sources(items, owner):
    for i in items:
        raw, _ = read_protected(i["src"], owner)
        require(hashlib.sha256(raw).hexdigest() == i["sha256"], "source_hash_mismatch:" + i["rel"])


def verify_tree(items, top, owner):
    top = Path(top)
    info = os.lstat(top)
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == owner and stat.S_IMODE(info.st_mode) == 0o700, "tree_top_mode")
    want = {i["rel"]: i["sha256"] for i in items}
    seen = {}
    base = top / "arda_os"
    for dirpath, dirnames, filenames in os.walk(base):
        for d in dirnames:
            di = os.lstat(os.path.join(dirpath, d))
            require(stat.S_ISDIR(di.st_mode) and di.st_uid == owner and not di.st_mode & 0o022, "tree_dir_mode:" + d)
        for fn in filenames:
            path = os.path.join(dirpath, fn)
            raw, _ = read_protected(path, owner)
            seen[os.path.relpath(path, base)] = hashlib.sha256(raw).hexdigest()
    require(set(seen) == set(want), "tree_file_set_mismatch: extra=%s missing=%s" % (
        sorted(set(seen) - set(want))[:5], sorted(set(want) - set(seen))[:5]))
    bad = [k for k in want if seen[k] != want[k]]
    require(not bad, "tree_hash_mismatch:%s" % bad[:5])
    return len(seen)


def build(items, top, owner):
    top = Path(top)
    if top.exists():
        n = verify_tree(items, top, owner)
        return "REUSED", n
    tmp = Path(str(top) + ".tmp-%d" % os.getpid())
    require(not tmp.exists(), "temp_dir_exists")
    os.mkdir(tmp, 0o700)
    try:
        for i in items:
            raw, mode = read_protected(i["src"], owner)
            require(hashlib.sha256(raw).hexdigest() == i["sha256"], "source_hash_mismatch:" + i["rel"])
            dst = tmp / "arda_os" / i["rel"]
            for parent in reversed(dst.relative_to(tmp).parents):
                d = tmp / parent
                if str(parent) != "." and not d.exists():
                    os.mkdir(d, 0o755)
                    if os.geteuid() == 0:
                        os.chown(d, owner, 0)
            fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode & 0o755)
            with os.fdopen(fd, "wb") as f:
                f.write(raw)
                f.flush()
                os.fsync(f.fileno())
                os.fchmod(f.fileno(), mode & 0o755)
                if os.geteuid() == 0:
                    os.fchown(f.fileno(), owner, 0)
        if os.geteuid() == 0:
            os.chown(tmp, owner, 0)
        os.chmod(tmp, 0o700)
        verify_tree(items, tmp, owner)
        os.rename(tmp, top)
    except BaseException:
        shutil.rmtree(tmp, ignore_errors=True)
        raise
    return "BUILT", verify_tree(items, top, owner)


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("mode", choices=("check", "build", "verify"))
    ap.add_argument("--payload", required=True, type=Path, help="deployment.signed.json or a bare payload/template")
    ap.add_argument("--prefix", default="")
    ap.add_argument("--owner", type=int, default=0)
    ap.add_argument("--allow-unlisted", action="store_true")
    a = ap.parse_args()
    doc = json.loads(a.payload.read_text())
    payload = doc.get("payload", doc.get("boot_deployment_fields", doc))
    require(payload.get("generation") == 15, "not_a_gen15_payload")
    items = plan(payload, a.prefix)
    top = a.prefix + GEN15_TOP
    if a.mode == "verify":
        print("OK tree verified", verify_tree(items, top, a.owner), "files", top)
        return
    extra = unlisted(items, a.prefix)
    if extra:
        print("UNLISTED files in gen12-link-r1 (not signed, would NOT be copied):", len(extra))
        for rel in extra[:40]:
            print("   ", rel)
        require(a.allow_unlisted, "unlisted_files_present (review; rerun with --allow-unlisted only if none is imported)")
    check_sources(items, a.owner)
    if a.mode == "check":
        print("OK sources", len(items), "files match the signed digests; unlisted", len(extra), "; nothing written")
        return
    how, n = build(items, top, a.owner)
    print("OK tree", how, n, "files", top)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, KeyError) as exc:
        print("G15_BOOT_TREE_REFUSED", exc, file=sys.stderr)
        sys.exit(1)
