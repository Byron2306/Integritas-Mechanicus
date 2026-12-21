#!/usr/bin/env python3
import hashlib, json, os
from pathlib import Path

canon_dir = Path("/data/byron/PROBATIO-R24-TRACKA-HARDEN")
qual_coq = Path("/data/byron/PROBATIO-R24-QUAL/coq")

targets = {
    "graph.c", "NativeRefine.v", "DirtySchedule.v", "Reach.v",
    "Propagate.v", "Concrete.v", "Transfer.v", "Admit.v", "split.bin"
}

def sha256(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for ch in iter(lambda: f.read(65536), b""):
            h.update(ch)
    return h.hexdigest()

canonical = {}
for name in ["graph.c", "split.bin", "libgraph_gcc_o2.so", "libgraph_clang_o2.so"]:
    p = canon_dir / name
    if p.exists():
        canonical[name] = {"path": str(p), "size": p.stat().st_size, "sha256": sha256(p)}
for name in ["NativeRefine.v", "Reach.v", "Propagate.v", "Concrete.v", "Transfer.v", "Admit.v"]:
    p = canon_dir / "coq_sources" / name
    if not p.exists():
        p = qual_coq / name
    if p.exists():
        canonical[name] = {"path": str(p), "size": p.stat().st_size, "sha256": sha256(p)}

roots = []
for base, pat in [
    (Path("/data/byron"), "PROBATIO-*"),
    (Path.home() / "Downloads", "Probatio-*"),
]:
    if base.exists():
        for d in sorted(base.glob(pat)):
            if d.is_dir() and d.name != "PROBATIO-D-SERIES":
                roots.append(d)
eb = Path.home() / "GitHub" / "EdgeK-BEAST" / "probatio"
if eb.exists():
    roots.append(eb)

records = []
for root in roots:
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in sorted(dirnames) if not d.startswith(".")]
        for fn in sorted(filenames):
            if fn in targets or (fn.startswith("libgraph") and fn.endswith(".so")):
                p = Path(dirpath) / fn
                if p.is_symlink() or not p.is_file():
                    continue
                h = sha256(p)
                sz = p.stat().st_size
                if fn.startswith("libgraph") and fn.endswith(".so"):
                    if h == canonical.get("libgraph_gcc_o2.so", {}).get("sha256"):
                        status = "identical_to_canonical_gcc"
                    elif h == canonical.get("libgraph_clang_o2.so", {}).get("sha256"):
                        status = "identical_to_canonical_clang"
                    else:
                        status = "diverged_from_canonical"
                elif fn in canonical:
                    status = "identical_to_canonical" if h == canonical[fn]["sha256"] else "diverged_from_canonical"
                else:
                    status = "no_canonical_baseline"
                records.append({
                    "filename": fn,
                    "path": str(p),
                    "root": str(root),
                    "size": sz,
                    "sha256": h,
                    "status": status,
                })

by_file = {}
for r in records:
    fn = r["filename"]
    key = "libgraph*.so" if (fn.startswith("libgraph") and fn.endswith(".so")) else fn
    g = by_file.setdefault(key, {"total": 0, "identical": 0, "diverged": 0, "unique_sha256": set()})
    g["total"] += 1
    if r["status"].startswith("identical"):
        g["identical"] += 1
    else:
        g["diverged"] += 1
    g["unique_sha256"].add(r["sha256"])

summary = {
    k: {
        "total": v["total"],
        "identical": v["identical"],
        "diverged": v["diverged"],
        "unique_sha256_count": len(v["unique_sha256"]),
    }
    for k, v in sorted(by_file.items())
}

inv = {
    "task": "D1_INVENTORY",
    "canonical_reference": canonical,
    "roots_scanned_count": len(roots),
    "roots_scanned": [str(r) for r in roots],
    "total_artifacts": len(records),
    "summary_by_filename": summary,
    "artifacts": records,
}
out = Path("/data/byron/PROBATIO-D-SERIES/D1_D3/D1_INVENTORY.json")
out.write_text(json.dumps(inv, indent=2) + "\n")
print("ROOTS:", len(roots), "ARTIFACTS:", len(records))
print(json.dumps(summary, indent=2))
for r in records:
    if r["status"].startswith("diverged"):
        print("DIVERGED:", r["filename"], r["size"], r["sha256"][:12], r["path"])
