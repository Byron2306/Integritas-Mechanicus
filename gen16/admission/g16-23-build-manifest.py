"""GEN16 G4 (ROOT). Run by g16-22-build-and-stage.sh with PYTHONPATH=/usr/lib/arda/src/arda_os.

Builds a generation-16 measured manifest over the exact 137 paths of the active gen15 manifest
measured-8cd67a5bd32a47cc9cfe98f2e705c399.json, bound to the live arda-ring0.service cgroup inode,
with 7-day validity, without touching /var/lib/arda/projection/measured-critical.json.
"""
import importlib.util
import json
import os
import sys
from datetime import datetime as _dt
from pathlib import Path

OUT = sys.argv[1]
RING = "/sys/fs/cgroup/system.slice/arda-ring0.service"
SRC = "/var/lib/arda/projection/measured-8cd67a5bd32a47cc9cfe98f2e705c399.json"

paths = [e["path"] for e in json.load(open(SRC))["entries"]]
assert len(paths) == 137 and len(set(paths)) == 137, f"expected 137 unique paths, got {len(paths)}"

spec = importlib.util.spec_from_file_location(
    "builder", "/usr/lib/arda/src/arda_os/bin/arda_build_measured_manifest.py"
)
b = importlib.util.module_from_spec(spec)
spec.loader.exec_module(b)

ino = os.stat(RING).st_ino
b.expand_measurement_profile = lambda profile, repo_root=None, base_paths=(): list(paths)
b.current_cgroup = lambda: ("/system.slice/arda-ring0.service", ino)
b.ACTIVE_ALIAS = Path(OUT + ".builder-alias-unused")
_td = b.timedelta


def _validity(**kw):
    assert kw == {"minutes": 5}, kw
    return _td(days=7)


b.timedelta = _validity
sys.argv = [
    "arda_build_measured_manifest.py",
    "--profile", "critical-host",
    "--policy-generation", "ARDA-POLICY-V1@1.1.0",
    "--generation", "16",
    "--output", OUT,
]
rc = b.main()
if os.path.exists(OUT + ".builder-alias-unused"):
    os.unlink(OUT + ".builder-alias-unused")

m = json.load(open(OUT))
assert m["generation"] == 16 and m["node_id"] == "debian" and m["cgroup_kernel_id"] == ino
assert [e["path"] for e in m["entries"]] == paths
assert (_dt.fromisoformat(m["expires_at"]) - _dt.fromisoformat(m["issued_at"])).total_seconds() == 7 * 86400
print("GEN16_MANIFEST", m["manifest_id"], "scope", ino, "expires_at", m["expires_at"])
sys.exit(rc)
