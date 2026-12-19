"""GEN16 G4 (ROOT). Run by g16-22-build-and-stage.sh from /usr/lib/arda/releases/gen15-boot-r1/arda_os.
Calls projection_ctl.stage_manifest UNCHANGED (generation 16 > highest committed 15)."""
import json
import sys

sys.path.insert(0, "/usr/lib/arda/releases/gen15-boot-r1/arda_os")
from backend.services.projection_ctl import stage_manifest
from backend.services.production_files import protected_json

manifest_path, scope = sys.argv[1], sys.argv[2]
m = protected_json(manifest_path)
if (
    m.get("generation") != 16
    or m.get("node_id") != "debian"
    or m.get("cgroup_id") != "/system.slice/arda-ring0.service"
):
    sys.exit("refusing: not a node debian generation-16 ring0 manifest")
print(json.dumps(stage_manifest(m, scope), sort_keys=True, default=str))
