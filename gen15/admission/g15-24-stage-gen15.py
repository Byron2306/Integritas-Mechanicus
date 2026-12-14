"""GEN15 G4 (ROOT, PREPARED, NOT RUN). Run by g15-22 from the RELEASED gen12-link-r1 runtime directory.
Calls the released projection_ctl.stage_manifest UNCHANGED (generation 15 > highest committed 14, so
the normal replay guard passes; no relaxation)."""
import json, sys
sys.path.insert(0, '/usr/lib/arda/releases/campaign-d-6e3159ece165402e-gen12-link-r1/arda_os')
from backend.services.projection_ctl import stage_manifest
from backend.services.production_files import protected_json
manifest_path, scope = sys.argv[1], sys.argv[2]
m = protected_json(manifest_path)
if m.get('generation') != 15 or m.get('node_id') != 'debian' or m.get('cgroup_id') != '/system.slice/arda-ring0.service':
    sys.exit('refusing: not a node debian generation-15 ring0 manifest')
print(json.dumps(stage_manifest(m, scope), sort_keys=True, default=str))
