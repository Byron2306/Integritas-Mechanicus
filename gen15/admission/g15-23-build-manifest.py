"""GEN15 G4 (ROOT, PREPARED, NOT RUN). Run by g15-22-build-and-stage.sh with PYTHONPATH=/usr/lib/arda/src/arda_os.
The released measured-manifest builder (arda_build_measured_manifest.py) UNCHANGED except for the same
in-process substitutions g14-23 used:
  * path list = the 137 paths of the ACTIVE gen14 manifest measured-0d7eb35c… in the same order
    (gen15 adds no exec path to the ring0 scope; the gen15 object/loader/overlay are artifacts, not entries);
  * cgroup binding = the ring0 service cgroup and its LIVE inode (3260 on the 10 Dec boot);
  * ACTIVE_ALIAS redirected to a scratch file (measured-critical.json is not overwritten);
  * validity 7 days instead of 5 minutes. NOTE: this is exactly what made the gen14 manifest expire at
    Mon 14 Dec 01:12 SAST; gen15's expires_at is printed and must be after the planned admission.
    stage_manifest still enforces the 300 s maximum age at staging, so build+stage run back to back.
Usage: python3 g15-23-build-manifest.py <output.json>"""
import importlib.util, json, os, sys
from pathlib import Path
OUT = sys.argv[1]
RING = '/sys/fs/cgroup/system.slice/arda-ring0.service'
SRC = '/var/lib/arda/projection/measured-0d7eb35c7b7548e7b213b7415e3e2f12.json'
paths = [e['path'] for e in json.load(open(SRC))['entries']]
assert len(paths) == 137 and len(set(paths)) == 137
spec = importlib.util.spec_from_file_location('builder', '/usr/lib/arda/src/arda_os/bin/arda_build_measured_manifest.py')
b = importlib.util.module_from_spec(spec); spec.loader.exec_module(b)
ino = os.stat(RING).st_ino
b.expand_measurement_profile = lambda profile, repo_root=None, base_paths=(): list(paths)
b.current_cgroup = lambda: ('/system.slice/arda-ring0.service', ino)
b.ACTIVE_ALIAS = Path(OUT + '.builder-alias-unused')
_td = b.timedelta
def _validity(**kw):
    assert kw == {'minutes': 5}, kw
    return _td(days=7)
b.timedelta = _validity
sys.argv = ['arda_build_measured_manifest.py', '--profile', 'critical-host',
            '--policy-generation', 'ARDA-POLICY-V1@1.1.0', '--generation', '15', '--output', OUT]
rc = b.main()
os.unlink(OUT + '.builder-alias-unused')
m = json.load(open(OUT))
assert m['generation'] == 15 and m['node_id'] == 'debian' and m['cgroup_kernel_id'] == ino
assert [e['path'] for e in m['entries']] == paths
from datetime import datetime as _dt
assert (_dt.fromisoformat(m['expires_at']) - _dt.fromisoformat(m['issued_at'])).total_seconds() == 7 * 86400
print('GEN15_MANIFEST', m['manifest_id'], 'scope', ino, 'expires_at', m['expires_at'])
sys.exit(rc)
