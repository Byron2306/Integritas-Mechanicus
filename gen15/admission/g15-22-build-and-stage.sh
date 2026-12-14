#!/bin/bash
# GEN15 G4. ROOT. PREPARED, NOT RUN. Writes the ledger and the projection journal (one journaled
# 'stage' transaction through the released projection_ctl, exactly as g14-22 did for gen14).
# Run only after Byron's go, on the boot that will carry the admission (manifest is bound to the live
# ring0 cgroup inode and must be staged within the 300 s maximum age):
#   sudo bash ~/arda-foedus-gen14-work/gen15/admission/g15-22-build-and-stage.sh
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run as root (sudo)"; exit 1; }
HERE=$(cd "$(dirname "$0")" && pwd)
REL=/usr/lib/arda/releases/campaign-d-6e3159ece165402e-gen12-link-r1   # ring0 userspace (unchanged by gen15)
OUT=/home/byron/arda-gen15-prep/out; install -d -m 700 -o byron -g byron "$OUT"
RING=/sys/fs/cgroup/system.slice/arda-ring0.service
ctl() { (cd "$REL/arda_os" && /usr/bin/python3 -E -s -B -m backend.services.projection_ctl "$@"); }
systemctl is-active -q arda-ring0.service || { echo "arda-ring0 not active"; exit 1; }
M=/var/lib/arda/projection/measured-critical-v15-$(date +%Y%m%d%H%M).json
[ -e "$M" ] && { echo "$M exists"; exit 1; }
ctl status > "$OUT/.g15s.json"
/usr/bin/python3 - "$OUT/.g15s.json" <<'PY'
import json,sys
rows=json.load(open(sys.argv[1]))['transactions']
p=[r['txid'] for r in rows if r['phase'] not in {'COMMITTED','ABORTED','QUARANTINED','RECOVERED'}]
sys.exit('pending journal rows block stage: %s' % p if p else 0)
PY
rm -f "$OUT/.g15s.json"
A=/var/lib/arda/projection/measured-critical.json; ASUM=$(sha256sum "$A" | cut -d' ' -f1)
echo "ring0 scope: $(stat -c %i $RING)   boot: $(cat /proc/sys/kernel/random/boot_id)"
T0=$(date +%s)
( cd /usr/lib/arda/src && ARDA_SOVEREIGN_MODE=1 PYTHONPATH=/usr/lib/arda/src/arda_os \
  /usr/bin/python3 "$HERE/g15-23-build-manifest.py" "$M" )
EL=$(( $(date +%s) - T0 )); echo "build took ${EL}s"; [ "$EL" -lt 240 ] || { echo "too slow for the 300 s window; rerun"; exit 1; }
[ "$(sha256sum "$A" | cut -d' ' -f1)" = "$ASUM" ] || { echo "WARNING: measured-critical.json changed"; exit 1; }
(cd "$REL/arda_os" && /usr/bin/python3 -E -s -B "$HERE/g15-24-stage-gen15.py" "$M" "$RING") | tee "$OUT/g15-stage-result.json"
/usr/bin/python3 - "$M" "$OUT/g15-staged.json" <<'PY'
import json,sqlite3,sys
m=json.load(open(sys.argv[1]))
c=sqlite3.connect('file:/var/lib/arda/projection/arda_measured_generation.sqlite3?mode=ro',uri=True)
r=c.execute('select manifest_id,generation,state,manifest_digest,cgroup_id,node_id from arda_measured_staging where manifest_id=?',(m['manifest_id'],)).fetchone()
assert r and r[1]==15 and r[2]=='staged', r
out=dict(zip(('manifest_id','generation','state','manifest_digest','cgroup_id','node_id'),r),
         canonical_manifest='/var/lib/arda/projection/%s.json' % r[0], cgroup_kernel_id=m['cgroup_kernel_id'])
json.dump(out,open(sys.argv[2],'w'),indent=2); print('STAGED', out)
PY
chown byron:byron "$OUT"/g15-stage*.json; chmod 600 "$OUT"/g15-stage*.json
echo "next (byron): python3 $HERE/g15-40-make-request.py --manifest \$(python3 -c 'import json;print(json.load(open(\"$OUT/g15-staged.json\"))[\"canonical_manifest\"])')"
