#!/bin/bash
# GEN15 D1(a) R1. ROOT. PREPARED, NOT RUN. Installs the re-signed gen12 boot deployment (R13 policy a032e84c, same manifest,
# same 569 artifacts, 720 h window) and repoints /etc/arda/production-profile.json. Derived from ~/arda-gen13-prep/40-verify-and-install-envelope.sh.
# Differences from 40: dated backup name (40 refuses because production-profile.json.bak-20261206 exists), the payload sha and r13 policy are
# checked against values passed on the command line, nothing is sourced from a byron-owned file, and a verify-only mode exists.
#   sudo bash g15-01-install-gen12-envelope.sh <r12b-deployment.signed.json> <expected-payload-sha256> [--verify-only]
# --verify-only installs the envelope into its own NEW root-only staging dir (no existing file is touched) and verifies it with the
# released runtime, but does NOT back up or repoint the profile.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }
[ $# -ge 2 ] || { echo "usage: $0 <envelope> <expected-payload-sha256> [--verify-only]"; exit 1; }
REL=/usr/lib/arda/releases/campaign-d-6e3159ece165402e-gen12-link-r1
PROFILE=/etc/arda/production-profile.json
STAGED=/home/byron/arda-gen13-prep/out/r12-staged.json     # manifest_id + digest only (public); gen12 manifest is unchanged
NEW_POLICY=${G15_R13_POLICY:-a032e84c59dc06079531240121fd72a77ebf6fdbdffea3c86837b40dfb6cb82a}   # K+ (r12c): sudo env G15_R13_POLICY=073b99a8... bash ...
[[ "$NEW_POLICY" =~ ^[0-9a-f]{64}$ ]] || { echo "G15_R13_POLICY must be 64 hex"; exit 1; }
SRC=$(readlink -f "$1"); WANT=$2; MODE=${3:-install}
[[ "$WANT" =~ ^[0-9a-f]{64}$ ]] || { echo "expected sha must be 64 hex"; exit 1; }
[ "$MODE" = install ] || [ "$MODE" = --verify-only ] || { echo "unknown mode $MODE"; exit 1; }
STAMP=$(date +%Y%m%dT%H%M%S)
DID=$(/usr/bin/python3 - "$SRC" "$WANT" "$NEW_POLICY" <<'PY'
import hashlib, json, sys
e = json.load(open(sys.argv[1])); p = e['payload']
sha = hashlib.sha256(json.dumps(p, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()).hexdigest()
assert sha == sys.argv[2], 'payload sha %s != expected %s' % (sha, sys.argv[2])
assert p['r13_policy_sha256'] == sys.argv[3] and p['generation'] == 12 and p['production_admission_authorized'] is False
print(p['deployment_id'])
PY
)
[[ "$DID" =~ ^[0-9a-f]{32}$ ]]
echo "current profile envelope (for rollback notes):"
/usr/bin/python3 -c 'import json,sys;print("  ",json.load(open(sys.argv[1]))["deployment_envelope"])' "$PROFILE"
D=/var/lib/arda/deployment-staging/gen12-r13-${NEW_POLICY:0:8}-${DID:0:16}; ENV_DST=$D/deployment.signed.json
if [ -e "$D" ]; then
  # a previous --verify-only run leaves its staged copy; reuse it only if it is exactly this envelope and nothing else
  if [ "$(ls -A "$D")" = deployment.signed.json ] && cmp -s "$SRC" "$ENV_DST"; then echo "reusing identical staged envelope $ENV_DST"
  else echo "REFUSED: $D already exists and differs from $SRC"; exit 1; fi
else
  install -d -m 700 -o root -g root "$D"
  install -m 600 -o root -g root "$SRC" "$ENV_DST"
fi
verify() {  # $1 = candidate | profile path (full load_profile)
(cd "$REL/arda_os" && /usr/bin/python3 -E -s -B - "$ENV_DST" "$STAGED" "$1" "$WANT" "$NEW_POLICY" <<'PY'
import hashlib,json,sqlite3,sys,time
from cryptography.hazmat.primitives import serialization
from backend.services.production_files import protected_json, protected_bytes
from backend.services.deployment_profile import verify_deployment, load_profile
env, staged, mode, want, policy = sys.argv[1], json.load(open(sys.argv[2])), sys.argv[3], sys.argv[4], sys.argv[5]
now = int(time.time())
if mode == 'candidate':
    cfg = protected_json('/etc/arda/production-profile.json')
    raw = protected_bytes(cfg['release_public_key'], 8192)
    assert hashlib.sha256(raw).hexdigest() == cfg['release_public_key_file_sha256'], 'release key pin'
    d = verify_deployment(protected_json(env), serialization.load_pem_public_key(raw), now)
    d.verify_artifacts()
else:
    cfg, d, _ = load_profile(mode, now=now)
    assert cfg['deployment_envelope'] == env, 'profile not repointed'
p = d.payload
assert d.sha256 == want, 'deployment sha %s != %s' % (d.sha256, want)
assert p['r13_policy_sha256'] == policy, 'r13 policy'
assert p['generation'] == 12 and p['manifest_id'] == staged['manifest_id'] and p['manifest_digest'] == staged['manifest_digest']
assert p['production_admission_authorized'] is False
c = sqlite3.connect('file:/var/lib/arda/projection/arda_measured_generation.sqlite3?mode=ro', uri=True)
r = c.execute('select generation,state,manifest_digest from arda_measured_staging where manifest_id=?', (p['manifest_id'],)).fetchone()
assert r and r[0] == 12 and r[1] in ('staged', 'active', 'superseded') and r[2] == p['manifest_digest'], r
print('OK', mode, 'deployment', p['deployment_id'], 'gen', p['generation'], 'staging-row-state', r[1], 'expires', time.strftime('%Y-%m-%d %H:%M %Z', time.localtime(p['expires_at'])), 'sha', d.sha256)
PY
)
}
verify candidate
if [ "$MODE" = --verify-only ]; then echo "VERIFY-ONLY: envelope staged at $ENV_DST, profile NOT touched (a later install reuses it). Remove with: rm -rf $D"; exit 0; fi
B=$PROFILE.bak-pcr11-$STAMP
[ ! -e "$B" ] || { echo "$B exists; refusing"; exit 1; }
cp -a "$PROFILE" "$B"
/usr/bin/python3 - "$PROFILE" "$ENV_DST" <<'PY'
import json,os,sys
path, env = sys.argv[1], sys.argv[2]
cfg = json.load(open(path)); old = cfg['deployment_envelope']; cfg['deployment_envelope'] = env
tmp = path + '.pcr11-tmp'
fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd, 'w') as f: json.dump(cfg, f, indent=2); f.write('\n'); f.flush(); os.fsync(f.fileno())
os.replace(tmp, path); print('deployment_envelope:', old, '->', env)
PY
verify "$PROFILE" || { echo "load_profile FAILED; restoring backup"; cp -a "$B" "$PROFILE"; exit 1; }
echo "installed. rollback: cp -a $B $PROFILE   (the old envelope file is untouched; restore the old approved-pcrs from the R2 backup too)"
