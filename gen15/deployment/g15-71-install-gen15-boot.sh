#!/bin/bash
# GEN15 boot deployment. ROOT. PREPARED, NOT RUN. Modelled on gen15/admission/g15-01-install-gen12-envelope.sh.
#   sudo bash g15-71-install-gen15-boot.sh <gen15-deployment.signed.json> <expected-payload-sha256> --verify-only
#   sudo bash g15-71-install-gen15-boot.sh <gen15-deployment.signed.json> <expected-payload-sha256>
#   sudo bash g15-71-install-gen15-boot.sh --rollback <STAMP>
# --verify-only: stages the envelope in its own NEW root-only staging dir, checks its signature against the pinned release
#   key, builds (or reuses, if identical) the NEW tree /usr/lib/arda/releases/gen15-boot-r1 from the signed payload, then runs
#   the full verify_deployment + verify_artifacts with that tree's runtime. Touches no existing file. A later install reuses both.
# install: everything above, then (with backups, auto-restored on any failure):
#   1. /usr/lib/arda/src/arda_os/backend/services/arda_bpf_authority.py -> gen15 overlay (c3bad77a; accepts gen15 AND gen12/14)
#   2. /etc/systemd/system/arda-ring0.service.d/99z-gen15-boot.conf (WorkingDirectory -> gen15-boot-r1; NO daemon-reload)
#   2b. /etc/systemd/system/arda-ring0-verify.service.d/99z-gen15-boot.conf (same WorkingDirectory for arda-ring0-verify, whose
#       99-gen12-coordinated.conf runs the gen12-link-r1 verifier; that verifier only accepts the 8-map gen12 program, so it failed
#       after the first gen15 boot and blocked arda-valinor-postboot). Written idempotently: an identical existing file is kept.
#       The verify drop-in dir is snapshotted first. Post-boot only (ring0-restore.json generation 15): before writing, the
#       verifier is run by hand from the gen15 tree and must pass.
#   3. /etc/arda/production-profile.json deployment_envelope -> the gen15 envelope; full load_profile with the gen15 runtime.
# Nothing is restarted or reloaded. It takes effect at the next boot (Valinor TPM log-budget test entry). Never restart
# arda-ring0 by hand: pins exist and the loader refuses to re-initialise.
set -Eeuo pipefail
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }
HERE=$(cd "$(dirname "$0")" && pwd)
REL12=/usr/lib/arda/releases/campaign-d-6e3159ece165402e-gen12-link-r1
REL15=/usr/lib/arda/releases/gen15-boot-r1
PROFILE=/etc/arda/production-profile.json
SRCAUTH=/usr/lib/arda/src/arda_os/backend/services/arda_bpf_authority.py
G15AUTH=/usr/lib/arda/releases/gen15-foedus-r1/arda_os/backend/services/arda_bpf_authority.py
G15AUTH_SHA=c3bad77aaac3ec3cef9279b82dea6c791d025c7a1e5e4b8c8cf9ce36794549d9
G12AUTH_SHA=466c383526192856cf8d6abee33cde3d881b51c16213f787b22d821e89dcc6ab
DROPIN=/etc/systemd/system/arda-ring0.service.d/99z-gen15-boot.conf
VDD=/etc/systemd/system/arda-ring0-verify.service.d
VDROPIN=$VDD/99z-gen15-boot.conf
VDROPIN_CONTENT=$(printf '[Service]\nWorkingDirectory=%s/arda_os\n' "$REL15")
MANIFEST_ID=measured-8cd67a5bd32a47cc9cfe98f2e705c399
MANIFEST_DIGEST=sha256:9db1fea539da9c98ff9143bb7bcd1a974427000f8f5fea194aa0e9ee53efb8d1
POLICY=${G15_R13_POLICY:-073b99a8c8752bafb09985303efa87c4142a4df3124b77525334ce5f3d19f390}
[[ "$POLICY" =~ ^[0-9a-f]{64}$ ]] || { echo "G15_R13_POLICY must be 64 hex"; exit 1; }

if [ "${1:-}" = --rollback ]; then
  S=${2:?usage: --rollback <STAMP>}; [[ "$S" =~ ^[0-9]{8}T[0-9]{6}$ ]] || { echo "bad stamp"; exit 1; }
  if [ -e "$PROFILE.bak-g15deploy-$S" ]; then cp -a "$PROFILE.bak-g15deploy-$S" "$PROFILE"; echo "restored $PROFILE"; fi
  if [ -e "$SRCAUTH.bak-g15deploy-$S" ]; then cp -a "$SRCAUTH.bak-g15deploy-$S" "$SRCAUTH"; echo "restored $SRCAUTH"; fi
  if [ -e "$DROPIN" ]; then mv "$DROPIN" "/root/99z-gen15-boot.conf.removed-$S"; echo "removed $DROPIN (moved to /root)"; fi
  if [ -e "$VDROPIN" ]; then mv "$VDROPIN" "/root/arda-ring0-verify-99z-gen15-boot.conf.removed-$S"; echo "removed $VDROPIN (moved to /root)"; fi
  if [ -d "$VDD.g15deploy-snap-$S" ]; then echo "snapshot of $VDD before the verify drop-in: $VDD.g15deploy-snap-$S (left in place)"; fi
  echo "ROLLBACK_DONE (tree $REL15 and the staged envelope are left in place; they are inert). Reboot only on Byron's call."
  exit 0
fi

[ $# -ge 2 ] || { echo "usage: $0 <envelope> <expected-payload-sha256> [--verify-only] | --rollback <STAMP>"; exit 1; }
SRC=$(readlink -f "$1"); WANT=$2; MODE=${3:-install}
[[ "$WANT" =~ ^[0-9a-f]{64}$ ]] || { echo "expected sha must be 64 hex"; exit 1; }
[ "$MODE" = install ] || [ "$MODE" = --verify-only ] || { echo "unknown mode $MODE"; exit 1; }
STAMP=$(date +%Y%m%dT%H%M%S)
DID=$(/usr/bin/python3 -I - "$SRC" "$WANT" "$POLICY" "$MANIFEST_ID" "$MANIFEST_DIGEST" <<'PY'
import hashlib, json, sys
e = json.load(open(sys.argv[1])); p = e['payload']
assert set(e) == {'payload', 'signature_b64'}, 'envelope shape'
sha = hashlib.sha256(json.dumps(p, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode()).hexdigest()
assert sha == sys.argv[2], 'payload sha %s != expected %s' % (sha, sys.argv[2])
assert p['generation'] == 15 and p['production_admission_authorized'] is False, 'not a gen15 boot-only payload'
assert p['r13_policy_sha256'] == sys.argv[3], 'r13 policy'
assert p['manifest_id'] == sys.argv[4] and p['manifest_digest'] == sys.argv[5], 'manifest'
print(p['deployment_id'])
PY
)
[[ "$DID" =~ ^[0-9a-f]{32}$ ]]
echo "current profile envelope (for rollback notes):"
/usr/bin/python3 -c 'import json,sys;print("  ",json.load(open(sys.argv[1]))["deployment_envelope"])' "$PROFILE"
D=/var/lib/arda/deployment-staging/gen15-r13-${POLICY:0:8}-${DID:0:16}; ENV_DST=$D/deployment.signed.json
if [ -e "$D" ]; then
  if [ "$(ls -A "$D")" = deployment.signed.json ] && cmp -s "$SRC" "$ENV_DST"; then echo "reusing identical staged envelope $ENV_DST"
  else echo "REFUSED: $D already exists and differs from $SRC"; exit 1; fi
else
  install -d -m 700 -o root -g root "$D"
  install -m 600 -o root -g root "$SRC" "$ENV_DST"
fi

# 1. signature only (the gen12 runtime's verify_deployment is generation-agnostic; artifacts are checked once the tree exists)
(cd "$REL12/arda_os" && /usr/bin/python3 -E -s -B - "$ENV_DST" <<'PY'
import hashlib, sys, time
from cryptography.hazmat.primitives import serialization
from backend.services.production_files import protected_json, protected_bytes
from backend.services.deployment_profile import verify_deployment
cfg = protected_json('/etc/arda/production-profile.json')
raw = protected_bytes(cfg['release_public_key'], 8192)
assert hashlib.sha256(raw).hexdigest() == cfg['release_public_key_file_sha256'], 'release key pin'
d = verify_deployment(protected_json(sys.argv[1]), serialization.load_pem_public_key(raw), int(time.time()))
print('OK signature', d.sha256, 'gen', d.payload['generation'])
PY
)
# 2. tree (new dir, or identical reuse)
/usr/bin/python3 -I -B "$HERE/g15_boot_tree.py" build --payload "$ENV_DST"
[ "$(sha256sum "$REL15/arda_os/backend/services/arda_bpf_authority.py" | cut -d' ' -f1)" = "$G15AUTH_SHA" ]

verify() {  # $1 = candidate | profile path (full load_profile), always with the gen15 tree's runtime
(cd "$REL15/arda_os" && /usr/bin/python3 -E -s -B - "$ENV_DST" "$1" "$WANT" "$POLICY" <<'PY'
import hashlib,sqlite3,sys,time
from cryptography.hazmat.primitives import serialization
from backend.services.production_files import protected_json, protected_bytes
from backend.services.deployment_profile import verify_deployment, load_profile
from backend.services import arda_bpf_authority as A
env, mode, want, policy = sys.argv[1:5]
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
assert p['r13_policy_sha256'] == policy and p['generation'] == 15 and p['production_admission_authorized'] is False
assert [n for n, _ in A.PROGRAM_MAP_PIN_SETS] == ['gen15', 'gen14'], 'gen15 tree authority is not the overlay'
c = sqlite3.connect('file:/var/lib/arda/projection/arda_measured_generation.sqlite3?mode=ro', uri=True)
r = c.execute('select generation,state,manifest_digest,node_id from arda_measured_staging where manifest_id=?', (p['manifest_id'],)).fetchone()
assert r and r[0] == 15 and r[1] in ('staged', 'active', 'deactivated') and r[2] == p['manifest_digest'] and r[3] == p['node_id'], r
print('OK', mode, 'deployment', p['deployment_id'], 'gen', p['generation'], 'ledger-row-state', r[1], 'expires',
      time.strftime('%Y-%m-%d %H:%M %Z', time.localtime(p['expires_at'])), 'sha', d.sha256)
PY
)
}
verify candidate
if [ "$MODE" = --verify-only ]; then
  echo "VERIFY-ONLY: envelope staged at $ENV_DST, tree at $REL15; profile, src authority and drop-ins NOT touched (a later install reuses both)."
  echo "  remove with: rm -rf $D $REL15"; exit 0
fi

BP=$PROFILE.bak-g15deploy-$STAMP; BA=$SRCAUTH.bak-g15deploy-$STAMP
if [ -e "$BP" ] || [ -e "$BA" ]; then echo "backup exists; refusing"; exit 1; fi
[ ! -e "$DROPIN" ] || { echo "REFUSED: $DROPIN already exists"; exit 1; }
if [ -e "$VDROPIN" ] && ! printf '%s\n' "$VDROPIN_CONTENT" | cmp -s - "$VDROPIN"; then
  echo "REFUSED: $VDROPIN already exists with different content"; exit 1
fi
[ ! -e "$VDD.g15deploy-snap-$STAMP" ] || { echo "backup exists; refusing"; exit 1; }
cur=$(sha256sum "$SRCAUTH" | cut -d' ' -f1)
[ "$cur" = "$G12AUTH_SHA" ] || [ "$cur" = "$G15AUTH_SHA" ] || { echo "REFUSED: unexpected $SRCAUTH sha $cur"; exit 1; }
cp -a "$PROFILE" "$BP"; cp -a "$SRCAUTH" "$BA"
if [ -d "$VDD" ]; then cp -a "$VDD" "$VDD.g15deploy-snap-$STAMP"; echo "snapshot $VDD -> $VDD.g15deploy-snap-$STAMP"; fi
VD_PREEXISTED=0; [ ! -e "$VDROPIN" ] || VD_PREEXISTED=1
restore() {
  echo "FAILED; restoring backups"; cp -a "$BP" "$PROFILE"; cp -a "$BA" "$SRCAUTH"; rm -f "$DROPIN" "$DROPIN.g15-tmp"
  if [ "$VD_PREEXISTED" = 0 ]; then rm -f "$VDROPIN" "$VDROPIN.g15-tmp"; fi
  echo "restored profile and src authority; removed drop-in(s) written by this run"; exit 1
}
trap restore ERR
install -m 644 -o root -g root "$G15AUTH" "$SRCAUTH.g15-tmp"
mv -f "$SRCAUTH.g15-tmp" "$SRCAUTH"
[ "$(sha256sum "$SRCAUTH" | cut -d' ' -f1)" = "$G15AUTH_SHA" ]
(cd /usr/lib/arda/src/arda_os && /usr/bin/python3 -E -s -B -c 'from backend.services import arda_bpf_authority as A; assert [n for n,_ in A.PROGRAM_MAP_PIN_SETS]==["gen15","gen14"]; print("OK src authority accepts gen15 + gen14")')
umask 022
printf '# GEN15 boot deployment (g15-71, %s). Overrides 99-gen12-coordinated.conf WorkingDirectory only.\n[Service]\nWorkingDirectory=%s/arda_os\n' "$STAMP" "$REL15" > "$DROPIN.g15-tmp"
chmod 644 "$DROPIN.g15-tmp"; mv "$DROPIN.g15-tmp" "$DROPIN"
# 2b. verify drop-in
live_gen=$(/usr/bin/python3 -c 'import json;print(json.load(open("/run/arda/ring0-restore.json")).get("generation",""))' 2>/dev/null || true)
if [ "$live_gen" = 15 ]; then
  echo "post-boot (ring0-restore.json generation 15): precheck with the gen15 tree's verifier"
  bash -c "cd $REL15/arda_os && /usr/bin/python3 -E -s -B -m kernel.valinor.scripts.verify_ring0_attachment --require-restored-state" \
    || { echo "REFUSED: gen15 tree verifier failed post-boot; verify drop-in not written"; false; }
  echo "OK gen15 tree verifier passed"
else
  echo "not a gen15 boot (ring0-restore.json generation '$live_gen'): verifier precheck skipped, verify drop-in is written for the next boot"
fi
if [ "$VD_PREEXISTED" = 1 ]; then
  echo "verify drop-in already identical: $VDROPIN (no-op)"
else
  [ -d "$VDD" ] || install -d -m 755 -o root -g root "$VDD"
  printf '%s\n' "$VDROPIN_CONTENT" > "$VDROPIN.g15-tmp"
  chmod 644 "$VDROPIN.g15-tmp"; chown root:root "$VDROPIN.g15-tmp"; mv "$VDROPIN.g15-tmp" "$VDROPIN"
  echo "wrote $VDROPIN"
fi
/usr/bin/python3 - "$PROFILE" "$ENV_DST" <<'PY'
import json,os,sys
path, env = sys.argv[1], sys.argv[2]
cfg = json.load(open(path)); old = cfg['deployment_envelope']; cfg['deployment_envelope'] = env
tmp = path + '.g15deploy-tmp'
fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd, 'w') as f: json.dump(cfg, f, indent=2); f.write('\n'); f.flush(); os.fsync(f.fileno())
os.chmod(tmp, os.stat(path).st_mode & 0o777); os.chown(tmp, 0, 0)
os.replace(tmp, path); print('deployment_envelope:', old, '->', env)
PY
verify "$PROFILE"
trap - ERR
echo "installed (effective at next boot; nothing reloaded or restarted)."
echo "rollback: sudo bash $0 --rollback $STAMP"
echo "  (= cp -a $BP $PROFILE; cp -a $BA $SRCAUTH; remove $DROPIN and $VDROPIN)"
