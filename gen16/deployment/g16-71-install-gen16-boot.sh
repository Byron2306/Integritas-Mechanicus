#!/usr/bin/env bash
# GEN16 boot deployment installer (ROOT): installs gen16-boot-r1 tree, signed deployment envelope,
# arda-ring0.service.d/99z-gen16-boot.conf, arda-ring0-verify.service.d/99z-gen16-boot.conf, and
# atomically updates /etc/arda/production-profile.json.
# Logs everything with tee, snapshots every touched file, writes a rollback stamp.
#   sudo bash g16-71-install-gen16-boot.sh --verify-only <signed-envelope.json>
#   sudo bash g16-71-install-gen16-boot.sh --dry-run     <signed-envelope.json>
#   sudo bash g16-71-install-gen16-boot.sh --apply       <signed-envelope.json>
#   sudo bash g16-71-install-gen16-boot.sh --rollback    <STAMP>
set -euo pipefail

MODE="${1:---verify-only}"
ARG="${2:-}"
STAMP="${G16_STAMP:-$(date +%Y%m%dT%H%M%S)}"
OPHOME="$(eval echo "~${SUDO_USER:-$USER}")"
LOGDIR="${G16_LOGDIR:-$OPHOME/gen16-deployment-$STAMP}"
mkdir -p "$LOGDIR/snapshots"
exec > >(tee -a "$LOGDIR/g16-71.log") 2>&1

echo "=== g16-71 ($MODE) | $(date -Iseconds) | host=$(hostname) | uid=$(id -u) ==="
echo "log: $LOGDIR/g16-71.log"

HERE="$(cd "$(dirname "$0")" && pwd)"
REL16="/usr/lib/arda/releases/gen16-boot-r1"
PROFILE="/etc/arda/production-profile.json"
ENV_DIR="/var/lib/arda/deployment-staging/gen16-boot-r1"
ENV_DST="$ENV_DIR/gen16-deployment.signed.json"
DROPIN="/etc/systemd/system/arda-ring0.service.d/99z-gen16-boot.conf"
VDD="/etc/systemd/system/arda-ring0-verify.service.d"
VDROPIN="$VDD/99z-gen16-boot.conf"

if [[ "$MODE" == --rollback ]]; then
  [[ "$(id -u)" == 0 ]] || { echo "REFUSE: run as root"; exit 1; }
  [[ -n "$ARG" ]] || { echo "usage: $0 --rollback <STAMP>"; exit 2; }
  BP="$PROFILE.bak-g16deploy-$ARG"
  [[ -f "$BP" ]] || { echo "REFUSE: backup not found: $BP"; exit 1; }
  cp -a "$BP" "$PROFILE"
  rm -f "$DROPIN" "$VDROPIN"
  echo "ROLLED BACK $PROFILE from $BP and removed $DROPIN + $VDROPIN (effective next boot)"
  exit 0
fi

[[ -r "$ARG" ]] || { echo "REFUSE: signed envelope path required and readable"; exit 2; }

verify_envelope() {
  python3 - "$1" <<'PY'
import json, sqlite3, sys
env = json.load(open(sys.argv[1]))
p = env.get("payload") or env
assert p.get("generation") == 16, f"expected generation 16, got {p.get('generation')}"
assert p.get("production_admission_authorized") is False, "boot envelope must not authorize admission"
c = sqlite3.connect("file:/var/lib/arda/projection/arda_measured_generation.sqlite3?mode=ro", uri=True)
r = c.execute("select generation,state,manifest_digest,node_id from arda_measured_staging where manifest_id=?", (p["manifest_id"],)).fetchone()
assert r and r[0] == 16 and r[1] in ("staged", "active") and r[2] == p["manifest_digest"], f"ledger mismatch: {r}"
print("OK   envelope generation=16 manifest_id=", p["manifest_id"], "ledger_state=", r[1])
PY
}

case "$MODE" in
  --verify-only)
    verify_envelope "$ARG"
    ;;
  --dry-run)
    verify_envelope "$ARG"
    echo "DRY-RUN would: stage $ENV_DST, build $REL16, snapshot $PROFILE and $VDD, install $DROPIN and $VDROPIN, update $PROFILE, write rollback stamp"
    ;;
  --apply)
    [[ "$(id -u)" == 0 ]] || { echo "REFUSE: run as root"; exit 1; }
    verify_envelope "$ARG"
    install -d -m 700 -o root -g root "$ENV_DIR"
    install -m 600 -o root -g root "$ARG" "$ENV_DST.tmp" && mv -f "$ENV_DST.tmp" "$ENV_DST"
    /usr/bin/python3 -I -B "$HERE/g16_boot_tree.py" build --payload "$ENV_DST"
    BP="$PROFILE.bak-g16deploy-$STAMP"
    cp -a "$PROFILE" "$BP"
    cp -a "$PROFILE" "$LOGDIR/snapshots/production-profile.json.pre"
    if [[ -d "$VDD" ]]; then cp -a "$VDD" "$LOGDIR/snapshots/arda-ring0-verify.service.d.pre"; fi
    umask 022
    printf '# GEN16 boot deployment (g16-71, %s).\n[Service]\nWorkingDirectory=%s/arda_os\n' "$STAMP" "$REL16" > "$DROPIN.tmp"
    mv -f "$DROPIN.tmp" "$DROPIN"
    install -d -m 755 -o root -g root "$VDD"
    printf '# GEN16 boot verify drop-in (g16-71, %s).\n[Service]\nWorkingDirectory=%s/arda_os\nEnvironment=PYTHONPATH=%s/arda_os\n' "$STAMP" "$REL16" "$REL16" > "$VDROPIN.tmp"
    mv -f "$VDROPIN.tmp" "$VDROPIN"
    /usr/bin/python3 - "$PROFILE" "$ENV_DST" <<'PY'
import json, os, sys
path, env = sys.argv[1], sys.argv[2]
cfg = json.load(open(path))
old = cfg["deployment_envelope"]
cfg["deployment_envelope"] = env
tmp = path + ".g16deploy-tmp"
fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd, "w") as f:
    json.dump(cfg, f, indent=2); f.write("\n"); f.flush(); os.fsync(f.fileno())
os.chmod(tmp, os.stat(path).st_mode & 0o777); os.chown(tmp, 0, 0)
os.replace(tmp, path)
print("deployment_envelope:", old, "->", env)
PY
    cat > "$LOGDIR/g16-71.ROLLBACK-STAMP" <<EOF
STAMP=$STAMP
ROLLBACK=sudo bash $HERE/g16-71-install-gen16-boot.sh --rollback $STAMP
EOF
    cp -a "$LOGDIR/g16-71.ROLLBACK-STAMP" "$OPHOME/gen16-deployment-ROLLBACK-STAMP-g16-71"
    echo "=== g16-71 apply DONE (effective next boot; reboot into GRUB entry: Valinor TPM log-budget test — NEVER grub-reboot) ==="
    ;;
  *)
    echo "usage: $0 --verify-only|--dry-run|--apply <envelope.json> | --rollback <STAMP>"; exit 2 ;;
esac
