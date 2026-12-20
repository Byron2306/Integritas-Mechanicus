#!/usr/bin/env bash
# GEN17 lsm/file_open boot deployment installer (ROOT), under MEASURED GENERATION 16.
# Installs the gen17 FOEDUS object + foedus_gen17_loader into /usr/lib/arda/releases/gen17-foedus-r1, the signed
# gen17 boot envelope, points /etc/arda/production-profile.json at it, installs the gen17 Sophia effects config,
# the protected-inode populator + unit, gen17 rows helper and the grade reader with reasons 8-10.
# Effective at the NEXT boot (manual GRUB entry "Valinor TPM log-budget test"; NEVER grub-reboot).
# 0 CF leaves, no Rekor, no PCR 11 change. The Ed25519 boot-envelope signature happens before this script.
#
# Logs everything (stdout+stderr) with tee, snapshots every touched file, writes a rollback stamp.
#   sudo bash g17-71-install-gen17-boot.sh --verify-only <signed-gen17-envelope.json>
#   sudo bash g17-71-install-gen17-boot.sh --dry-run     <signed-gen17-envelope.json>
#   sudo bash g17-71-install-gen17-boot.sh --apply       <signed-gen17-envelope.json>
#   sudo bash g17-71-install-gen17-boot.sh --post-check
#   sudo bash g17-71-install-gen17-boot.sh --rollback    <STAMP|LOGDIR>
#
# --rollback restores: the gen16 boot envelope selection in production-profile.json (from the snapshot), the
#   gen16 foedus_lifecycle.py / foedus_grade_reader.py, removes the gen17 effects config (Sophia returns to
#   READ_PUBLIC + EXEC_TOOL on the next admit/refresh), disables/removes the populator unit, and prints the
#   collector/witness software-binding pins that must be restored to the gen16 deployment hash 49c78663...
set -euo pipefail

MODE="${1:-}"
ARG="${2:-}"
STAMP="${G17_STAMP:-$(date +%Y%m%dT%H%M%S)}"
OPHOME="$(eval echo "~${SUDO_USER:-$USER}")"
LOGDIR="${G17_LOGDIR:-$OPHOME/gen17-rollout-$STAMP}"
R="${G17_ROOT:-}"   # test-only prefix; empty on the real host

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
REL17="$R/usr/lib/arda/releases/gen17-foedus-r1"
REL17_BPF="$REL17/arda_os/backend/services/bpf"
PROFILE="$R/etc/arda/production-profile.json"
ENV_DIR="$R/var/lib/arda/deployment-staging/gen17-foedus-r1"
ENV_DST="$ENV_DIR/gen17-deployment.signed.json"
G16_ENV="$R/var/lib/arda/deployment-staging/gen16-boot-r1/gen16-deployment.signed.json"
FOEDUS_LIB="$R/usr/local/libexec/arda/foedus"
EFFECTS_CFG="$R/etc/arda/foedus/sophia-effects.json"
SYSTEMD_DIR="$R/etc/systemd/system"
REPIN_UNIT="arda-foedus-protected-inodes-refresh.service"
REPIN_DROPIN="20-gen17-protected-inodes-refresh.conf"
GRADE_SRC_LIVE="$R/usr/lib/arda/src/arda_os/backend/services/foedus_grade_reader.py"   # imported by /usr/bin/arda-grade
POP_UNIT="arda-foedus-protected-inodes.service"
COLLECTOR="$R/etc/arda/quorum/collector.json"
LEDGER="$R/var/lib/arda/projection/arda_measured_generation.sqlite3"
G16_DEPLOYMENT_SHA="49c78663f511e3b4c73dcfb6d6f389fe3f6da636d1094fee8deacea4a3ef5097"

SRC_BPF_C="$REPO/bpf/arda_physical_lsm.foedus-gen17.c"
SRC_BPF_O="$REPO/build-gen17/arda_physical_lsm.foedus-gen17.o"
SRC_LOADER="$REPO/build-gen17/foedus_gen17_loader"
SRC_LOADER_C="$REPO/loader/foedus_gen17_loader.c"

usage() { sed -n '2,20p' "$0"; exit 2; }
[[ -n "$MODE" ]] || usage

mkdir -p "$LOGDIR/snapshots"
exec > >(tee -a "$LOGDIR/g17-71.log") 2>&1
echo "=== g17-71 ($MODE) | $(date -Iseconds) | host=$(hostname) | boot=$(cat /proc/sys/kernel/random/boot_id) | uid=$(id -u) ==="
echo "log: $LOGDIR/g17-71.log"

need_root() { [[ "$(id -u)" == 0 || -n "$R" ]] || { echo "REFUSE: run as root"; exit 1; }; }

snapshot() {  # $1 path
  local p="$1" name
  name="$(echo "$p" | sed 's#^/##; s#/#__#g')"
  if [[ -e "$p" || -L "$p" ]]; then
    cp -a "$p" "$LOGDIR/snapshots/$name"
    printf 'PRESENT\t%s\t%s\n' "$p" "$name" >> "$LOGDIR/rollback.manifest"
  else
    printf 'ABSENT\t%s\t-\n' "$p" >> "$LOGDIR/rollback.manifest"
  fi
  echo "snapshot: $p"
}

verify_envelope() {
  local env="$1"
  [[ -r "$env" ]] || { echo "REFUSE: signed gen17 envelope required and readable: $env"; exit 2; }
  python3 - "$env" "$LEDGER" "$SRC_BPF_O" "$SRC_LOADER" <<'PY'
import hashlib, json, sqlite3, sys
env = json.load(open(sys.argv[1]))
p = env.get("deployment_fields") or env.get("payload") or env
assert p.get("generation") == 16, f"expected generation 16, got {p.get('generation')}"
assert p.get("manifest_id") == "measured-6524e9b6e6264525a57af8a4636cdda9", "manifest_id is not the live gen16 manifest"
assert p.get("manifest_digest") == "sha256:bb449535afa0cf7a1633f82088f684b51b3b769234395a2d4bc07362784356fe", "manifest_digest mismatch"
assert p.get("production_admission_authorized") is False, "boot envelope must not authorize admission"
assert "signature_b64" in env, "envelope is not signed"
bpf = "/usr/lib/arda/releases/gen17-foedus-r1/arda_os/backend/services/bpf/"
assert p.get("bpf_object_path") == bpf + "arda_physical_lsm.foedus-gen17.o", "bpf_object_path"
assert p.get("loader_path") == bpf + "foedus_gen17_loader", "loader_path"
arts = p.get("artifacts") or {}
assert not any("gen15-foedus-r1" in k for k in arts), "gen15-foedus-r1 artifacts still present"
for key, src in ((bpf + "arda_physical_lsm.foedus-gen17.o", sys.argv[3]), (bpf + "foedus_gen17_loader", sys.argv[4])):
    want = arts.get(key)
    got = hashlib.sha256(open(src, "rb").read()).hexdigest()
    assert want == got, f"built {src} sha {got} != envelope {want}"
try:
    c = sqlite3.connect(f"file:{sys.argv[2]}?mode=ro", uri=True)
    r = c.execute("select generation,state,manifest_digest from arda_measured_staging where manifest_id=?", (p["manifest_id"],)).fetchone()
    assert r and r[0] == 16 and r[2] == p["manifest_digest"], f"ledger mismatch: {r}"
    print("OK   ledger generation=16 state=", r[1])
except sqlite3.Error as e:
    print("WARN ledger not readable here:", e)
print("OK   envelope generation=16 manifest", p["manifest_id"], "gen17 object/loader hashes match local build")
PY
  # The object must carry a GPL license section or the kernel refuses it (Blocker A).
  readelf -SW "$SRC_BPF_O" | awk '{for (i=1;i<=NF;i++) if ($i=="license") f=1} END {exit !f}' \
    && [[ "$(readelf -x license "$SRC_BPF_O" | awk '/0x00000000/ {print $2}')" == 47504c00 ]] \
    && echo "OK   gen17 object license section = GPL" \
    || { echo "REFUSE: gen17 object lacks GPL license section"; exit 1; }
}

stage_sources() {
  local d="$LOGDIR/gen17-src"
  install -d -m 0755 "$d"
  install -m 0644 "$SRC_BPF_C" "$SRC_BPF_O" "$SRC_LOADER_C" "$d/"
  install -m 0755 "$SRC_LOADER" "$d/"
  echo "$d"
}

case "$MODE" in
  --verify-only)
    verify_envelope "$ARG"
    ;;
  --dry-run)
    verify_envelope "$ARG"
    echo "DRY-RUN would: snapshot $PROFILE, $FOEDUS_LIB/foedus_lifecycle.py, $FOEDUS_LIB/foedus_grade_reader.py, $EFFECTS_CFG, $SYSTEMD_DIR/$POP_UNIT, $COLLECTOR"
    echo "DRY-RUN would: stage $ENV_DST, build $REL17_BPF, set production-profile deployment_envelope -> $ENV_DST"
    echo "DRY-RUN would: install gen17 lifecycle (effects profile config), grade reader, gen17/ rows + populator, $POP_UNIT"
    echo "DRY-RUN would: write $EFFECTS_CFG profile=gen17 (Sophia READ_PUBLIC + WRITE_OWN_MEMORY + EXEC_TOOL)"
    echo "DRY-RUN collector pin now: $(python3 -c "import json;print(json.load(open('$COLLECTOR')).get('boot_deployment_fields_sha256'))" 2>/dev/null || echo unreadable)"
    python3 "$HERE/populate-protected-inodes.py" --dry-run 2>&1 | tail -3 || true
    ;;
  --apply)
    need_root
    verify_envelope "$ARG"
    : > "$LOGDIR/rollback.manifest"
    for p in "$PROFILE" "$FOEDUS_LIB/foedus_lifecycle.py" "$FOEDUS_LIB/foedus_grade_reader.py" "$EFFECTS_CFG" \
             "$SYSTEMD_DIR/$POP_UNIT" "$SYSTEMD_DIR/arda-sophia.service.d/20-gen17-protected-inodes.conf" "$COLLECTOR" \
             "$SYSTEMD_DIR/$REPIN_UNIT" "$SYSTEMD_DIR/arda-sophia-retire.service.d/$REPIN_DROPIN" \
             "$SYSTEMD_DIR/arda-sophia-foedus-refresh.service.d/$REPIN_DROPIN" "$GRADE_SRC_LIVE"; do
      snapshot "$p"
    done
    install -d -m 700 "$ENV_DIR"
    install -m 600 "$ARG" "$ENV_DST.tmp" && mv -f "$ENV_DST.tmp" "$ENV_DST"
    stage_sources >/dev/null
    SRCD="$LOGDIR/gen17-src"
    /usr/bin/python3 -I -B "$HERE/g17_boot_tree.py" build --payload "$ENV_DST" --src-dir "$SRCD" --dst-bpf "$REL17_BPF"
    cp -a "$PROFILE" "$PROFILE.bak-g17deploy-$STAMP"
    /usr/bin/python3 - "$PROFILE" "$ENV_DST" <<'PY'
import json, os, sys
path, env = sys.argv[1], sys.argv[2]
cfg = json.load(open(path))
old = cfg["deployment_envelope"]
cfg["deployment_envelope"] = env
tmp = path + ".g17deploy-tmp"
fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd, "w") as f:
    json.dump(cfg, f, indent=2); f.write("\n"); f.flush(); os.fsync(f.fileno())
os.chmod(tmp, os.stat(path).st_mode & 0o777)
os.replace(tmp, path)
print("deployment_envelope:", old, "->", env)
PY
    install -d -m 0755 "$FOEDUS_LIB/gen17"
    install -m 0644 "$REPO/gen16/foedus-sophia/foedus_lifecycle.py" "$FOEDUS_LIB/foedus_lifecycle.py"
    install -m 0644 "$REPO/gen16/foedus-sophia/foedus_grade_reader.py" "$FOEDUS_LIB/foedus_grade_reader.py"
    install -m 0644 "$REPO/gen17/file-open/foedus_file_open_rows.py" "$FOEDUS_LIB/gen17/foedus_file_open_rows.py"
    install -m 0755 "$HERE/populate-protected-inodes.py" "$FOEDUS_LIB/gen17/populate-protected-inodes.py"
    printf '{\n  "schema": "arda.foedus.sophia_effects.v1",\n  "profile": "gen17",\n  "note": "g17-71 %s: READ_PUBLIC + WRITE_OWN_MEMORY + EXEC_TOOL"\n}\n' "$STAMP" > "$EFFECTS_CFG.tmp"
    chmod 0644 "$EFFECTS_CFG.tmp" && mv -f "$EFFECTS_CFG.tmp" "$EFFECTS_CFG"
    install -m 0644 "$HERE/systemd/$POP_UNIT" "$SYSTEMD_DIR/$POP_UNIT"
    install -d -m 0755 "$SYSTEMD_DIR/arda-sophia.service.d"
    printf '# GEN17: protected inodes must be populated before Sophia is enrolled.\n[Unit]\nRequires=%s\nAfter=%s\n' "$POP_UNIT" "$POP_UNIT" \
      > "$SYSTEMD_DIR/arda-sophia.service.d/20-gen17-protected-inodes.conf"
    # GEN17 re-pin hooks (system.slice): after Sophia start/stop via the retire service, and after each refresh.
    install -m 0644 "$HERE/systemd/$REPIN_UNIT" "$SYSTEMD_DIR/$REPIN_UNIT"
    install -d -m 0755 "$SYSTEMD_DIR/arda-sophia-retire.service.d" "$SYSTEMD_DIR/arda-sophia-foedus-refresh.service.d"
    install -m 0644 "$HERE/systemd-dropins/arda-sophia-retire.service.$REPIN_DROPIN"       "$SYSTEMD_DIR/arda-sophia-retire.service.d/$REPIN_DROPIN"
    install -m 0644 "$HERE/systemd-dropins/arda-sophia-foedus-refresh.service.$REPIN_DROPIN"       "$SYSTEMD_DIR/arda-sophia-foedus-refresh.service.d/$REPIN_DROPIN"
    # arda-grade imports /usr/lib/arda/src/.../foedus_grade_reader.py; give it the reason 8-10 labels.
    if [[ -e "$GRADE_SRC_LIVE" || -n "$R" && -d "$(dirname "$GRADE_SRC_LIVE")" ]]; then
      install -m 0644 "$REPO/gen16/foedus-sophia/foedus_grade_reader.py" "$GRADE_SRC_LIVE"
    else
      echo "NOTE $GRADE_SRC_LIVE absent; arda-grade reason labels not updated"
    fi
    [[ -n "$R" ]] || { systemctl daemon-reload; systemctl enable "$POP_UNIT"; }
    cat > "$LOGDIR/g17-71.ROLLBACK-STAMP" <<RS
STAMP=$STAMP
LOGDIR=$LOGDIR
ROLLBACK=sudo bash $HERE/g17-71-install-gen17-boot.sh --rollback $LOGDIR
RS
    cp -a "$LOGDIR/g17-71.ROLLBACK-STAMP" "$OPHOME/gen17-rollout-ROLLBACK-STAMP-g17-71" 2>/dev/null || true
    echo "rollback stamp: $LOGDIR/g17-71.ROLLBACK-STAMP"
    echo "NEXT: update collector/witness software_binding pins to the new deployment hash, then reboot via GRUB 'Valinor TPM log-budget test'"
    echo "=== g17-71 apply DONE (effective next boot) ==="
    ;;
  --post-check)
    rc=0
    python3 -c "import json;print('ring0-restore generation', json.load(open('/run/arda/ring0-restore.json')).get('generation'), 'deployment', json.load(open('/run/arda/ring0-restore.json')).get('deployment_sha256'))" || rc=1
    [[ -e "$R/sys/fs/bpf/arda/foedus_protected_inode_map" ]] && echo "OK   foedus_protected_inode_map pinned (gen17 object loaded)" || { echo "FAIL foedus_protected_inode_map not pinned"; rc=1; }
    python3 "$FOEDUS_LIB/gen17/populate-protected-inodes.py" --verify || rc=1
    python3 -c "import json;print('effects profile', json.load(open('$EFFECTS_CFG')).get('profile'))" || rc=1
    /usr/bin/arda-grade > "$LOGDIR/post-check-grade.json" 2>&1 || rc=1
    python3 -c "import json;d=json.load(open('$LOGDIR/post-check-grade.json'));print('arda-grade ok', d.get('ok'), 'failures', d.get('failures'));import sys;sys.exit(0 if d.get('ok') else 1)" || rc=1
    [[ $rc == 0 ]] && echo "G17_POST_CHECK=PASS" || echo "G17_POST_CHECK=FAIL"
    exit $rc
    ;;
  --rollback)
    need_root
    [[ -n "$ARG" ]] || { echo "usage: $0 --rollback <STAMP|LOGDIR>"; exit 2; }
    RB="$ARG"; [[ -d "$RB" ]] || RB="$OPHOME/gen17-rollout-$ARG"
    [[ -f "$RB/rollback.manifest" ]] || { echo "REFUSE: rollback manifest not found in $RB"; exit 1; }
    while IFS=$'\t' read -r state path snap; do
      [[ -n "$path" ]] || continue
      if [[ "$state" == PRESENT ]]; then
        cp -a "$RB/snapshots/$snap" "$path"; echo "restored $path"
      else
        rm -f "$path"; echo "removed $path (absent before g17-71)"
      fi
    done < "$RB/rollback.manifest"
    if [[ -n "$R" ]] || python3 -c "import json,sys;sys.exit(0 if json.load(open('$PROFILE')).get('deployment_envelope')=='$G16_ENV' else 1)"; then
      echo "OK   production-profile deployment_envelope restored"
    else
      echo "WARN production-profile deployment_envelope is not $G16_ENV; check manually"
    fi
    [[ -n "$R" ]] || { systemctl disable "$POP_UNIT" 2>/dev/null || true; systemctl daemon-reload; }
    echo "Sophia effects: config removed/restored -> next admit/refresh projects gen16 READ_PUBLIC + EXEC_TOOL"
    echo "Collector/witness pins: restore /etc/arda/quorum/collector.json boot_deployment_fields_sha256 and the Acer/HF/GitHub witness software_binding pins to gen16 $G16_DEPLOYMENT_SHA (release_id gen16-boot-r1)"
    echo "Effective next boot: reboot via GRUB 'Valinor TPM log-budget test' (never grub-reboot). gen17-foedus-r1 tree and envelope are left in place (inert once unreferenced)."
    echo "=== g17-71 rollback DONE ==="
    ;;
  *) usage ;;
esac
