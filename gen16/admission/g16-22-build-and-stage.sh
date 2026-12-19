#!/usr/bin/env bash
# GEN16 G4 (ROOT): Verify all 137 paths have fs-verity, build the generation-16 measured manifest
# bound to the live ring0 cgroup inode (7-day expiry), and stage it via gen15-boot-r1 projection_ctl.
#   sudo bash g16-22-build-and-stage.sh --verify-only | --dry-run | --apply
set -euo pipefail

MODE="${1:---verify-only}"
STAMP="${G16_STAMP:-$(date +%Y%m%dT%H%M%S)}"
OPHOME="$(eval echo "~${SUDO_USER:-$USER}")"
LOGDIR="${G16_LOGDIR:-$OPHOME/gen16-admission-$STAMP}"
mkdir -p "$LOGDIR/snapshots"
exec > >(tee -a "$LOGDIR/g16-22.log") 2>&1

echo "=== g16-22 ($MODE) | $(date -Iseconds) | host=$(hostname) | uid=$(id -u) ==="
echo "log: $LOGDIR/g16-22.log"

HERE="$(cd "$(dirname "$0")" && pwd)"
REL="/usr/lib/arda/releases/gen15-boot-r1"
OUT="$OPHOME/arda-gen16-prep/out"
RING="/sys/fs/cgroup/system.slice/arda-ring0.service"

preflight() {
  systemctl is-active -q arda-ring0.service || { echo "FAIL arda-ring0.service not active"; return 1; }
  test -d "$REL/arda_os" || { echo "FAIL $REL/arda_os missing"; return 1; }
  echo "ok   arda-ring0 active, scope=$(stat -c %i "$RING"), boot=$(cat /proc/sys/kernel/random/boot_id)"
  bash "$HERE/g16-21-enable-fsverity.sh" --verify-only
  python3 - "$REL/arda_os" <<'PY'
import json, subprocess, sys
r = subprocess.run(
    ["/usr/bin/python3", "-E", "-s", "-B", "-m", "backend.services.projection_ctl", "status"],
    cwd=sys.argv[1], capture_output=True, text=True,
)
if r.returncode != 0:
    print("NOTE projection_ctl status rc=", r.returncode, "(needs root)")
    sys.exit(0)
rows = json.loads(r.stdout)["transactions"]
pending = [x["txid"] for x in rows if x["phase"] not in {"COMMITTED", "ABORTED", "QUARANTINED", "RECOVERED"}]
if pending:
    sys.exit(f"FAIL pending journal rows block stage: {pending}")
print("ok   projection journal has 0 pending transactions")
PY
}

case "$MODE" in
  --verify-only)
    preflight
    ;;
  --dry-run)
    preflight
    echo "DRY-RUN would: snapshot arda_measured_generation.sqlite3, build measured-critical-v16-<stamp>.json, stage generation 16 via $REL projection_ctl, write $OUT/g16-staged.json"
    ;;
  --apply)
    [[ "$(id -u)" == 0 ]] || { echo "REFUSE: run as root (sudo)"; exit 1; }
    preflight
    install -d -m 700 -o "${SUDO_USER:-byron}" -g "${SUDO_USER:-byron}" "$OUT"
    cp -a /var/lib/arda/projection/arda_measured_generation.sqlite3 "$LOGDIR/snapshots/arda_measured_generation.sqlite3.pre"
    sha256sum /var/lib/arda/projection/arda_measured_generation.sqlite3 > "$LOGDIR/snapshots/MANIFEST"
    M="/var/lib/arda/projection/measured-critical-v16-$(date +%Y%m%d%H%M).json"
    [[ ! -e "$M" ]] || { echo "REFUSE: $M exists"; exit 1; }
    A="/var/lib/arda/projection/measured-critical.json"
    ASUM="$(sha256sum "$A" | awk '{print $1}')"
    T0="$(date +%s)"
    ( cd /usr/lib/arda/src && ARDA_SOVEREIGN_MODE=1 PYTHONPATH=/usr/lib/arda/src/arda_os \
      /usr/bin/python3 "$HERE/g16-23-build-manifest.py" "$M" )
    EL=$(( $(date +%s) - T0 ))
    echo "build took ${EL}s"
    [[ "$EL" -lt 240 ]] || { echo "REFUSE: too slow for 300s window; rerun"; exit 1; }
    [[ "$(sha256sum "$A" | awk '{print $1}')" == "$ASUM" ]] || { echo "FAIL measured-critical.json changed!"; exit 1; }
    ( cd "$REL/arda_os" && /usr/bin/python3 -E -s -B "$HERE/g16-24-stage-gen16.py" "$M" "$RING" ) | tee "$OUT/g16-stage-result.json"
    /usr/bin/python3 - "$M" "$OUT/g16-staged.json" <<'PY'
import json, sqlite3, sys
m = json.load(open(sys.argv[1]))
c = sqlite3.connect("file:/var/lib/arda/projection/arda_measured_generation.sqlite3?mode=ro", uri=True)
r = c.execute(
    "select manifest_id,generation,state,manifest_digest,cgroup_id,node_id from arda_measured_staging where manifest_id=?",
    (m["manifest_id"],),
).fetchone()
assert r and r[1] == 16 and r[2] == "staged", r
out = dict(
    zip(("manifest_id", "generation", "state", "manifest_digest", "cgroup_id", "node_id"), r),
    canonical_manifest=f"/var/lib/arda/projection/{r[0]}.json",
    staged_twin=sys.argv[1],
    cgroup_kernel_id=m["cgroup_kernel_id"],
)
json.dump(out, open(sys.argv[2], "w"), indent=2)
print("STAGED", json.dumps(out))
PY
    chown "${SUDO_USER:-byron}:${SUDO_USER:-byron}" "$OUT"/g16-stage*.json
    chmod 600 "$OUT"/g16-stage*.json
    cat > "$LOGDIR/g16-22.ROLLBACK-STAMP" <<EOF
STAMP=$STAMP
STAGED_FILE=$M
LEDGER_BACKUP=$LOGDIR/snapshots/arda_measured_generation.sqlite3.pre
NOTE=staging does not activate generation 16; live active generation remains 15 until admission X commits.
EOF
    cp -a "$LOGDIR/g16-22.ROLLBACK-STAMP" "$OPHOME/gen16-admission-ROLLBACK-STAMP-g16-22"
    echo "=== g16-22 apply DONE | next: seal request/context, run g16-50, g16-51, then g16-precheck.py ==="
    ;;
  *)
    echo "usage: $0 --verify-only | --dry-run | --apply"; exit 2 ;;
esac
