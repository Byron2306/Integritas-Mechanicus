#!/usr/bin/env bash
# ARDA GEN18 Wave 1 post-soak ROLLBACK -- restores the pre-cutover snapshot.
#
#   bash wave1_post_soak_rollback.sh [--dry-run] [STAMP]
#   sudo bash wave1_post_soak_rollback.sh --apply [STAMP]      # STAMP defaults to LATEST.stamp
#
# Steps (--apply):
#   1. stop arda-audit-ringbuf.service
#   2. verify SNAPSHOT_SHA256SUMS, restore the unit and every snapshotted gen18 file,
#      remove reader/daemon files that did not exist before the cutover
#   3. detach the Gen18 LSM links that THIS cutover pinned (only pins recorded "absent" before),
#      remove Gen18-only map pins recorded "absent" before (never arda_quorum_state_map if it existed)
#   4. systemctl daemon-reload; restore the unit's previous enabled/active state
#   5. verify arda-grade (wave1_grade_check.py)
set -euo pipefail

W1_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GEN18_DST="/usr/local/libexec/arda/foedus/gen18"
UNIT_DST="/etc/systemd/system/arda-audit-ringbuf.service"
UNIT_NAME="arda-audit-ringbuf.service"
PIN_ROOT="/sys/fs/bpf/arda"
LATEST_STAMP_FILE="/var/backups/arda-gen18-wave1-cutover-LATEST.stamp"
BACKUP_PREFIX="/var/backups/arda-gen18-wave1-cutover-"

APPLY=0
STAMP=""
for arg in "$@"; do
  case "$arg" in
    --apply) APPLY=1 ;;
    --dry-run) APPLY=0 ;;
    -h|--help) echo "usage: $0 [--dry-run|--apply] [STAMP]"; exit 0 ;;
    *) STAMP="$arg" ;;
  esac
done
if [ -z "$STAMP" ] && [ -r "$LATEST_STAMP_FILE" ]; then
  STAMP="$(tr -d '[:space:]' < "$LATEST_STAMP_FILE")"
fi

if [ "$APPLY" -eq 0 ]; then
  echo "WAVE1_ROLLBACK=DRY_RUN stamp=${STAMP:-<none -- Wave 1 cutover has not been applied>}"
  echo "  planned_actions:"
  echo "    1. Stop $UNIT_NAME"
  echo "    2. Verify SNAPSHOT_SHA256SUMS; restore $UNIT_DST and $GEN18_DST from snapshot; remove NEW_FILE entries"
  echo "    3. Detach Gen18 LSM link pins created by the cutover; remove Gen18-only map pins created by the cutover"
  echo "    4. systemctl daemon-reload; restore previous unit enabled/active state"
  echo "    5. arda-grade gate"
  echo "DRY_RUN_STATUS=PASS (0 system files modified)"
  exit 0
fi

if [ "$(id -u)" -ne 0 ]; then
  echo "FAIL: --apply requires root (run with sudo)." >&2
  exit 1
fi
if [ -z "$STAMP" ]; then
  echo "FAIL: no Wave 1 cutover stamp (pass STAMP or ensure $LATEST_STAMP_FILE exists)." >&2
  exit 1
fi
BK="${BACKUP_PREFIX}${STAMP}"
SNAP="$BK/snapshot"
[ -d "$SNAP" ] || { echo "FAIL: snapshot not found: $SNAP" >&2; exit 1; }
mkdir -p "$BK/receipts"
exec > >(tee -a "$BK/rollback.log") 2>&1
echo "=== ARDA GEN18 WAVE 1 ROLLBACK -- APPLY ($STAMP) $(date -u +%Y-%m-%dT%H:%M:%SZ) ==="
RC=0

echo "[1/5] Stopping $UNIT_NAME..."
systemctl stop "$UNIT_NAME" 2>/dev/null || true
echo "  unit_active=$(systemctl is-active "$UNIT_NAME" 2>/dev/null || true)"

echo "[2/5] Verifying snapshot and restoring files..."
if [ -s "$BK/SNAPSHOT_SHA256SUMS" ]; then
  if (cd "$SNAP" && sha256sum -c --quiet "$BK/SNAPSHOT_SHA256SUMS"); then echo "  SNAPSHOT_SHA256SUMS: PASS"; else echo "  SNAPSHOT_SHA256SUMS: FAIL" >&2; RC=1; fi
fi
if [ -f "$SNAP/systemd/arda-audit-ringbuf.service" ]; then
  cp -a "$SNAP/systemd/arda-audit-ringbuf.service" "$UNIT_DST" && echo "  restored $UNIT_DST"
elif grep -q "^ABSENT:$UNIT_DST" "$BK/MANIFEST.txt" 2>/dev/null; then
  rm -f "$UNIT_DST" && echo "  removed $UNIT_DST (absent before cutover)"
fi
if [ -d "$SNAP/gen18/gen18" ]; then
  cp -a "$SNAP/gen18/gen18/." "$GEN18_DST/" && echo "  restored $GEN18_DST/ from snapshot"
fi
if grep -q "^NEW_FILE:$GEN18_DST/arda_ringbuf_reader$" "$BK/MANIFEST.txt" 2>/dev/null; then
  rm -f "$GEN18_DST/arda_ringbuf_reader" && echo "  removed $GEN18_DST/arda_ringbuf_reader"
fi
if grep -q "^NEW_FILE:$GEN18_DST/arda_ringbuf_daemon.sh$" "$BK/MANIFEST.txt" 2>/dev/null; then
  rm -f "$GEN18_DST/arda_ringbuf_daemon.sh" && echo "  removed $GEN18_DST/arda_ringbuf_daemon.sh"
fi

echo "[3/5] Detaching Gen18 LSM links / removing Gen18-only pins created by this cutover..."
PIN_STATE="$BK/receipts/bpf-pins-before.state"
was_absent() { grep -q "^absent $1$" "$PIN_STATE" 2>/dev/null; }
# Links first: unpinning the last reference detaches the stacked Gen18 LSM program.
for n in foedus_gen18_inode_unlink_link foedus_gen18_inode_rename_link foedus_gen15_bprm_link foedus_gen15_file_open_link; do
  if was_absent "$n" && [ -e "$PIN_ROOT/$n" ]; then
    rm -f "$PIN_ROOT/$n" && echo "  unpinned link $PIN_ROOT/$n" || { echo "  FAIL unpin $n" >&2; RC=1; }
  fi
done
for n in arda_audit_ringbuf arda_audit_seq arda_audit_loss_counters arda_quorum_state_map arda_boot_id_map arda_protected_map_ids arda_mmap_enforce_mode; do
  if was_absent "$n" && [ -e "$PIN_ROOT/$n" ]; then
    rm -f "$PIN_ROOT/$n" && echo "  unpinned map $PIN_ROOT/$n" || { echo "  FAIL unpin $n" >&2; RC=1; }
  fi
done
ls -la "$PIN_ROOT" > "$BK/receipts/bpf-pins-after-rollback.txt" 2>&1 || true

echo "[4/5] Reloading systemd and restoring previous unit state..."
systemctl daemon-reload
if grep -q "^unit_enabled_before=enabled" "$BK/MANIFEST.txt" 2>/dev/null; then
  systemctl enable "$UNIT_NAME" >/dev/null 2>&1 || true
fi
echo "  unit_enabled=$(systemctl is-enabled "$UNIT_NAME" 2>/dev/null || true) unit_active=$(systemctl is-active "$UNIT_NAME" 2>/dev/null || true)"

echo "[5/5] Verifying arda-grade after rollback..."
arda-grade > "$BK/receipts/post-rollback-arda-grade.json" 2>"$BK/receipts/post-rollback-arda-grade.stderr" || true
if python3 -IB "$W1_DIR/wave1_grade_check.py" --label POST_ROLLBACK_GRADE --file "$BK/receipts/post-rollback-arda-grade.json"; then
  :
else
  echo "  WARNING: arda-grade gate not PASS after rollback; inspect $BK/receipts/post-rollback-arda-grade.json" >&2
  RC=1
fi
if [ "$RC" -eq 0 ]; then echo "WAVE1_ROLLBACK=DONE stamp=$STAMP"; else echo "WAVE1_ROLLBACK=DONE_WITH_WARNINGS stamp=$STAMP"; fi
echo "BACKUP_AND_ROLLBACK=$BK"
exit "$RC"
