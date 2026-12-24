#!/usr/bin/env bash
# ARDA GEN18 Wave 1 (audit ringbuf) POST-SOAK cutover -- snapshotted, logged, rollback-stamped.
#
#   bash wave1_post_soak_cutover.sh                 # dry-run (default): prints plan, writes nothing
#   sudo bash wave1_post_soak_cutover.sh --apply    # live cutover (root), only after the soak ends
#
# SOAK GUARD: refuses --apply before 2026-12-24T08:16:03Z (Thu 24 Dec 2026 10:16:03 SAST),
# the end of the Gen18 R1 72h qualification epoch, unless --force-override-soak is given.
#
# On --apply:
#   1. snapshot + log everything into /var/backups/arda-gen18-wave1-cutover-<STAMP>/ and save ROLLBACK-STAMP
#   2. foedus_gen18_loader check-offline (userspace ELF/topology check; loads nothing)
#   3. pre-cutover arda-grade gate (ok, 12/12 HW, 7/7 SW, 2/2 green enforcing quorum)
#   4. install arda_ringbuf_consumer.py, arda_ringbuf_reader, arda_ringbuf_daemon.sh, arda-audit-ringbuf.service
#   5. foedus_gen18_loader cutover (loads Gen18 object, pins arda_audit_ringbuf, stacks 4 LSM hooks)
#   6. systemctl daemon-reload && start arda-audit-ringbuf.service
#   7. post-cutover arda-grade gate; ANY failure after step 4 triggers AUTOMATIC ROLLBACK
set -euo pipefail

W1_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SOAK_END_UTC="2026-12-24T08:16:03Z"
SOAK_END_EPOCH="$(date -u -d "$SOAK_END_UTC" +%s)"
GEN18_DST="/usr/local/libexec/arda/foedus/gen18"
UNIT_DST="/etc/systemd/system/arda-audit-ringbuf.service"
UNIT_NAME="arda-audit-ringbuf.service"
PIN_ROOT="/sys/fs/bpf/arda"
RINGBUF_PIN="$PIN_ROOT/arda_audit_ringbuf"
LOADER="$W1_DIR/offline-build/foedus_gen18_loader"
BPF_OBJ="$W1_DIR/offline-build/arda_physical_lsm.foedus-gen18.o"
LATEST_STAMP_FILE="/var/backups/arda-gen18-wave1-cutover-LATEST.stamp"
BACKUP_PREFIX="/var/backups/arda-gen18-wave1-cutover-"

APPLY=0
FORCE=0
for arg in "$@"; do
  case "$arg" in
    --apply) APPLY=1 ;;
    --dry-run) APPLY=0 ;;
    --force-override-soak) FORCE=1 ;;
    -h|--help) echo "usage: $0 [--dry-run|--apply] [--force-override-soak]"; exit 0 ;;
    *) echo "usage: $0 [--dry-run|--apply] [--force-override-soak]" >&2; exit 2 ;;
  esac
done

NOW_EPOCH="$(date -u +%s)"
NOW_UTC="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
SOAK_OVER=0
[ "$NOW_EPOCH" -ge "$SOAK_END_EPOCH" ] && SOAK_OVER=1

echo "=== ARDA GEN18 WAVE 1 POST-SOAK CUTOVER ==="
echo "now_utc=$NOW_UTC soak_end_utc=$SOAK_END_UTC (Thu 24 Dec 2026 10:16:03 SAST) soak_over=$SOAK_OVER force_override_soak=$FORCE"
echo "package=$W1_DIR"

echo "--- package seal ---"
if (cd "$W1_DIR" && sha256sum -c --quiet SHA256SUMS); then
  echo "PACKAGE_SEAL=PASS"
else
  echo "PACKAGE_SEAL=FAIL" >&2
  [ "$APPLY" -eq 1 ] && exit 1
fi

if [ "$APPLY" -eq 0 ]; then
  echo "WAVE1_CUTOVER=DRY_RUN (0 system files modified, 0 BPF operations, 0 services touched)"
  if [ "$SOAK_OVER" -eq 0 ] && [ "$FORCE" -eq 0 ]; then
    echo "SOAK_GUARD: --apply would be REFUSED now (before $SOAK_END_UTC) without --force-override-soak"
  else
    echo "SOAK_GUARD: --apply permitted now"
  fi
  cat <<EOF
planned_actions_on_--apply:
  1. STAMP=\$(date -u +%Y%m%dT%H%M%SZ); BK=${BACKUP_PREFIX}\$STAMP
     snapshot: $UNIT_DST, $GEN18_DST/ (recursive), pinned-name listing of $PIN_ROOT,
               systemctl status/cat of $UNIT_NAME, pre-cutover arda-grade JSON, boot_id, uname
     seal BK/SNAPSHOT_SHA256SUMS, write BK/ROLLBACK-STAMP, record $LATEST_STAMP_FILE
  2. $LOADER check-offline $BPF_OBJ
  3. pre-cutover arda-grade gate (wave1_grade_check.py)
  4. install -m 0755 arda_ringbuf_consumer.py arda_ringbuf_reader arda_ringbuf_daemon.sh -> $GEN18_DST/
     install -m 0644 arda-audit-ringbuf.service -> $UNIT_DST ; systemctl daemon-reload
  5. $LOADER cutover $BPF_OBJ --pin-root $PIN_ROOT --expect-mode scoped_strict
  6. systemctl start $UNIT_NAME ; check active + $RINGBUF_PIN present + archive verify
  7. post-cutover arda-grade gate; on any failure: automatic rollback via wave1_post_soak_rollback.sh --apply \$STAMP
rollback_cmd=sudo bash $W1_DIR/wave1_post_soak_rollback.sh --apply <STAMP>
EOF
  echo "DRY_RUN_STATUS=PASS"
  exit 0
fi

# ---------------- APPLY ----------------
if [ "$SOAK_OVER" -eq 0 ] && [ "$FORCE" -eq 0 ]; then
  echo "REFUSE: Gen18 R1 72h soak is still running until $SOAK_END_UTC (Thu 24 Dec 2026 10:16:03 SAST)." >&2
  echo "        Re-run after the soak ends, or pass --force-override-soak explicitly." >&2
  exit 3
fi
if [ "$SOAK_OVER" -eq 0 ]; then
  echo "WARNING: --force-override-soak given; proceeding during the active soak." >&2
fi
if [ "$(id -u)" -ne 0 ]; then
  echo "FAIL: --apply requires root (run with sudo)." >&2
  exit 1
fi

for f in arda_ringbuf_consumer.py arda_ringbuf_daemon.sh arda-audit-ringbuf.service offline-build/arda_ringbuf_reader \
         wave1_post_soak_rollback.sh wave1_grade_check.py offline-build/foedus_gen18_loader offline-build/arda_physical_lsm.foedus-gen18.o; do
  [ -e "$W1_DIR/$f" ] || { echo "FAIL: missing package file $W1_DIR/$f" >&2; exit 1; }
done

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
BK="${BACKUP_PREFIX}${STAMP}"
SNAP="$BK/snapshot"
mkdir -p "$SNAP/systemd" "$SNAP/gen18" "$BK/receipts"
exec > >(tee -a "$BK/cutover.log") 2>&1
echo "=== APPLY STAMP=$STAMP BACKUP=$BK ==="

echo "=== [1/7] SNAPSHOT & ROLLBACK STAMP ==="
MAN="$BK/MANIFEST.txt"
: > "$MAN"
if [ -e "$UNIT_DST" ]; then cp -a "$UNIT_DST" "$SNAP/systemd/"; echo "EXISTED:$UNIT_DST" >> "$MAN"; else echo "ABSENT:$UNIT_DST" >> "$MAN"; fi
if [ -d "$GEN18_DST" ]; then cp -a "$GEN18_DST" "$SNAP/gen18/"; echo "EXISTED:$GEN18_DST" >> "$MAN"; else echo "ABSENT:$GEN18_DST" >> "$MAN"; fi
for n in arda_ringbuf_reader arda_ringbuf_daemon.sh; do
  [ -e "$GEN18_DST/$n" ] && echo "EXISTED:$GEN18_DST/$n" >> "$MAN" || echo "NEW_FILE:$GEN18_DST/$n" >> "$MAN"
done
echo "unit_enabled_before=$(systemctl is-enabled "$UNIT_NAME" 2>/dev/null || true)" >> "$MAN"
echo "unit_active_before=$(systemctl is-active "$UNIT_NAME" 2>/dev/null || true)" >> "$MAN"
systemctl cat "$UNIT_NAME" > "$BK/receipts/unit-before.txt" 2>&1 || true
systemctl status "$UNIT_NAME" --no-pager > "$BK/receipts/unit-status-before.txt" 2>&1 || true
ls -la "$PIN_ROOT" > "$BK/receipts/bpf-pins-before.txt" 2>&1 || true
PIN_STATE="$BK/receipts/bpf-pins-before.state"
: > "$PIN_STATE"
for n in arda_audit_ringbuf arda_audit_seq arda_audit_loss_counters foedus_gen15_bprm_link foedus_gen15_file_open_link \
         foedus_gen18_inode_unlink_link foedus_gen18_inode_rename_link arda_quorum_state_map arda_boot_id_map \
         arda_protected_map_ids arda_mmap_enforce_mode; do
  if [ -e "$PIN_ROOT/$n" ]; then echo "present $n" >> "$PIN_STATE"; else echo "absent $n" >> "$PIN_STATE"; fi
done
cat "$PIN_STATE"
cat /proc/sys/kernel/random/boot_id > "$BK/receipts/boot_id.txt" 2>/dev/null || true
uname -a > "$BK/receipts/uname.txt" 2>/dev/null || true
ps -eo pid,user,args | grep -E "loader|coordinated_loader" | grep -v grep > "$BK/receipts/loader-procs-before.txt" || true
arda-grade > "$BK/receipts/pre-cutover-arda-grade.json" 2>"$BK/receipts/pre-cutover-arda-grade.stderr" || true
(cd "$SNAP" && find . -type f -print0 | sort -z | xargs -0 -r sha256sum) > "$BK/SNAPSHOT_SHA256SUMS"
cat > "$BK/ROLLBACK-STAMP" <<EOF
STAMP=$STAMP
BACKUP=$BK
SNAPSHOT=$SNAP
CREATED_UTC=$(date -u +%Y-%m-%dT%H:%M:%SZ)
ROLLBACK_CMD=sudo bash $W1_DIR/wave1_post_soak_rollback.sh --apply $STAMP
EOF
printf '%s\n' "$STAMP" > "$LATEST_STAMP_FILE"
echo "ROLLBACK_STAMP saved: $BK/ROLLBACK-STAMP"
cat "$BK/ROLLBACK-STAMP"

rollback_now() {
  echo "CRITICAL: $1 -- triggering AUTOMATIC ROLLBACK from $BK" >&2
  bash "$W1_DIR/wave1_post_soak_rollback.sh" --apply "$STAMP" || echo "ROLLBACK reported errors; inspect $BK" >&2
  echo "WAVE1_CUTOVER=ROLLED_BACK stamp=$STAMP"
  echo "BACKUP_AND_ROLLBACK=$BK"
  exit 1
}

echo "=== [2/7] LOADER OFFLINE TOPOLOGY CHECK ==="
if "$LOADER" check-offline "$BPF_OBJ"; then echo "CHECK_OFFLINE=PASS"; else rollback_now "check-offline failed"; fi

echo "=== [3/7] PRE-CUTOVER ARDA-GRADE GATE ==="
if python3 -IB "$W1_DIR/wave1_grade_check.py" --label PRE_CUTOVER_GRADE --file "$BK/receipts/pre-cutover-arda-grade.json"; then
  :
else
  echo "FAIL: pre-cutover arda-grade gate failed; nothing installed, nothing loaded." >&2
  echo "WAVE1_CUTOVER=ABORTED_PRECHECK stamp=$STAMP"
  echo "BACKUP_AND_ROLLBACK=$BK"
  exit 1
fi
if grep -q "^present arda_audit_ringbuf" "$PIN_STATE"; then
  echo "NOTE: $RINGBUF_PIN already present before cutover."
fi
if grep -q "^present foedus_gen15_bprm_link" "$PIN_STATE" || grep -q "^present foedus_gen18_inode_unlink_link" "$PIN_STATE"; then
  echo "FAIL: Gen18 link pins already exist; cutover would refuse. Nothing changed." >&2
  echo "WAVE1_CUTOVER=ABORTED_PRECHECK stamp=$STAMP"
  exit 1
fi

echo "=== [4/7] INSTALL CONSUMER, READER, DAEMON, UNIT ==="
install -d -m 0755 -o root -g root "$GEN18_DST"
install -m 0755 -o root -g root "$W1_DIR/arda_ringbuf_consumer.py" "$GEN18_DST/arda_ringbuf_consumer.py" || rollback_now "install consumer failed"
install -m 0755 -o root -g root "$W1_DIR/offline-build/arda_ringbuf_reader" "$GEN18_DST/arda_ringbuf_reader" || rollback_now "install reader failed"
install -m 0755 -o root -g root "$W1_DIR/arda_ringbuf_daemon.sh" "$GEN18_DST/arda_ringbuf_daemon.sh" || rollback_now "install daemon failed"
install -m 0644 -o root -g root "$W1_DIR/arda-audit-ringbuf.service" "$UNIT_DST" || rollback_now "install unit failed"
install -d -m 0750 -o root -g root /var/lib/arda/foedus/archive || rollback_now "archive dir create failed"
systemctl daemon-reload
sha256sum "$GEN18_DST/arda_ringbuf_consumer.py" "$GEN18_DST/arda_ringbuf_reader" "$GEN18_DST/arda_ringbuf_daemon.sh" "$UNIT_DST"

echo "=== [5/7] GEN18 LOADER CUTOVER (pins arda_audit_ringbuf, stacks 4 LSM hooks) ==="
if "$LOADER" cutover "$BPF_OBJ" --pin-root "$PIN_ROOT" --expect-mode scoped_strict; then
  echo "LOADER_CUTOVER=PASS"
else
  rollback_now "foedus_gen18_loader cutover failed"
fi
ls -la "$PIN_ROOT" > "$BK/receipts/bpf-pins-after-cutover.txt" 2>&1 || true
[ -e "$RINGBUF_PIN" ] || rollback_now "$RINGBUF_PIN not present after cutover"

echo "=== [6/7] START $UNIT_NAME ==="
systemctl start "$UNIT_NAME" || rollback_now "failed to start $UNIT_NAME"
sleep 3
ACTIVE="$(systemctl is-active "$UNIT_NAME" 2>/dev/null || true)"
echo "unit_active=$ACTIVE"
systemctl status "$UNIT_NAME" --no-pager > "$BK/receipts/unit-status-after.txt" 2>&1 || true
journalctl -u "$UNIT_NAME" --no-pager -n 50 > "$BK/receipts/unit-journal-after.txt" 2>&1 || true
[ "$ACTIVE" = "active" ] || rollback_now "$UNIT_NAME is not active ($ACTIVE)"
if python3 -IB "$GEN18_DST/arda_ringbuf_consumer.py" verify --archive-dir /var/lib/arda/foedus/archive \
     > "$BK/receipts/archive-verify-after.json" 2>&1; then
  echo "ARCHIVE_VERIFY=PASS"
else
  rollback_now "archive verify failed"
fi

echo "=== [7/7] POST-CUTOVER ARDA-GRADE GATE ==="
arda-grade > "$BK/receipts/post-cutover-arda-grade.json" 2>"$BK/receipts/post-cutover-arda-grade.stderr" || true
if python3 -IB "$W1_DIR/wave1_grade_check.py" --label POST_CUTOVER_GRADE --file "$BK/receipts/post-cutover-arda-grade.json"; then
  echo "WAVE1_CUTOVER=APPLIED stamp=$STAMP"
  echo "BACKUP_AND_ROLLBACK=$BK"
  echo "rollback_cmd=sudo bash $W1_DIR/wave1_post_soak_rollback.sh --apply $STAMP"
  exit 0
fi
rollback_now "post-cutover arda-grade gate failed (need ok=True, 12/12 HW, 7/7 SW, 2/2 green enforcing quorum)"
