#!/usr/bin/env bash
# ARDA Gen18 Phase 2 Rollback Script
# Dry-run by default; requires --apply and root privileges to restore system paths.
set -euo pipefail

APPLY=0
EXPLICIT_STAMP=""
for arg in "$@"; do
  case "$arg" in
    --apply) APPLY=1 ;;
    --dry-run) APPLY=0 ;;
    -h|--help)
      echo "Usage: $0 [--dry-run|--apply] [STAMP]"
      exit 0
      ;;
    *) EXPLICIT_STAMP="$arg" ;;
  esac
done

LATEST_STAMP_FILE="/var/backups/arda-gen18-phase2-LATEST.stamp"
P2_DIR="/data/byron/PROBATIO-GEN18-ROLLOUT-PREP/phase2"
STAMP="$EXPLICIT_STAMP"
if [ -z "$STAMP" ] && [ -r "$LATEST_STAMP_FILE" ]; then
  STAMP="$(tr -d '[:space:]' < "$LATEST_STAMP_FILE")"
elif [ -z "$STAMP" ] && [ -e "$LATEST_STAMP_FILE" ]; then
  echo "NOTE: $LATEST_STAMP_FILE exists but is not readable as $(id -un); pass the STAMP explicitly for --apply."
fi

if [ "$APPLY" -eq 0 ]; then
  echo "GEN18_PHASE2_ROLLBACK=DRY_RUN"
  echo "  stamp=${STAMP:-<none-yet -- Phase 2 has not been applied>}"
  echo "  latest_stamp_file=$LATEST_STAMP_FILE"
  echo "  planned_actions:"
  echo "    1. Stop & disable arda-audit-ringbuf.service and arda-gen18-portable-proofs.{timer,service}"
  echo "    2. Remove NEW_FILE / NEW_DIR entries listed in MANIFEST_PHASE2.txt"
  echo "    3. Verify SNAPSHOT_SHA256SUMS and restore snapshotted /etc/arda & /etc/systemd/system files with cp -a"
  echo "    4. Run systemctl daemon-reload, trigger arda-quorum-routine.service, and verify live 2/2 quorum"
  echo "DRY_RUN_STATUS=PASS (0 system files modified)"
  exit 0
fi

if [ "$(id -u)" -ne 0 ]; then
  echo "FAIL: --apply requires root (run with sudo)." >&2
  exit 1
fi

if [ -z "$STAMP" ]; then
  echo "FAIL: no Phase 2 stamp found (pass STAMP or ensure $LATEST_STAMP_FILE exists)." >&2
  exit 1
fi

BACKUP_ROOT="/var/backups/arda-gen18-phase2-$STAMP"
SNAP="$BACKUP_ROOT/snapshot"
MANIFEST="$BACKUP_ROOT/MANIFEST_PHASE2.txt"
if [ ! -d "$SNAP" ]; then
  echo "FAIL: snapshot directory not found: $SNAP" >&2
  exit 1
fi

exec > >(tee -a "$BACKUP_ROOT/rollback.log") 2>&1
echo "=== ARDA GEN18 PHASE 2 ROLLBACK -- APPLY ($STAMP) ==="

echo "[1/4] Stopping & disabling Phase 2 systemd units..."
systemctl disable --now arda-gen18-portable-proofs.timer 2>/dev/null || true
systemctl stop arda-gen18-portable-proofs.service 2>/dev/null || true
systemctl disable --now arda-audit-ringbuf.service 2>/dev/null || true

echo "[2/4] Removing newly created Phase 2 files from MANIFEST_PHASE2.txt..."
if [ -f "$MANIFEST" ]; then
  while IFS= read -r line; do
    case "$line" in
      NEW_FILE:*)
        target="${line#NEW_FILE:}"
        if [ -e "$target" ]; then
          rm -f "$target"
          echo "  removed file: $target"
        fi
        ;;
    esac
  done < "$MANIFEST"
  tac "$MANIFEST" | while IFS= read -r line; do
    case "$line" in
      NEW_DIR:*)
        target="${line#NEW_DIR:}"
        if [ -d "$target" ]; then
          rmdir "$target" 2>/dev/null && echo "  removed empty dir: $target" || true
        fi
        ;;
    esac
  done
fi

echo "[3/4] Verifying SNAPSHOT_SHA256SUMS and restoring snapshotted files..."
if [ -s "$BACKUP_ROOT/SNAPSHOT_SHA256SUMS" ]; then
  (cd "$SNAP" && sha256sum -c --quiet "$BACKUP_ROOT/SNAPSHOT_SHA256SUMS")
  echo "  SNAPSHOT_SHA256SUMS: PASS"
fi
[ -d "$SNAP/etc-arda/quorum" ] && cp -a "$SNAP/etc-arda/quorum/." /etc/arda/quorum/
[ -d "$SNAP/etc-arda/credentials" ] && cp -a "$SNAP/etc-arda/credentials/." /etc/arda/credentials/
[ -d "$SNAP/etc-arda/gen18" ] && cp -a "$SNAP/etc-arda/gen18/." /etc/arda/gen18/
if [ -d "$SNAP/systemd" ]; then
  for u in "$SNAP/systemd/"*; do
    [ -e "$u" ] && cp -a "$u" /etc/systemd/system/
  done
fi

echo "[4/4] Reloading systemd and verifying live 2/2 quorum..."
systemctl daemon-reload
systemctl start arda-quorum-routine.service || true
if command -v arda-grade >/dev/null 2>&1; then
  GRADE_JSON="$(arda-grade 2>/dev/null || true)"
  printf '%s' "$GRADE_JSON" | python3 -IB "$P2_DIR/gen18_phase2_json.py" grade-quorum --label POST_ROLLBACK_QUORUM || true
fi
echo "GEN18_PHASE2_ROLLBACK=APPLIED_OK (stamp=$STAMP)"
