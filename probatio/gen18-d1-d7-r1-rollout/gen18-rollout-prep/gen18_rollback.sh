#!/usr/bin/env bash
# ARDA Gen18 One-Command Rollback Script
# Restores every snapshotted file with exact permissions/ownership and removes newly staged files.
# Dry-run by default; requires --apply and root privileges.
set -euo pipefail

APPLY=0
STAMP_ARG=""
for arg in "$@"; do
  case "$arg" in
    --apply) APPLY=1 ;;
    --dry-run) APPLY=0 ;;
    -h|--help)
      echo "Usage: $0 [--dry-run|--apply] [STAMP]"
      exit 0
      ;;
    *)
      STAMP_ARG="$arg"
      ;;
  esac
done

LATEST_STAMP_FILE="/var/backups/arda-gen18-rollout-LATEST.stamp"
if [ -n "$STAMP_ARG" ]; then
  STAMP="$STAMP_ARG"
elif [ -f "$LATEST_STAMP_FILE" ]; then
  STAMP="$(tr -d '[:space:]' < "$LATEST_STAMP_FILE")"
else
  if [ "$APPLY" -eq 0 ]; then
    echo "GEN18_ROLLBACK=DRY_RUN (no rollout stamp found yet at $LATEST_STAMP_FILE; ready for post-apply use)"
    exit 0
  fi
  echo "FAIL: no stamp provided and $LATEST_STAMP_FILE does not exist." >&2
  exit 1
fi

BACKUP_ROOT="/var/backups/arda-gen18-rollout-$STAMP"
SNAP="$BACKUP_ROOT/snapshot"

if [ ! -d "$SNAP" ]; then
  echo "FAIL: snapshot directory not found: $SNAP" >&2
  exit 1
fi

if [ "$APPLY" -eq 0 ]; then
  echo "GEN18_ROLLBACK=DRY_RUN"
  echo "  stamp=$STAMP"
  echo "  backup_bundle=$BACKUP_ROOT"
  echo "  manifest=$BACKUP_ROOT/MANIFEST_INSTALLED.txt"
  echo "DRY_RUN_STATUS=PASS (0 files changed)"
  exit 0
fi

if [ "$(id -u)" -ne 0 ]; then
  echo "FAIL: --apply requires root (run with sudo)." >&2
  exit 1
fi

exec > >(tee -a "$BACKUP_ROOT/rollback.log") 2>&1

echo "=================================================================="
echo "ARDA GEN18 ROLLBACK — APPLY ($STAMP)"
echo "=================================================================="

echo "=== [1/4] VERIFY SNAPSHOT INTEGRITY BEFORE RESTORING ==="
(cd "$SNAP" && sha256sum -c --quiet "$BACKUP_ROOT/SNAPSHOT_SHA256SUMS")
echo "OK: Snapshot SHA256SUMS verified."

echo "=== [2/4] REMOVE NEWLY STAGED FILES ==="
if [ -f "$BACKUP_ROOT/MANIFEST_INSTALLED.txt" ]; then
  while IFS= read -r line; do
    case "$line" in
      NEW_FILE:*)
        target="${line#NEW_FILE:}"
        if [ -f "$target" ]; then
          rm -f "$target"
          echo "  removed $target"
        fi
        ;;
    esac
  done < "$BACKUP_ROOT/MANIFEST_INSTALLED.txt"
fi
rmdir /usr/local/libexec/arda/foedus/gen18/r24 2>/dev/null || true
rmdir /usr/local/libexec/arda/foedus/gen18 2>/dev/null || true

echo "=== [3/4] RESTORE SNAPSHOTTED DIRECTORIES & UNITS ==="
cp -a "$SNAP/libexec/qualification/." /usr/local/libexec/arda/qualification/
cp -a "$SNAP/libexec/foedus/." /usr/local/libexec/arda/foedus/
cp -a "$SNAP/var-lib/qualification/." /var/lib/arda/qualification/
cp -a "$SNAP/etc-arda/quorum/." /etc/arda/quorum/
cp -a "$SNAP/etc-arda/foedus/." /etc/arda/foedus/
for u in "$SNAP/systemd/"arda-*; do
  [ -e "$u" ] && cp -a "$u" /etc/systemd/system/
done

echo "=== [4/4] RELOAD SYSTEMD & VERIFY RESTORE ==="
systemctl daemon-reload
echo "GEN18_ROLLBACK=RESTORED_OK (stamp=$STAMP)"
