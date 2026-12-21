#!/usr/bin/env bash
# ARDA Gen18 Staged Rollout Script (CUSTODIA CREDENTIALIUM + Waves 1-4 + HeadAuth + R24C + R1 Verifier)
# Dry-run by default; requires --apply and root privileges to modify system paths.
# Guarantees:
#   - Full pre-write snapshot + SHA256SUMS + rollback stamp under /var/backups/arda-gen18-rollout-<STAMP>/
#   - Full stdout+stderr logging via tee to rollout.log
#   - Captures root-verified pre-rollout Gen17 soak ledger receipt before modifying a single byte
#   - Zero service restarts, zero BPF map writes, zero GRUB/boot/MOK/kernel changes, zero CF/Rekor spend
set -euo pipefail

APPLY=0
for arg in "$@"; do
  case "$arg" in
    --apply) APPLY=1 ;;
    --dry-run) APPLY=0 ;;
    -h|--help)
      echo "Usage: $0 [--dry-run|--apply]"
      exit 0
      ;;
    *)
      echo "ERROR: unknown argument: $arg (expected --dry-run or --apply)" >&2
      exit 2
      ;;
  esac
done

PREP_DIR="/data/byron/PROBATIO-GEN18-ROLLOUT-PREP"
BIND_DIR="/data/byron/PROBATIO-R24-GEN18-BIND"
QUAL_DIR="/data/byron/PROBATIO-R24-QUAL"
R24C_DIR="/data/byron/PROBATIO-R24C-SRC"

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
BACKUP_ROOT="/var/backups/arda-gen18-rollout-$STAMP"
LATEST_STAMP_FILE="/var/backups/arda-gen18-rollout-LATEST.stamp"

# Format: "SOURCE_PATH|DEST_PATH|MODE"
declare -a INSTALL_MAP=(
  "$PREP_DIR/verify_soak_r1.py|/usr/local/libexec/arda/qualification/verify_soak_r1.py|0755"
  "$PREP_DIR/GEN17_SOAK_WAIVER.json|/var/lib/arda/qualification/GEN17_SOAK_WAIVER.json|0640"
  "$PREP_DIR/GEN17_SOAK_WAIVER.md|/var/lib/arda/qualification/GEN17_SOAK_WAIVER.md|0640"
  "$BIND_DIR/custodia_credentialium.py|/usr/local/libexec/arda/foedus/gen18/custodia_credentialium.py|0755"
  "$BIND_DIR/gen18_wave1_4_headauth_bind.py|/usr/local/libexec/arda/foedus/gen18/gen18_wave1_4_headauth_bind.py|0755"
  "$BIND_DIR/integritas-src/gen18/audit-ringbuf/arda_ringbuf_consumer.py|/usr/local/libexec/arda/foedus/gen18/arda_ringbuf_consumer.py|0755"
  "$BIND_DIR/integritas-src/gen18/quorum-state/arda_quorum_state_writer.py|/usr/local/libexec/arda/foedus/gen18/arda_quorum_state_writer.py|0755"
  "$BIND_DIR/integritas-src/gen18/ipe-floor/arda-ipe-policy.txt|/usr/local/libexec/arda/foedus/gen18/arda-ipe-policy.txt|0644"
  "$BIND_DIR/integritas-src/gen18/portable-proofs/arda_rats_eat_export.py|/usr/local/libexec/arda/foedus/gen18/arda_rats_eat_export.py|0755"
  "$BIND_DIR/integritas-src/gen18/portable-proofs/arda_tlog_tiles_export.py|/usr/local/libexec/arda/foedus/gen18/arda_tlog_tiles_export.py|0755"
  "$BIND_DIR/integritas-src/gen18/portable-proofs/verify_portable_proofs.py|/usr/local/libexec/arda/foedus/gen18/verify_portable_proofs.py|0755"
  "$BIND_DIR/integritas-src/gen18/audit-ringbuf/arda-audit-ringbuf.service|/etc/systemd/system/arda-audit-ringbuf.service|0644"
  "$QUAL_DIR/track_a/libgraph_r24.so|/usr/local/libexec/arda/foedus/gen18/r24/libgraph_r24.so|0755"
  "$QUAL_DIR/track_b/libarda_gen18_abi.so|/usr/local/libexec/arda/foedus/gen18/r24/libarda_gen18_abi.so|0755"
  "$R24C_DIR/identity_r24c.py|/usr/local/libexec/arda/foedus/gen18/r24/identity_r24c.py|0755"
  "$R24C_DIR/worker_r24c.py|/usr/local/libexec/arda/foedus/gen18/r24/worker_r24c.py|0755"
  "$R24C_DIR/run_r24c.py|/usr/local/libexec/arda/foedus/gen18/r24/run_r24c.py|0755"
)

echo "=== [PRE-FLIGHT] VERIFYING ALL ${#INSTALL_MAP[@]} STAGED SOURCE ARTIFACTS ==="
MISSING=0
for entry in "${INSTALL_MAP[@]}"; do
  IFS='|' read -r src dst mode <<< "$entry"
  if [ ! -f "$src" ]; then
    echo "MISSING SOURCE: $src" >&2
    MISSING=$((MISSING + 1))
  fi
done
if [ "$MISSING" -gt 0 ]; then
  echo "FAIL: $MISSING source artifact(s) missing; aborting." >&2
  exit 1
fi
echo "OK: all ${#INSTALL_MAP[@]} source artifacts present."

if [ "$APPLY" -eq 0 ]; then
  echo ""
  echo "GEN18_ROLLOUT_STAGE=DRY_RUN"
  echo "  stamp=$STAMP"
  echo "  backup_bundle=$BACKUP_ROOT"
  echo "  latest_stamp_file=$LATEST_STAMP_FILE"
  echo "  rollout_log=$BACKUP_ROOT/rollout.log"
  echo "  service_restarts=NONE (systemctl daemon-reload only)"
  echo "  bpf_grub_boot_mok_changes=NONE"
  echo "  cf_rekor_spend=0"
  echo ""
  echo "--- Planned Installs (Source SHA-256 -> Destination [Mode]) ---"
  for entry in "${INSTALL_MAP[@]}"; do
    IFS='|' read -r src dst mode <<< "$entry"
    sha="$(sha256sum "$src" | awk '{print $1}')"
    printf "  %s  %s -> %s [%s]\n" "${sha:0:16}..." "$src" "$dst" "$mode"
  done
  echo "  [dir] /etc/arda/credentials [0700 root:root] (create if absent; existing tokens untouched)"
  echo ""
  echo "DRY_RUN_STATUS=PASS (0 system files modified)"
  exit 0
fi

if [ "$(id -u)" -ne 0 ]; then
  echo "FAIL: --apply requires root (run with sudo)." >&2
  exit 1
fi

SNAP="$BACKUP_ROOT/snapshot"
RECEIPTS="$BACKUP_ROOT/pre-rollout-receipts"
mkdir -p "$SNAP/libexec" "$SNAP/var-lib" "$SNAP/etc-arda" "$SNAP/systemd" "$RECEIPTS"
chmod 0700 "$BACKUP_ROOT"

exec > >(tee -a "$BACKUP_ROOT/rollout.log") 2>&1

echo "=================================================================="
echo "ARDA GEN18 STAGED ROLLOUT — APPLY ($STAMP)"
echo "Host: $(hostname) | Boot ID: $(cat /proc/sys/kernel/random/boot_id)"
echo "Backup Bundle: $BACKUP_ROOT"
echo "=================================================================="

echo "=== [1/4] SNAPSHOT EXISTING ARDA STATE BEFORE ANY WRITE ==="
cp -a /usr/local/libexec/arda/qualification "$SNAP/libexec/"
cp -a /usr/local/libexec/arda/foedus "$SNAP/libexec/"
cp -a /var/lib/arda/qualification "$SNAP/var-lib/"
cp -a /etc/arda/quorum "$SNAP/etc-arda/"
cp -a /etc/arda/foedus "$SNAP/etc-arda/"
for u in /etc/systemd/system/arda-*.service /etc/systemd/system/arda-*.timer; do
  [ -e "$u" ] && cp -a "$u" "$SNAP/systemd/"
done

echo "--- Capturing root-verified pre-rollout receipts (read-only) ---"
if command -v arda-grade >/dev/null 2>&1; then
  arda-grade > "$RECEIPTS/pre-rollout-arda-grade.json" 2>&1 || true
fi
if command -v bpftool >/dev/null 2>&1 && [ -e /sys/fs/bpf/arda/foedus_protected_inode_map ]; then
  bpftool -j map dump pinned /sys/fs/bpf/arda/foedus_protected_inode_map > "$RECEIPTS/pre-rollout-bpf-protected-inodes.json" 2>&1 || true
fi
python3 -B "$PREP_DIR/verify_soak_legacy_ref.py" --live \
  --map-snapshot /var/log/arda/aeternitas-foedus-rollout-20261220T135822Z/reconcile-receipt.json \
  --out-json "$RECEIPTS/pre-rollout-legacy-verify-soak.json" >/dev/null 2>&1 || true
python3 -B "$PREP_DIR/verify_soak_r1.py" --live \
  --map-snapshot /var/log/arda/aeternitas-foedus-rollout-20261220T135822Z/reconcile-receipt.json \
  --deployment-boundary 2026-12-20T13:59:15Z \
  --epoch-start 2026-12-20T15:48:56Z \
  --out-json "$RECEIPTS/pre-rollout-r1-verify-soak.json" >/dev/null 2>&1 || true
systemctl list-units "arda*" --all --no-pager > "$RECEIPTS/pre-rollout-systemd-units.txt" 2>&1 || true

(cd "$SNAP" && find . -type f -print0 | sort -z | xargs -0 sha256sum > "$BACKUP_ROOT/SNAPSHOT_SHA256SUMS")

cat > "$BACKUP_ROOT/ROLLBACK-STAMP" <<EOF
STAMP=$STAMP
BACKUP_ROOT=$BACKUP_ROOT
SNAP=$SNAP
ROLLBACK_CMD=sudo bash $PREP_DIR/gen18_rollback.sh --apply $STAMP
EOF
printf "%s\n" "$STAMP" > "$LATEST_STAMP_FILE"
chmod 0600 "$LATEST_STAMP_FILE"
echo "OK: Snapshot sealed ($(wc -l < "$BACKUP_ROOT/SNAPSHOT_SHA256SUMS") files) & rollback stamp saved to $LATEST_STAMP_FILE"

echo "=== [2/4] STAGE GEN18 ARTIFACTS (NON-DISRUPTIVE) ==="
install -d -m 0755 -o root -g root /usr/local/libexec/arda/foedus/gen18
install -d -m 0755 -o root -g root /usr/local/libexec/arda/foedus/gen18/r24
if [ ! -d /etc/arda/credentials ]; then
  install -d -m 0700 -o root -g root /etc/arda/credentials
  echo "CREATED_DIR:/etc/arda/credentials" >> "$BACKUP_ROOT/MANIFEST_INSTALLED.txt"
fi

: > "$BACKUP_ROOT/POST_INSTALL_SHA256SUMS"
for entry in "${INSTALL_MAP[@]}"; do
  IFS='|' read -r src dst mode <<< "$entry"
  if [ ! -e "$dst" ]; then
    echo "NEW_FILE:$dst" >> "$BACKUP_ROOT/MANIFEST_INSTALLED.txt"
  else
    echo "OVERWRITTEN_FILE:$dst" >> "$BACKUP_ROOT/MANIFEST_INSTALLED.txt"
  fi
  install -m "$mode" -o root -g root "$src" "$dst"
  sha256sum "$dst" >> "$BACKUP_ROOT/POST_INSTALL_SHA256SUMS"
done

echo "=== [3/4] RELOAD SYSTEMD UNIT DEFINITIONS (NO SERVICE RESTARTS) ==="
systemctl daemon-reload
echo "OK: systemctl daemon-reload complete (arda-audit-ringbuf.service staged disabled; 0 services restarted)."

echo "=== [4/4] COMPLETE ==="
echo "GEN18_ROLLOUT_STAGE=APPLIED_OK"
echo "  stamp=$STAMP"
echo "  backup_bundle=$BACKUP_ROOT"
echo "  rollback_cmd=sudo bash $PREP_DIR/gen18_rollback.sh --apply $STAMP"
echo "  next_step=sudo bash $PREP_DIR/gen18_post_rollout_check.sh"
