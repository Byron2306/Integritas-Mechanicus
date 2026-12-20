#!/usr/bin/env bash
# ARDA GEN18 Wave 1 (P3 + P5a) post-soak rollout script.
# Dry-run by default; requires --apply and root privileges. NEVER run during an active 72h soak.
set -euo pipefail

APPLY=0
for arg in "$@"; do
  case "$arg" in
    --apply) APPLY=1 ;;
    --dry-run) APPLY=0 ;;
    *) echo "usage: $0 [--dry-run|--apply]" >&2; exit 2 ;;
  esac
done

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
LOGDIR="/var/log/arda/gen18-wave1-$STAMP"
SNAP="$LOGDIR/snapshot"

if [ "$APPLY" -eq 0 ]; then
  echo "GEN18_WAVE1_ROLLOUT=DRY_RUN"
  echo "  snapshot_dir=$SNAP"
  echo "  rollback_stamp=$LOGDIR/ROLLBACK-STAMP"
  echo "  note=Run only after AETERNITAS 72h soak completes (>= Wed 23 Dec 2026 15:59 SAST)"
  exit 0
fi

if [ "$(id -u)" -ne 0 ]; then
  echo "FAIL: --apply requires root" >&2
  exit 1
fi

mkdir -p "$SNAP/libexec" "$SNAP/bpf-maps" "$SNAP/systemd"
exec > >(tee -a "$LOGDIR/rollout.log") 2>&1
echo "=== [1/4] SNAPSHOT & ROLLBACK STAMP ($STAMP) ==="
cp -a /usr/local/libexec/arda/foedus "$SNAP/libexec/"
bpftool -j map dump pinned /sys/fs/bpf/arda/foedus_protected_inode_map > "$SNAP/bpf-maps/protected-before.json"
(cd "$SNAP" && find . -type f -print0 | sort -z | xargs -0 sha256sum > "$LOGDIR/SHA256SUMS")
cat > "$LOGDIR/ROLLBACK-STAMP" <<EOF
STAMP=$STAMP
LOGDIR=$LOGDIR
SNAP=$SNAP
EOF
echo "Rollback stamp saved: $LOGDIR/ROLLBACK-STAMP"
echo "=== [2/4] INSTALL GEN18 CONSUMER & UNIT ==="
install -d -m 0755 /usr/local/libexec/arda/foedus/gen18
install -m 0755 gen18/audit-ringbuf/arda_ringbuf_consumer.py /usr/local/libexec/arda/foedus/gen18/arda_ringbuf_consumer.py
install -m 0644 gen18/audit-ringbuf/arda-audit-ringbuf.service /etc/systemd/system/arda-audit-ringbuf.service
systemctl daemon-reload
echo "GEN18_WAVE1_ROLLOUT=STAGED_READY_FOR_CUTOVER"
