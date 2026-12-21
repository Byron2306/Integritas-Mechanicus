#!/usr/bin/env bash
# ARDA GEN18 Wave 3 (P4 + P5b) permissive IPE & mmap_file/bpf rollout script.
# Dry-run by default; requires --apply and root. NEVER run during an active 72h soak.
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
LOGDIR="/var/log/arda/gen18-wave3-$STAMP"
if [ "$APPLY" -eq 0 ]; then
  echo "GEN18_WAVE3_ROLLOUT=DRY_RUN"
  echo "  rollback_stamp=$LOGDIR/ROLLBACK-STAMP"
  echo "  grub_fallback=ipe.enforce=0"
  echo "  mmap_mode_default=0 (audit)"
  echo "  soak_gate=Run only after AETERNITAS 72h soak clears (>= Wed 23 Dec 2026 15:59 SAST)"
  exit 0
fi
if [ "$(id -u)" -ne 0 ]; then echo "FAIL: --apply requires root" >&2; exit 1; fi
mkdir -p "$LOGDIR/snapshot"
cp -a gen18/ipe-floor/arda-ipe-policy.txt "$LOGDIR/snapshot/"
(cd "$LOGDIR/snapshot" && sha256sum * > "$LOGDIR/SHA256SUMS")
printf "STAMP=%s\nGRUB_FALLBACK=ipe.enforce=0\n" "$STAMP" > "$LOGDIR/ROLLBACK-STAMP"
echo "GEN18_WAVE3_ROLLOUT=STAGED_PERMISSIVE"
