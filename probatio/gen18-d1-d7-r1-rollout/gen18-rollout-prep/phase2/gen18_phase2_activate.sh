#!/usr/bin/env bash
# ARDA Gen18 Phase 2 Live-Activation Script (Waves 1-4 + CUSTODIA CREDENTIALIUM + Crystal Compute R24C)
# Dry-run by default; requires --apply and root privileges to modify system paths.
# Guarantees:
#   - Verifies Phase 1 staged files exist before any live write
#   - Full pre-write snapshot + SHA256SUMS + rollback stamp under /var/backups/arda-gen18-phase2-<STAMP>/
#   - Full stdout+stderr logging via tee to phase2.log
#   - Automatic rollback if Wave 2 CUSTODIA cutover drops live 2/2 quorum
#   - Zero BPF LSM writes, zero GRUB/MOK/kernel changes, zero CF/Rekor spend, never prints token contents
set -euo pipefail

APPLY=0
W1=0; W2=0; W3=0; W4=0; W_BEAST=0; ANY_WAVE=0

for arg in "$@"; do
  case "$arg" in
    --apply) APPLY=1 ;;
    --dry-run) APPLY=0 ;;
    --all) W1=1; W2=1; W3=1; W4=1; W_BEAST=1; ANY_WAVE=1 ;;
    --wave1) W1=1; ANY_WAVE=1 ;;
    --wave2-custodia) W2=1; ANY_WAVE=1 ;;
    --wave3-ipe) W3=1; ANY_WAVE=1 ;;
    --wave4-proofs) W4=1; ANY_WAVE=1 ;;
    --beast-r24c) W_BEAST=1; ANY_WAVE=1 ;;
    -h|--help)
      echo "Usage: $0 [--dry-run|--apply] [--all | --wave1 --wave2-custodia --wave3-ipe --wave4-proofs --beast-r24c]"
      echo "Default: --dry-run --all (0 system files modified)."
      exit 0
      ;;
    *)
      echo "ERROR: unknown argument: $arg" >&2
      exit 2
      ;;
  esac
done

if [ "$ANY_WAVE" -eq 0 ]; then
  W1=1; W2=1; W3=1; W4=1; W_BEAST=1
fi

P1_DIR="/data/byron/PROBATIO-GEN18-ROLLOUT-PREP"
P2_DIR="$P1_DIR/phase2"
QUAL_DIR="/data/byron/PROBATIO-R24-QUAL"
GEN18_DST="/usr/local/libexec/arda/foedus/gen18"
R24_DST="$GEN18_DST/r24"
BEAST_VENV_GLOB="/data/byron/dio-wsl-restored-20261015/home/byron/GitHub/EdgeK-BEAST/.venv/lib/python*/site-packages"

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
BACKUP_ROOT="/var/backups/arda-gen18-phase2-$STAMP"
LATEST_STAMP_FILE="/var/backups/arda-gen18-phase2-LATEST.stamp"

REQUIRED_P2_SOURCES=(
  "$P2_DIR/beast_crystal_r24c.py"
  "$P2_DIR/gen18_quorum_state_hook.py"
  "$P2_DIR/gen18_export_portable_proofs.py"
  "$P2_DIR/gen18_phase2_rollback.sh"
  "$P2_DIR/gen18_phase2_json.py"
  "$QUAL_DIR/track_a/split.bin"
)

REQUIRED_P1_STAGED=(
  "$GEN18_DST/custodia_credentialium.py"
  "$GEN18_DST/arda_ringbuf_consumer.py"
  "$GEN18_DST/arda_quorum_state_writer.py"
  "$GEN18_DST/arda-ipe-policy.txt"
  "$GEN18_DST/arda_rats_eat_export.py"
  "$GEN18_DST/arda_tlog_tiles_export.py"
  "$GEN18_DST/verify_portable_proofs.py"
  "/etc/systemd/system/arda-audit-ringbuf.service"
  "$R24_DST/libgraph_r24.so"
  "$R24_DST/libarda_gen18_abi.so"
)

echo "=== [PRE-FLIGHT] VERIFYING PHASE 2 SOURCE ARTIFACTS ==="
for f in "${REQUIRED_P2_SOURCES[@]}"; do
  if [ ! -f "$f" ]; then
    echo "FAIL: missing Phase 2 source artifact: $f" >&2
    exit 1
  fi
done
echo "OK: all ${#REQUIRED_P2_SOURCES[@]} Phase 2 source artifacts present."

P1_MISSING=0
for f in "${REQUIRED_P1_STAGED[@]}"; do
  if [ ! -f "$f" ]; then
    P1_MISSING=$((P1_MISSING + 1))
  fi
done

if [ "$APPLY" -eq 0 ]; then
  echo ""
  echo "GEN18_PHASE2_ACTIVATE=DRY_RUN"
  echo "  stamp=$STAMP"
  echo "  backup_bundle=$BACKUP_ROOT"
  echo "  latest_stamp_file=$LATEST_STAMP_FILE"
  echo "  waves: wave1=$W1 wave2_custodia=$W2 wave3_ipe=$W3 wave4_proofs=$W4 beast_r24c=$W_BEAST"
  if [ "$P1_MISSING" -gt 0 ]; then
    echo "  phase1_staged_check=NOT_YET_APPLIED ($P1_MISSING/${#REQUIRED_P1_STAGED[@]} files missing -- run Phase 1 --apply first)"
  else
    echo "  phase1_staged_check=READY (all ${#REQUIRED_P1_STAGED[@]} Phase 1 files present)"
  fi
  echo "  kernel_ipe_secfs=$([ -d /sys/kernel/security/ipe ] && echo PRESENT || echo ABSENT)"
  echo "  bpf_grub_mok_changes=NONE"
  echo "  cf_rekor_spend=0"
  echo ""
  echo "--- Planned Phase 2 Actions ---"
  [ "$W1" -eq 1 ] && echo "  [Wave 1] Ensure /var/lib/arda/foedus/archive (0750), enable & start arda-audit-ringbuf.service (honest ConditionPathExists status)"
  [ "$W2" -eq 1 ] && echo "  [Wave 2] Copy HF tokens into /etc/arda/credentials/ (0600, originals untouched, 0 secret output), update /etc/arda/quorum/collector.json, install quorum-state hook + systemd drop-in, verify live 2/2 quorum with auto-rollback on drop"
  [ "$W3" -eq 1 ] && echo "  [Wave 3] Check /sys/kernel/security/ipe (enforce=0 permissive only), load arda-ipe-policy.txt if supported, record honest IPE status"
  [ "$W4" -eq 1 ] && echo "  [Wave 4] Install arda-gen18-portable-proofs.{service,timer}, export & verify RATS/EAT (+ tlog-tiles if archive non-empty) into /var/lib/arda/gen18/portable-proofs/"
  [ "$W_BEAST" -eq 1 ] && echo "  [BEAST R24C] Install beast_crystal_r24c.py + split.bin + /etc/arda/gen18/crystal-r24c.env + BEAST .venv .pth shim, run native libgraph_r24.so + libarda_gen18_abi.so self-test"
  echo ""
  echo "DRY_RUN_STATUS=PASS (0 system files modified)"
  exit 0
fi

if [ "$(id -u)" -ne 0 ]; then
  echo "FAIL: --apply requires root (run with sudo)." >&2
  exit 1
fi

if [ "$P1_MISSING" -gt 0 ]; then
  echo "FAIL: Phase 1 is not staged yet ($P1_MISSING/${#REQUIRED_P1_STAGED[@]} files missing under $GEN18_DST)." >&2
  echo "Run Phase 1 first: sudo bash $P1_DIR/gen18_rollout_stage.sh --apply" >&2
  exit 1
fi

SNAP="$BACKUP_ROOT/snapshot"
RECEIPTS="$BACKUP_ROOT/pre-phase2-receipts"
MANIFEST="$BACKUP_ROOT/MANIFEST_PHASE2.txt"
mkdir -p "$SNAP/etc-arda" "$SNAP/systemd" "$SNAP/var-lib-gen18" "$RECEIPTS"
chmod 0700 "$BACKUP_ROOT"
: > "$MANIFEST"

exec > >(tee -a "$BACKUP_ROOT/phase2.log") 2>&1

echo "=================================================================="
echo "ARDA GEN18 PHASE 2 LIVE ACTIVATION -- APPLY ($STAMP)"
echo "Host: $(hostname) | Kernel: $(uname -r) | Boot ID: $(cat /proc/sys/kernel/random/boot_id)"
echo "Waves: W1=$W1 W2_CUSTODIA=$W2 W3_IPE=$W3 W4_PROOFS=$W4 BEAST_R24C=$W_BEAST"
echo "Backup Bundle: $BACKUP_ROOT"
echo "=================================================================="

echo "=== [0/5] SNAPSHOT PRE-ACTIVATION STATE ==="
[ -d /etc/arda/quorum ] && cp -a /etc/arda/quorum "$SNAP/etc-arda/"
[ -d /etc/arda/credentials ] && cp -a /etc/arda/credentials "$SNAP/etc-arda/"
[ -d /etc/arda/gen18 ] && cp -a /etc/arda/gen18 "$SNAP/etc-arda/"
for u in /etc/systemd/system/arda-*.service /etc/systemd/system/arda-*.timer /etc/systemd/system/arda-*.service.d /etc/systemd/system/arda-*.timer.d; do
  [ -e "$u" ] && cp -a "$u" "$SNAP/systemd/"
done
[ -d /var/lib/arda/gen18 ] && cp -a /var/lib/arda/gen18 "$SNAP/var-lib-gen18/"

if command -v arda-grade >/dev/null 2>&1; then
  arda-grade > "$RECEIPTS/pre-phase2-arda-grade.json" 2>&1 || true
fi
systemctl list-units "arda*" --all --no-pager > "$RECEIPTS/pre-phase2-systemd-units.txt" 2>&1 || true
if [ -d /sys/kernel/security/ipe ]; then
  {
    echo "enforce=$(cat /sys/kernel/security/ipe/enforce 2>/dev/null || echo unreadable)"
    echo "policies=$(ls -1 /sys/kernel/security/ipe/policies 2>/dev/null | tr '\n' ' ')"
  } > "$RECEIPTS/pre-phase2-ipe.txt"
fi

(cd "$SNAP" && find . -type f -print0 | sort -z | xargs -0 -r sha256sum > "$BACKUP_ROOT/SNAPSHOT_SHA256SUMS")

cat > "$BACKUP_ROOT/ROLLBACK-STAMP" <<EOF
STAMP=$STAMP
BACKUP_ROOT=$BACKUP_ROOT
SNAP=$SNAP
ROLLBACK_CMD=sudo bash $P2_DIR/gen18_phase2_rollback.sh --apply $STAMP
EOF
printf "%s\n" "$STAMP" > "$LATEST_STAMP_FILE"
chmod 0600 "$LATEST_STAMP_FILE"
echo "OK: Snapshot sealed ($(wc -l < "$BACKUP_ROOT/SNAPSHOT_SHA256SUMS") files) -> $LATEST_STAMP_FILE"

record_new_file() { [ ! -e "$1" ] && echo "NEW_FILE:$1" >> "$MANIFEST" || true; }
record_new_dir() { [ ! -d "$1" ] && echo "NEW_DIR:$1" >> "$MANIFEST" || true; }

if [ "$W_BEAST" -eq 1 ]; then
  echo ""
  echo "=== [BEAST-R24C] INSTALLING CRYSTAL COMPUTE / R24C NATIVE BRIDGE ==="
  record_new_dir /etc/arda/gen18
  install -d -m 0755 -o root -g root /etc/arda/gen18
  record_new_dir /var/lib/arda/gen18
  install -d -m 0750 -o root -g root /var/lib/arda/gen18

  record_new_file "$R24_DST/beast_crystal_r24c.py"
  install -m 0755 -o root -g root "$P2_DIR/beast_crystal_r24c.py" "$R24_DST/beast_crystal_r24c.py"

  record_new_file "$R24_DST/split.bin"
  install -m 0644 -o root -g root "$QUAL_DIR/track_a/split.bin" "$R24_DST/split.bin"

  record_new_file /etc/arda/gen18/crystal-r24c.env
  cat > /etc/arda/gen18/crystal-r24c.env <<'ENV'
ARDA_R24_LIB_DIR=/usr/local/libexec/arda/foedus/gen18/r24
ARDA_R24_BRIDGE=/usr/local/libexec/arda/foedus/gen18/r24/beast_crystal_r24c.py
ARDA_R24_SPLIT_TABLE=/usr/local/libexec/arda/foedus/gen18/r24/split.bin
ENV
  chmod 0644 /etc/arda/gen18/crystal-r24c.env

  for sp in $BEAST_VENV_GLOB; do
    if [ -d "$sp" ]; then
      pth="$sp/arda_crystal_r24c.pth"
      record_new_file "$pth"
      printf "%s\n" "$R24_DST" > "$pth"
      chmod 0644 "$pth"
      echo "OK: Installed BEAST .venv bridge path -> $pth"
    fi
  done

  echo "--- Running immediate native libgraph_r24.so + libarda_gen18_abi.so self-test ---"
  python3 -IB "$R24_DST/beast_crystal_r24c.py" --self-test --lib-dir "$R24_DST" \
    --out-json /var/lib/arda/gen18/crystal-r24c-selftest.json
  chmod 0640 /var/lib/arda/gen18/crystal-r24c-selftest.json
  echo "BEAST_R24C_STATUS=ACTIVE_AND_VERIFIED"
fi

if [ "$W1" -eq 1 ]; then
  echo ""
  echo "=== [WAVE 1] AUDIT RINGBUF CONSUMER (arda-audit-ringbuf.service) ==="
  record_new_dir /var/lib/arda/foedus/archive
  install -d -m 0750 -o root -g root /var/lib/arda/foedus/archive
  systemctl enable arda-audit-ringbuf.service || true
  if [ -e /sys/fs/bpf/arda/arda_audit_ringbuf ]; then
    systemctl start arda-audit-ringbuf.service || true
    w1_state="$(systemctl is-active arda-audit-ringbuf.service 2>/dev/null || true)"
    w1_res="$(systemctl show -p Result --value arda-audit-ringbuf.service 2>/dev/null || true)"
    echo "WAVE1_RINGBUF_STATUS=ENABLED_STARTED (active=$w1_state result=$w1_res)"
  else
    echo "WAVE1_RINGBUF_STATUS=ENABLED_CONDITION_UNMET_NO_BPF_RINGBUF (/sys/fs/bpf/arda/arda_audit_ringbuf not pinned by current live BPF LSM)"
  fi
fi

if [ "$W2" -eq 1 ]; then
  echo ""
  echo "=== [WAVE 2] CUSTODIA CREDENTIALIUM & GEN18 QUORUM STATE WRITER ==="
  install -d -m 0700 -o root -g root /etc/arda/credentials
  record_new_dir /var/lib/arda/gen18
  install -d -m 0750 -o root -g root /var/lib/arda/gen18

  HF_CLIENT_SRC="/home/byron/.config/arda/hf-client.token"
  HF_BEARER_SRC="/home/byron/.cache/huggingface/token"
  HF_CLIENT_DST="/etc/arda/credentials/hf-client.token"
  HF_BEARER_DST="/etc/arda/credentials/hf-gateway-bearer.token"

  if [ ! -f "$HF_CLIENT_SRC" ] || [ ! -f "$HF_BEARER_SRC" ]; then
    echo "FAIL: expected source credential files missing; aborting Wave 2." >&2
    exit 1
  fi

  record_new_file "$HF_CLIENT_DST"
  install -m 0600 -o root -g root "$HF_CLIENT_SRC" "$HF_CLIENT_DST"
  record_new_file "$HF_BEARER_DST"
  install -m 0600 -o root -g root "$HF_BEARER_SRC" "$HF_BEARER_DST"
  echo "OK: Staged root-owned 0600 credentials in /etc/arda/credentials/ (originals untouched; contents never printed)."

  python3 -B - <<'PY'
import json, os, tempfile
from pathlib import Path
cfg_path = Path("/etc/arda/quorum/collector.json")
data = json.loads(cfg_path.read_text(encoding="utf-8"))
witnesses = data.setdefault("witnesses", {})
hf_key = "hf:Byron230686.arda-pq-policy-witness"
if hf_key not in witnesses:
    raise SystemExit(f"FAIL: {hf_key} not found in {cfg_path}")
witnesses[hf_key]["token_file"] = "/etc/arda/credentials/hf-client.token"
witnesses[hf_key]["hf_bearer_file"] = "/etc/arda/credentials/hf-gateway-bearer.token"
fd, tmp = tempfile.mkstemp(dir=str(cfg_path.parent), prefix=".collector-")
try:
    os.write(fd, (json.dumps(data, indent=2) + "\n").encode("utf-8"))
    os.fsync(fd)
    os.close(fd)
    os.chmod(tmp, 0o640)
    os.replace(tmp, cfg_path)
except Exception:
    try: os.close(fd)
    except Exception: pass
    if os.path.exists(tmp): os.unlink(tmp)
    raise
print("OK: Updated /etc/arda/quorum/collector.json to use /etc/arda/credentials/ (atomic replace).")
PY

  record_new_file "$GEN18_DST/gen18_quorum_state_hook.py"
  install -m 0755 -o root -g root "$P2_DIR/gen18_quorum_state_hook.py" "$GEN18_DST/gen18_quorum_state_hook.py"

  DROPIN_DIR="/etc/systemd/system/arda-quorum-routine.service.d"
  record_new_dir "$DROPIN_DIR"
  install -d -m 0755 -o root -g root "$DROPIN_DIR"
  DROPIN_FILE="$DROPIN_DIR/30-gen18-custodia-and-state.conf"
  record_new_file "$DROPIN_FILE"
  cat > "$DROPIN_FILE" <<'CONF'
[Service]
Environment=ARDA_CUSTODIA_CRED_DIR=/etc/arda/credentials
Environment=ARDA_GEN18_STATE_DIR=/var/lib/arda/gen18
ExecStartPost=-/usr/bin/python3 -B /usr/local/libexec/arda/foedus/gen18/gen18_quorum_state_hook.py
CONF
  chmod 0644 "$DROPIN_FILE"

  systemctl daemon-reload
  echo "--- Running live arda-quorum-routine.service under CUSTODIA custody ---"
  systemctl start arda-quorum-routine.service || true

  echo "--- Verifying live 2/2 quorum after CUSTODIA cutover ---"
  GRADE_JSON="$(arda-grade 2>/dev/null || true)"
  if ! printf '%s' "$GRADE_JSON" | python3 -IB "$P2_DIR/gen18_phase2_json.py" grade-quorum --label POST_CUSTODIA_QUORUM --require-2of2; then
    echo "CRITICAL: Live 2/2 quorum dropped after CUSTODIA cutover! Triggering AUTOMATIC ROLLBACK..." >&2
    bash "$P2_DIR/gen18_phase2_rollback.sh" --apply "$STAMP"
    exit 1
  fi
  echo "WAVE2_CUSTODIA_STATUS=ACTIVE_2_OF_2_GREEN"
fi

if [ "$W3" -eq 1 ]; then
  echo ""
  echo "=== [WAVE 3] PERMISSIVE IPE FLOOR (/sys/kernel/security/ipe) ==="
  IPE_DIR="/sys/kernel/security/ipe"
  IPE_POL="$GEN18_DST/arda-ipe-policy.txt"
  if [ ! -d "$IPE_DIR" ]; then
    echo "IPE_STATUS=KERNEL_IPE_UNMOUNTED_SKIPPED"
  else
    ENF="$(cat "$IPE_DIR/enforce" 2>/dev/null || echo unknown)"
    echo "Host IPE securityfs detected (enforce=$ENF)."
    if [ "$ENF" != "0" ]; then
      echo "IPE_STATUS=ENFORCE_NOT_PERMISSIVE_SKIPPED (enforce=$ENF; refusing to load a policy that the kernel would enforce; no GRUB/MOK/BPF change)"
    elif [ -d "$IPE_DIR/policies/arda_gen18_ipe_floor" ]; then
      echo "IPE_STATUS=ALREADY_LOADED_PERMISSIVE (enforce=$ENF)"
    else
      if cat "$IPE_POL" > "$IPE_DIR/new_policy" 2>"$BACKUP_ROOT/ipe-load.err"; then
        if [ -f "$IPE_DIR/policies/arda_gen18_ipe_floor/active" ]; then
          echo 1 > "$IPE_DIR/policies/arda_gen18_ipe_floor/active" 2>>"$BACKUP_ROOT/ipe-load.err" || true
        fi
        echo "IPE_STATUS=LOADED_PERMISSIVE (enforce=$ENF policy=arda_gen18_ipe_floor)"
      else
        ERR_TXT="$(tr '\n' ' ' < "$BACKUP_ROOT/ipe-load.err" | head -c 200)"
        echo "IPE_STATUS=UNSIGNED_POLICY_REJECTED_BY_KERNEL_SKIPPED (detail: $ERR_TXT)"
        echo "Note: Linux 6.12 IPE requires PKCS#7 signed policy blob when signature enforcement is active; skipped safely without touching GRUB/MOK."
      fi
    fi
  fi
fi

if [ "$W4" -eq 1 ]; then
  echo ""
  echo "=== [WAVE 4] PORTABLE PROOFS (RATS/RFC 9711 EAT + C2SP TLOG-TILES) ==="
  record_new_dir /var/lib/arda/gen18/portable-proofs
  install -d -m 0750 -o root -g root /var/lib/arda/gen18/portable-proofs

  record_new_file "$GEN18_DST/gen18_export_portable_proofs.py"
  install -m 0755 -o root -g root "$P2_DIR/gen18_export_portable_proofs.py" "$GEN18_DST/gen18_export_portable_proofs.py"

  SVC="/etc/systemd/system/arda-gen18-portable-proofs.service"
  TMR="/etc/systemd/system/arda-gen18-portable-proofs.timer"
  record_new_file "$SVC"
  cat > "$SVC" <<'UNIT'
[Unit]
Description=ARDA Gen18 Wave 4 Portable Proofs Exporter (RATS/EAT + C2SP tlog-tiles, 0 spend)
After=arda-quorum-routine.service

[Service]
Type=oneshot
User=root
ExecStart=/usr/bin/python3 -B /usr/local/libexec/arda/foedus/gen18/gen18_export_portable_proofs.py
Nice=15
IOSchedulingClass=idle
UMask=0027
PrivateTmp=yes
NoNewPrivileges=yes
UNIT
  chmod 0644 "$SVC"

  record_new_file "$TMR"
  cat > "$TMR" <<'UNIT'
[Unit]
Description=Export ARDA Gen18 Portable Proofs hourly (offline, 0 spend)

[Timer]
OnBootSec=8min
OnUnitActiveSec=60min
AccuracySec=30s
Persistent=false
Unit=arda-gen18-portable-proofs.service

[Install]
WantedBy=timers.target
UNIT
  chmod 0644 "$TMR"

  systemctl daemon-reload
  systemctl enable --now arda-gen18-portable-proofs.timer
  systemctl start arda-gen18-portable-proofs.service
  echo "WAVE4_PORTABLE_PROOFS_STATUS=ACTIVE_AND_VERIFIED"
fi

echo ""
echo "=================================================================="
echo "GEN18_PHASE2_ACTIVATE=APPLIED_OK"
echo "  stamp=$STAMP"
echo "  backup_bundle=$BACKUP_ROOT"
echo "  rollback_cmd=sudo bash $P2_DIR/gen18_phase2_rollback.sh --apply $STAMP"
echo "  next_step=sudo bash $P2_DIR/gen18_phase2_verify.sh"
echo "=================================================================="
