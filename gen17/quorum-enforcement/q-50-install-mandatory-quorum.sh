#!/usr/bin/env bash
# q-50-install-mandatory-quorum.sh
# Install ARDA gen17 Mandatory Production Quorum Enforcement with full snapshot,
# logging, and rollback stamp.
#
# Modes:
#   --dry-run              (default) show planned actions; make zero changes
#   --apply                snapshot all targets, install mandatory enforcement, daemon-reload, verify
#   --rollback <stamp_dir> restore snapshotted files and remove newly created files
#
# Safety invariants:
#   * Never restarts arda-sophia.service or touches /sys/fs/bpf.
#   * Spends 0 Cloudflare HSS leaves and 0 Rekor entries.
#   * Snapshots every touched path before modifying anything and writes ROLLBACK_STAMP.json.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MODE="dry-run"
ROLLBACK_DIR=""
STAMP_BASE="/home/byron"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) MODE="dry-run"; shift ;;
    --apply) MODE="apply"; shift ;;
    --rollback)
      MODE="rollback"
      ROLLBACK_DIR="${2:-}"
      if [[ -z "$ROLLBACK_DIR" ]]; then
        echo "ERROR: --rollback requires <stamp_dir>" >&2
        exit 2
      fi
      shift 2
      ;;
    --stamp-base)
      STAMP_BASE="${2:-/home/byron}"
      shift 2
      ;;
    -h|--help)
      sed -n "2,15p" "$0"
      exit 0
      ;;
    *)
      echo "ERROR: unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

declare -a TARGETS=(
  "/etc/arda/quorum/enforcement.json"
  "/usr/local/libexec/arda/quorum-live/quorum_enforcement.py"
  "/usr/local/libexec/arda/quorum-live/quorum_shadow.py"
  "/usr/local/libexec/arda/quorum-live/foedus_quorum_gate.py"
  "/usr/lib/arda/src/arda_os/backend/services/quorum_enforcement.py"
  "/usr/lib/arda/src/arda_os/backend/services/quorum_shadow.py"
  "/etc/systemd/system/arda-sophia-foedus-refresh.service.d/30-gen17-mandatory-quorum-gate.conf"
)

declare -A SOURCES=(
  ["/etc/arda/quorum/enforcement.json"]="$SCRIPT_DIR/enforcement.json"
  ["/usr/local/libexec/arda/quorum-live/quorum_enforcement.py"]="$SCRIPT_DIR/quorum_enforcement.py"
  ["/usr/local/libexec/arda/quorum-live/quorum_shadow.py"]="$SCRIPT_DIR/quorum_shadow.py"
  ["/usr/local/libexec/arda/quorum-live/foedus_quorum_gate.py"]="$SCRIPT_DIR/foedus_quorum_gate.py"
  ["/usr/lib/arda/src/arda_os/backend/services/quorum_enforcement.py"]="$SCRIPT_DIR/quorum_enforcement.py"
  ["/usr/lib/arda/src/arda_os/backend/services/quorum_shadow.py"]="$SCRIPT_DIR/quorum_shadow.py"
  ["/etc/systemd/system/arda-sophia-foedus-refresh.service.d/30-gen17-mandatory-quorum-gate.conf"]="$SCRIPT_DIR/30-gen17-mandatory-quorum-gate.conf"
)

declare -A MODES=(
  ["/etc/arda/quorum/enforcement.json"]="0644"
  ["/usr/local/libexec/arda/quorum-live/quorum_enforcement.py"]="0644"
  ["/usr/local/libexec/arda/quorum-live/quorum_shadow.py"]="0644"
  ["/usr/local/libexec/arda/quorum-live/foedus_quorum_gate.py"]="0755"
  ["/usr/lib/arda/src/arda_os/backend/services/quorum_enforcement.py"]="0644"
  ["/usr/lib/arda/src/arda_os/backend/services/quorum_shadow.py"]="0644"
  ["/etc/systemd/system/arda-sophia-foedus-refresh.service.d/30-gen17-mandatory-quorum-gate.conf"]="0644"
)

if [[ "$MODE" == "dry-run" ]]; then
  echo "=== q-50-install-mandatory-quorum.sh [DRY-RUN] ==="
  echo "Source directory: $SCRIPT_DIR"
  echo "Would create timestamped rollback dir under: $STAMP_BASE/gen17-mandatory-quorum-install-<UTC_TIMESTAMP>/"
  echo "Planned file installs:"
  for t in "${TARGETS[@]}"; do
    src="${SOURCES[$t]}"
    mode="${MODES[$t]}"
    status="NEW"
    [[ -e "$t" ]] && status="REPLACE (will snapshot original)"
    echo "  [$status] $src -> $t (mode $mode)"
    if [[ ! -f "$src" ]]; then
      echo "  ERROR: missing source file: $src" >&2
      exit 1
    fi
  done
  echo "Planned post-install checks:"
  echo "  1. systemctl daemon-reload (NO service restarts, NO BPF changes)"
  echo "  2. arda-grade (must return ok=true with enforced=true)"
  echo "  3. python3 /usr/local/libexec/arda/quorum-live/foedus_quorum_gate.py (must return decision=allow, rc=0)"
  echo "  4. python3 $SCRIPT_DIR/prove_mandatory_enforcement.py (10/10 offline failure-mode proof)"
  echo "DRY-RUN complete. Re-run with --apply as root to install."
  exit 0
fi

if [[ "$EUID" -ne 0 ]]; then
  echo "ERROR: --$MODE requires root (run with sudo)." >&2
  exit 1
fi

if [[ "$MODE" == "rollback" ]]; then
  STAMP_FILE="$ROLLBACK_DIR/ROLLBACK_STAMP.json"
  if [[ ! -f "$STAMP_FILE" ]]; then
    echo "ERROR: ROLLBACK_STAMP.json not found in $ROLLBACK_DIR" >&2
    exit 1
  fi
  LOG_FILE="$ROLLBACK_DIR/rollback.log"
  exec > >(tee -a "$LOG_FILE") 2>&1
  echo "=== q-50 ROLLBACK $(date -u +%Y-%m-%dT%H:%M:%SZ) from $ROLLBACK_DIR ==="
  /usr/bin/python3 - "$STAMP_FILE" "$ROLLBACK_DIR" <<'PY'
import json, os, shutil, sys
from pathlib import Path
stamp = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
rdir = Path(sys.argv[2])
for entry in stamp["files"]:
    target = Path(entry["target"])
    if entry["existed"]:
        snap = rdir / entry["snapshot_rel"]
        if not snap.is_file():
            raise SystemExit(f"ERROR: missing snapshot {snap}")
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(snap, target)
        print(f"RESTORED {target} <- {snap}")
    else:
        if target.exists():
            target.unlink()
            print(f"REMOVED {target}")
        else:
            print(f"ALREADY_ABSENT {target}")
PY
  systemctl daemon-reload
  echo "Running post-rollback arda-grade verification..."
  /usr/bin/arda-grade > "$ROLLBACK_DIR/post-rollback-grade.json" || true
  echo "=== ROLLBACK COMPLETE ==="
  exit 0
fi

# --apply mode
TS="$(date -u +%Y%m%dT%H%M%SZ)"
STAMP_DIR="$STAMP_BASE/gen17-mandatory-quorum-install-$TS"
SNAP_DIR="$STAMP_DIR/snapshot"
mkdir -p "$SNAP_DIR"
LOG_FILE="$STAMP_DIR/install.log"
exec > >(tee -a "$LOG_FILE") 2>&1

echo "=== q-50 APPLY $(date -u +%Y-%m-%dT%H:%M:%SZ) ==="
echo "Rollback directory: $STAMP_DIR"

# Verify all sources exist first
for t in "${TARGETS[@]}"; do
  if [[ ! -f "${SOURCES[$t]}" ]]; then
    echo "ERROR: missing source file ${SOURCES[$t]}" >&2
    exit 1
  fi
done

# Snapshot existing files & build ROLLBACK_STAMP.json
/usr/bin/python3 - "$STAMP_DIR" "${TARGETS[@]}" <<'PY'
import hashlib, json, shutil, sys
from datetime import datetime, timezone
from pathlib import Path
stamp_dir = Path(sys.argv[1])
snap_dir = stamp_dir / "snapshot"
targets = sys.argv[2:]
records = []
for t_str in targets:
    t = Path(t_str)
    rec = {"target": t_str, "existed": t.is_file(), "snapshot_rel": None, "orig_sha256": None}
    if t.is_file():
        rel = Path("snapshot") / t_str.lstrip("/")
        dst = stamp_dir / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(t, dst)
        rec["snapshot_rel"] = str(rel)
        rec["orig_sha256"] = hashlib.sha256(t.read_bytes()).hexdigest()
        print(f"SNAPSHOTTED {t_str} -> {dst} (sha256={rec['orig_sha256'][:16]}...)")
    else:
        print(f"NEW_TARGET {t_str}")
    records.append(rec)
stamp = {
    "schema": "arda.gen17.rollback_stamp.v1",
    "installer": "q-50-install-mandatory-quorum.sh",
    "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "files": records,
}
(stamp_dir / "ROLLBACK_STAMP.json").write_text(json.dumps(stamp, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PY

# Install files atomically with explicit permissions
for t in "${TARGETS[@]}"; do
  src="${SOURCES[$t]}"
  mode="${MODES[$t]}"
  mkdir -p "$(dirname "$t")"
  install -o root -g root -m "$mode" "$src" "$t"
  echo "INSTALLED $t (mode $mode, sha256=$(sha256sum "$t" | awk '{print $1}'))"
done

# Reload systemd units ONLY (do NOT restart arda-sophia.service or touch BPF)
systemctl daemon-reload
echo "SYSTEMD daemon-reload OK"

# Verify live enforced green PASS
echo "--- Verifying live arda-grade ---"
if ! /usr/bin/arda-grade > "$STAMP_DIR/live-arda-grade.json"; then
  echo "ERROR: live arda-grade failed! Inspect $STAMP_DIR/live-arda-grade.json or run rollback:" >&2
  echo "  sudo bash $SCRIPT_DIR/q-50-install-mandatory-quorum.sh --rollback $STAMP_DIR" >&2
  exit 1
fi
/usr/bin/python3 - "$STAMP_DIR/live-arda-grade.json" <<'PY'
import json, sys
from pathlib import Path
r = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
qs = r.get("quorum_shadow") or {}
print(f"LIVE_GRADE ok={r.get('ok')} hw_grade={r.get('hardware_rooted_os_grade')} "
      f"enforced={qs.get('enforced')} mode={qs.get('enforcement_mode')} "
      f"never_alters={qs.get('never_alters_verdict')} altered={qs.get('altered_verdict')} "
      f"reason={qs.get('enforcement_reason')}")
assert r.get("ok") is True and qs.get("enforced") is True and qs.get("never_alters_verdict") is False
PY

echo "--- Verifying live FOEDUS Sophia refresh quorum gate ---"
/usr/bin/python3 /usr/local/libexec/arda/quorum-live/foedus_quorum_gate.py > "$STAMP_DIR/live-foedus-gate.json"
cat "$STAMP_DIR/live-foedus-gate.json"

echo "--- Running offline 10-scenario controlled failure-mode proof ---"
/usr/bin/python3 "$SCRIPT_DIR/prove_mandatory_enforcement.py" --out "$STAMP_DIR/proof-report.json"

echo "=== APPLY COMPLETE ==="
echo "Rollback stamp saved at: $STAMP_DIR/ROLLBACK_STAMP.json"
echo "To roll back at any time:"
echo "  sudo bash $SCRIPT_DIR/q-50-install-mandatory-quorum.sh --rollback $STAMP_DIR"
