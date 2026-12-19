#!/usr/bin/env bash
# Shared logging, snapshotting, rollback stamp, and post-check helpers for gen16/quorum/install scripts.
# Every run copies touched files into ~<operator>/arda-quorum-install-<step>-<stamp>/snapshots/
# and writes rollback.stamp + run.log. Never prints secrets or tokens.
set -Eeuo pipefail

Q_INSTALL_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
Q_DIR="$(cd "$Q_INSTALL_DIR/.." && pwd)"
SVC=/usr/lib/arda/src/arda_os/backend/services
QUORUM_ETC=/etc/arda/quorum
QUORUM_VAR=/var/lib/arda/quorum-shadow

OPERATOR="${SUDO_USER:-$(id -un)}"
OPHOME="$(getent passwd "$OPERATOR" | cut -d: -f6)"
Q_STAMP="${Q_STAMP:-$(date +%Y%m%dT%H%M%S)}"
LOGDIR=""
Q_NAME=""
MODE=""
ROLLBACK_DIR=""

parse_mode() {
  MODE="help"
  while (($#)); do
    case "$1" in
      --verify-only) MODE="verify" ;;
      --apply) MODE="apply" ;;
      --rollback)
        MODE="rollback"
        if [[ ${2:-} && ${2:-} != --* ]]; then ROLLBACK_DIR="$2"; shift; fi
        ;;
      -h|--help) MODE="help" ;;
      *) echo "unknown arg: $1" >&2; exit 2 ;;
    esac
    shift
  done
}

q_init() {
  Q_NAME="$1"; shift
  LOGDIR="${Q_LOGDIR:-$OPHOME/arda-quorum-install-${Q_NAME}-${Q_STAMP}}"
  mkdir -p "$LOGDIR/snapshots"
  exec > >(tee -a "$LOGDIR/run.log") 2>&1
  echo "=== $Q_NAME ($*) | $(date -Is) | host=$(hostname) | boot=$(cat /proc/sys/kernel/random/boot_id) | uid=$EUID"
  echo "logdir: $LOGDIR"
}

need_root() {
  if (( EUID != 0 )); then
    echo "REFUSE: must run with sudo for --$MODE" >&2
    exit 1
  fi
}

snapshot_path() {
  local p="$1"
  local rel="${p#/}"
  local dst="$LOGDIR/snapshots/$rel"
  if [[ -e "$p" ]]; then
    mkdir -p "$(dirname "$dst")"
    cp -a "$p" "$dst"
    echo "PRESENT $p" >> "$LOGDIR/rollback.stamp"
  else
    echo "ABSENT $p" >> "$LOGDIR/rollback.stamp"
  fi
}

restore_from_stamp() {
  local dir="$1"
  [[ -f "$dir/rollback.stamp" ]] || { echo "REFUSE: missing $dir/rollback.stamp" >&2; exit 1; }
  while read -r state p; do
    [[ -n "$state" ]] || continue
    local rel="${p#/}"
    if [[ "$state" == "PRESENT" ]]; then
      mkdir -p "$(dirname "$p")"
      rm -rf "$p"
      cp -a "$dir/snapshots/$rel" "$p"
      echo "restored $p"
    elif [[ "$state" == "ABSENT" ]]; then
      rm -rf "$p"
      echo "removed $p (was absent before apply)"
    fi
  done < "$dir/rollback.stamp"
}

latest_stamp_dir() {
  local name="$1"
  ls -1dt "$OPHOME"/arda-quorum-install-"${name}"-* 2>/dev/null | head -n 1 || true
}

check_arda_grade_green() {
  local out="$LOGDIR/arda-grade.check.json" rc=0
  set +e; arda-grade > "$out" 2>&1; rc=$?; set -e
  python3 - "$out" "$rc" <<'PY'
import json, sys
raw = open(sys.argv[1]).read(); rc = int(sys.argv[2])
try:
    g = json.loads(raw[raw.index("{"):])
except Exception as e:
    print("GRADE_PARSE_FAIL:", e)
    raise SystemExit(1)
ok = (
    rc == 0
    and g.get("ok") is True
    and g.get("ek_chain_policy") == "fail_closed"
    and (g.get("ek_chain") or {}).get("verified") is True
)
print(json.dumps({
    "rc": rc,
    "ok": g.get("ok"),
    "ek_chain_policy": g.get("ek_chain_policy"),
    "ek_verified": (g.get("ek_chain") or {}).get("verified"),
    "quorum_shadow": g.get("quorum_shadow"),
    "failures": g.get("failures"),
}, sort_keys=True))
raise SystemExit(0 if ok else 1)
PY
}
