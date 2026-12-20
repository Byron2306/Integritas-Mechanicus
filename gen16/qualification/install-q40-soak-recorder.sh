#!/usr/bin/env bash
# install-q40-soak-recorder.sh: install the ARDA gen16 q-40 append-only soak/history recorder + timer.
# 0 spend: never contacts Cloudflare, Rekor, GitHub or any provider. Does not touch measured files,
# BPF state (/sys/fs/bpf) or quorum policies.
#
# Installs:
#   /usr/local/libexec/arda/qualification/q-40-soak-recorder.py
#   /etc/systemd/system/arda-soak-recorder.service
#   /etc/systemd/system/arda-soak-recorder.timer     (OnBootSec=5min, OnUnitActiveSec=10min:
#                                                    2 min after arda-quorum-routine.timer at 3min/10min)
#   /var/lib/arda/qualification/                     (0750 root:root; soak-history.jsonl created on first run)
#
# Usage (from gen16/qualification/):
#   bash install-q40-soak-recorder.sh --dry-run
#   sudo bash install-q40-soak-recorder.sh --apply
#   sudo bash install-q40-soak-recorder.sh --rollback <LOGDIR|STAMP>
#   bash install-q40-soak-recorder.sh --summarize
#
# Every --apply first snapshots every path it may change, writes a rollback stamp and logs everything to
# ~<operator>/gen16-qualification-q-40-<STAMP>/run.log. If the first recorder run fails, --apply rolls back.
set -Eeuo pipefail

PKG="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REC_SRC="$PKG/q-40-soak-recorder.py"
SVC_SRC="$PKG/systemd/arda-soak-recorder.service"
TMR_SRC="$PKG/systemd/arda-soak-recorder.timer"
LIBDIR=/usr/local/libexec/arda/qualification
REC="$LIBDIR/q-40-soak-recorder.py"
SVC=/etc/systemd/system/arda-soak-recorder.service
TMR=/etc/systemd/system/arda-soak-recorder.timer
QDIR=/var/lib/arda/qualification
HIST="$QDIR/soak-history.jsonl"
MEASURED=/etc/arda/measured-paths.list

OPERATOR="${SUDO_USER:-$(id -un)}"
OPHOME="$(getent passwd "$OPERATOR" | cut -d: -f6)"
STAMP="$(date +%Y%m%dT%H%M%S)"
MODE=help; RB=""
while (($#)); do
  case "$1" in
    --dry-run) MODE=dry-run ;;
    --apply) MODE=apply ;;
    --rollback) MODE=rollback; RB="${2:-}"; [[ -n $RB ]] && shift ;;
    --summarize) MODE=summarize ;;
    -h|--help) MODE=help ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
  shift
done
if [[ $MODE == help ]]; then sed -n '2,20p' "$0"; exit 0; fi
if [[ $MODE == summarize ]]; then exec python3 "$REC_SRC" --summarize; fi

LOGDIR="$OPHOME/gen16-qualification-q-40-$STAMP"
mkdir -p "$LOGDIR/snapshots"
exec > >(tee -a "$LOGDIR/run.log") 2>&1
echo "=== q-40 soak recorder install ($MODE) | $(date -Is) | host=$(hostname) | boot=$(cat /proc/sys/kernel/random/boot_id) | uid=$EUID"
echo "logdir: $LOGDIR"
need_root() { (( EUID == 0 )) || { echo "REFUSE: --$MODE needs root (sudo)"; exit 1; }; }

preflight() {
  local rc=0
  for f in "$REC_SRC" "$SVC_SRC" "$TMR_SRC"; do
    [[ -f $f ]] && echo "OK present $f" || { echo "FAIL missing $f"; rc=1; }
  done
  python3 -c 'import sys; compile(open(sys.argv[1]).read(), sys.argv[1], "exec")' "$REC_SRC" && echo "OK recorder compiles" || { echo "FAIL recorder does not compile"; rc=1; }
  sha256sum "$REC_SRC" "$SVC_SRC" "$TMR_SRC"
  if [[ -f $PKG/SHA256SUMS.q40 ]]; then
    (cd "$PKG" && sha256sum -c SHA256SUMS.q40 --quiet && echo "OK SHA256SUMS.q40") || { echo "FAIL SHA256SUMS.q40"; rc=1; }
  fi
  for p in "$REC" "$SVC" "$TMR" "$QDIR" "$HIST"; do
    if grep -qxF "$p" "$MEASURED" 2>/dev/null; then echo "REFUSE: measured path $p"; rc=1; else echo "OK unmeasured $p"; fi
  done
  command -v arda-grade >/dev/null && echo "OK arda-grade present" || { echo "FAIL arda-grade missing"; rc=1; }
  command -v systemctl >/dev/null && echo "OK systemctl present" || { echo "FAIL systemctl missing"; rc=1; }
  systemctl cat arda-quorum-routine.timer 2>/dev/null | grep -E '^On(BootSec|UnitActiveSec)=' | sed 's/^/routine timer: /' || true
  grep -E '^On(BootSec|UnitActiveSec)=' "$TMR_SRC" | sed 's/^/soak timer: /'
  ls -ld "$LIBDIR" "$QDIR" 2>/dev/null || true
  ls -l "$REC" "$SVC" "$TMR" "$HIST" 2>/dev/null || true
  systemctl list-timers --all 2>/dev/null | grep -E 'arda-(quorum-routine|soak-recorder)' || true
  return $rc
}

snapshot_all() {
  : > "$LOGDIR/rollback.stamp"
  for p in "$REC" "$SVC" "$TMR"; do
    if [[ -e $p ]]; then
      mkdir -p "$LOGDIR/snapshots$(dirname "$p")"; cp -a "$p" "$LOGDIR/snapshots$p"
      echo "PRESENT $p" >> "$LOGDIR/rollback.stamp"
    else
      echo "ABSENT $p" >> "$LOGDIR/rollback.stamp"
    fi
  done
  if [[ -d $QDIR ]]; then echo "DIR_PRESENT $QDIR" >> "$LOGDIR/rollback.stamp"; else echo "DIR_ABSENT $QDIR" >> "$LOGDIR/rollback.stamp"; fi
  if [[ -e $HIST ]]; then
    mkdir -p "$LOGDIR/snapshots$QDIR"; cp -a "$HIST" "$LOGDIR/snapshots$HIST"
    echo "HISTORY_PRESENT $HIST" >> "$LOGDIR/rollback.stamp"
  else
    echo "HISTORY_ABSENT $HIST" >> "$LOGDIR/rollback.stamp"
  fi
  echo "TIMER_WAS_ENABLED $(systemctl is-enabled arda-soak-recorder.timer 2>/dev/null || true)" >> "$LOGDIR/rollback.stamp"
  echo "TIMER_WAS_ACTIVE $(systemctl is-active arda-soak-recorder.timer 2>/dev/null || true)" >> "$LOGDIR/rollback.stamp"
  echo "ROLLBACK=sudo bash $PKG/install-q40-soak-recorder.sh --rollback $LOGDIR" > "$LOGDIR/ROLLBACK.txt"
  chown -R "$OPERATOR" "$LOGDIR" 2>/dev/null || true
  echo "snapshot: $LOGDIR/snapshots"; echo "rollback stamp:"; cat "$LOGDIR/rollback.stamp"
}

restore_all() {
  local dir="$1"
  [[ -f $dir/rollback.stamp ]] || { echo "REFUSE: no rollback.stamp in $dir"; exit 1; }
  systemctl disable --now arda-soak-recorder.timer 2>/dev/null || true
  while read -r state p; do
    case "$state" in
      PRESENT) cp -a "$dir/snapshots$p" "$p"; echo "restored $p" ;;
      ABSENT) rm -f "$p"; echo "removed $p" ;;
      DIR_ABSENT) echo "NOTE: $p left in place (may hold soak history); remove manually if unwanted" ;;
      HISTORY_PRESENT) echo "NOTE: existing history preserved (append-only); pre-install copy at $dir/snapshots$HIST" ;;
    esac
  done < "$dir/rollback.stamp"
  systemctl daemon-reload
}

first_run_and_check() {
  local rc=0
  systemctl start arda-soak-recorder.service || rc=1
  journalctl -u arda-soak-recorder.service -n 20 --no-pager || true
  if [[ -s $HIST ]]; then
    echo "OK history exists: $HIST"; ls -l "$HIST"; tail -n 1 "$HIST" | python3 -c '
import json, sys
r = json.loads(sys.stdin.read())
print(json.dumps({"seq": r.get("seq"), "boot_id": r["boot_id"], "round_id": r["quorum"]["round_id"],
  "outcome": r["quorum"]["outcome"], "green": r["green"], "verdict_age_seconds": r["verdict_age_seconds"],
  "rekor_log_index": r["transparency"]["rekor_log_index"], "witness_votes": r["quorum"]["witness_votes"],
  "hardware_checks": r["grade"]["hardware_checks"], "software_checks": r["grade"]["software_checks"]}, sort_keys=True))'
  else
    echo "FAIL history not written"; rc=1
  fi
  systemctl is-enabled arda-soak-recorder.timer && systemctl is-active arda-soak-recorder.timer || rc=1
  systemctl list-timers --all | grep -E 'arda-(quorum-routine|soak-recorder)' || true
  python3 "$REC" --summarize || true
  return $rc
}

case "$MODE" in
  dry-run)
    preflight || true
    echo "DRY-RUN would (as root):"
    echo "  snapshot $REC $SVC $TMR $QDIR $HIST into $LOGDIR/snapshots and write rollback.stamp"
    echo "  install -D -m 0755 $REC_SRC $REC"
    echo "  install -m 0644 $SVC_SRC $SVC ; install -m 0644 $TMR_SRC $TMR"
    echo "  install -d -m 0750 $QDIR"
    echo "  systemctl daemon-reload ; systemctl enable --now arda-soak-recorder.timer"
    echo "  systemctl start arda-soak-recorder.service   (first record = soak clock start)"
    echo "  verify history written; auto-rollback if not"
    echo "DRY-RUN recorder preview (nothing written):"
    python3 "$REC_SRC" --dry-run --history "$LOGDIR/preview.jsonl" || echo "NOTE: preview could not build a record as uid $EUID (expected when unprivileged: arda-grade cannot read root-only state)"
    echo "DRY-RUN complete: no files installed, no timer started."
    ;;
  apply)
    need_root
    preflight || { echo "REFUSE: preflight failed"; exit 1; }
    snapshot_all
    install -d -o root -g root -m 0755 "$LIBDIR"
    install -o root -g root -m 0755 "$REC_SRC" "$REC"
    install -o root -g root -m 0644 "$SVC_SRC" "$SVC"
    install -o root -g root -m 0644 "$TMR_SRC" "$TMR"
    install -d -o root -g root -m 0750 "$QDIR"
    sha256sum "$REC" "$SVC" "$TMR" | tee "$LOGDIR/installed.sha256"
    systemctl daemon-reload
    systemctl enable --now arda-soak-recorder.timer
    if ! first_run_and_check; then
      echo "Q40 first run FAILED -> rolling back"
      restore_all "$LOGDIR"
      exit 1
    fi
    chown -R "$OPERATOR" "$LOGDIR" 2>/dev/null || true
    echo "Q40_APPLY_PASS soak clock started. summary: sudo python3 $REC --summarize"
    echo "rollback: sudo bash $PKG/install-q40-soak-recorder.sh --rollback $LOGDIR"
    ;;
  rollback)
    need_root
    [[ -n $RB ]] || { echo "REFUSE: --rollback needs <LOGDIR|STAMP>"; exit 2; }
    dir="$RB"; [[ -d $dir ]] || dir="$OPHOME/gen16-qualification-q-40-$RB"
    restore_all "$dir"
    echo "Q40_ROLLBACK_PASS from=$dir"
    ;;
esac
