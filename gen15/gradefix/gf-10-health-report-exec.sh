#!/usr/bin/env bash
# gf-10: valinor_health_report.py crashes with PermissionError because it execs
# kernel/valinor/scripts/post_boot_valinor_gate.py directly (valinor_health_report.py:106-108)
# and the gate lost its +x bit when gate fix v1/v2 were installed with "install -m 644"
# (ROOT-RUNBOOK-GEN15.md F/F2). Fix: chmod 0755 (metadata only). The gate's content/sha
# (a19a7090...) is unchanged, it is not in measured-paths.list and has no fs-verity, and
# arda-valinor-postboot.service runs it via /usr/bin/python3, so the unit is unaffected.
#   sudo ./gf-10-health-report-exec.sh --verify-only | --dry-run | --apply | --rollback [LOGDIR]
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"
GATE_SHA=a19a7090f0680f83bc20eb4c00afbf38dcf61a596c35198b9bd48a8707465740
parse_mode "$@"
if [[ $MODE == help ]]; then sed -n 2,9p "$0"; exit 0; fi
gf_init gf-10 "$MODE"

verify() {
  local ok=0
  echo "--- gate file"
  stat -c '%A %a %U:%G %n' "$GATE"
  expect_sha "$GATE" "$GATE_SHA" || ok=1
  not_measured "$GATE" || ok=1
  echo "--- caller (health report) execs the script directly:"
  grep -n '_run(\[str(script)' "$HEALTH" || true
  echo "--- unit runs it through python (unaffected by the mode bit):"
  systemctl cat arda-valinor-postboot.service 2>/dev/null | grep -E '^ExecStart=' || true
  if [[ -x "$GATE" ]]; then echo "STATE: already executable"; else echo "STATE: not executable -> health report will crash"; fi
  return $ok
}

case "$MODE" in
  verify) verify ;;
  dry)
    verify || true
    echo "DRY-RUN would: snapshot $GATE (mode $(stat -c %a "$GATE")); chmod 0755 $GATE; re-run post-checks" ;;
  apply)
    need_root
    verify
    snapshot "$GATE"
    state_set GATE_MODE_BEFORE "$(stat -c %a "$GATE")"
    chmod 0755 "$GATE"
    stat -c 'now: %A %a %n' "$GATE"
    expect_sha "$GATE" "$GATE_SHA"
    post_checks gf-10-after ;;
  post) post_checks gf-10-post ;;
  rollback)
    need_root
    dir="${ROLLBACK_DIR:-$(latest_state_dir gf-10)}"
    [[ -n "$dir" && -f "$dir/gf-10.state" ]] || { echo "REFUSE: no gf-10 state found (pass the log dir)"; exit 1; }
    before="$(sed -n 's/^GATE_MODE_BEFORE=//p' "$dir/gf-10.state" | head -1)"
    [[ "$before" =~ ^[0-7]{3,4}$ ]] || { echo "REFUSE: bad recorded mode '$before'"; exit 1; }
    chmod "$before" "$GATE"; stat -c 'rolled back: %A %a %n' "$GATE"
    expect_sha "$GATE" "$GATE_SHA"
    post_checks gf-10-rollback ;;
esac
