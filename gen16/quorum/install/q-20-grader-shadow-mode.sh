#!/usr/bin/env bash
# q-20: wire gen16 quorum shadow mode into the unmeasured grader (valinor_os_grade_live.py).
# Shadow mode records votes/policy status in report["quorum_shadow"] and /var/lib/arda/quorum-shadow/latest.json
# and NEVER changes report["ok"], report["failures"], or the exit code. No reboot needed.
# Usage:
#   ./q-20-grader-shadow-mode.sh --verify-only
#   sudo ./q-20-grader-shadow-mode.sh --apply
#   sudo ./q-20-grader-shadow-mode.sh --rollback [LOGDIR]
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/q_lib.sh"
parse_mode "$@"
if [[ $MODE == help ]]; then sed -n '2,8p' "$0"; exit 0; fi
q_init q-20 "$MODE"

TARGET="$SVC/valinor_os_grade_live.py"
MARKER="# GEN16_QUORUM_SHADOW_HOOK"

verify() {
  echo "--- Check prerequisites"
  [[ -f "$TARGET" ]] || { echo "REFUSE: missing $TARGET"; return 1; }
  [[ -f "$QUORUM_ETC/shadow-mode.json" ]] || echo "NOTE: run q-10-pin-quorum-policy.sh --apply before q-20 --apply"
  echo "--- Measured paths check"
  grep -n "valinor_os_grade_live.py" /etc/arda/measured-paths.list 2>/dev/null && { echo "REFUSE: grader is measured"; return 1; } || echo "OK: $TARGET is not in measured-paths.list"
  echo "--- Target sha256 & hook check"
  sha256sum "$TARGET"
  if grep -q "$MARKER" "$TARGET"; then
    echo "STATUS: shadow hook already present in $TARGET"
  else
    grep -q 'report\["verifier_public_key"\] = str(verifier_public_key)' "$TARGET" || { echo "REFUSE: expected anchor line not found in $TARGET"; return 1; }
    echo "OK: expected anchor line found in $TARGET"
  fi
}

case "$MODE" in
  verify) verify ;;
  apply)
    need_root
    verify
    [[ -f "$QUORUM_ETC/shadow-mode.json" ]] || { echo "REFUSE: run q-10 --apply first"; exit 1; }
    snapshot_path "$TARGET"
    snapshot_path "$SVC/verdict_quorum.py"
    snapshot_path "$SVC/quorum_shadow.py"
    install -o root -g root -m 0644 "$Q_DIR/verdict_quorum.py" "$SVC/verdict_quorum.py"
    install -o root -g root -m 0644 "$Q_DIR/quorum_shadow.py" "$SVC/quorum_shadow.py"
    python3 - "$TARGET" "$MARKER" <<'PY'
import sys
from pathlib import Path
p = Path(sys.argv[1])
marker = sys.argv[2]
txt = p.read_text(encoding="utf-8")
if marker not in txt:
    anchor = '    report["verifier_public_key"] = str(verifier_public_key)\n\n    return report'
    hook = (
        '    report["verifier_public_key"] = str(verifier_public_key)\n\n'
        f'    {marker}\n'
        '    try:\n'
        '        from .quorum_shadow import attach_quorum_shadow\n'
        '        attach_quorum_shadow(report)\n'
        '    except Exception as _q_exc:\n'
        '        report["quorum_shadow"] = {"mode": "shadow", "altered_verdict": False, "error": type(_q_exc).__name__}\n\n'
        '    return report'
    )
    assert anchor in txt, "anchor not found"
    tmp = p.with_suffix(".py.q20tmp")
    tmp.write_text(txt.replace(anchor, hook, 1), encoding="utf-8")
    tmp.chmod(0o644)
    tmp.replace(p)
    print("Patched", p)
else:
    print("Hook already present in", p)
PY
    python3 -m py_compile "$SVC/verdict_quorum.py" "$SVC/quorum_shadow.py" "$TARGET"
    sha256sum "$SVC/verdict_quorum.py" "$SVC/quorum_shadow.py" "$TARGET" | tee "$LOGDIR/installed.sha256"
    if ! check_arda_grade_green; then
      echo "GRADE NOT GREEN after q-20 -> auto-rollback"
      restore_from_stamp "$LOGDIR"
      exit 1
    fi
    echo "Q20_APPLY_PASS rollback_dir=$LOGDIR"
    ;;
  rollback)
    need_root
    dir="${ROLLBACK_DIR:-$(latest_stamp_dir q-20)}"
    [[ -n "$dir" ]] || { echo "REFUSE: no q-20 stamp dir found" >&2; exit 1; }
    restore_from_stamp "$dir"
    check_arda_grade_green
    echo "Q20_ROLLBACK_PASS from=$dir"
    ;;
esac
