#!/usr/bin/env bash
# q-10: pin validated gen16 quorum policies (routine + admission) and shadow-mode config in /etc/arda/quorum/.
# Snapshots everything touched, logs with tee, saves rollback.stamp, and auto-rolls back if arda-grade fails.
# Usage:
#   ./q-10-pin-quorum-policy.sh --verify-only
#   sudo ./q-10-pin-quorum-policy.sh --apply
#   sudo ./q-10-pin-quorum-policy.sh --rollback [LOGDIR]
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/q_lib.sh"
parse_mode "$@"
if [[ $MODE == help ]]; then sed -n '2,8p' "$0"; exit 0; fi
q_init q-10 "$MODE"

verify() {
  echo "--- Validate source policies and SHA-256 pins"
  python3 - "$Q_DIR" <<'PY'
import json, sys
from pathlib import Path
qdir = Path(sys.argv[1])
sys.path.insert(0, str(qdir))
import verdict_quorum as vq
for tier in ("routine", "admission"):
    pol = json.loads((qdir / "policies" / f"quorum-policy-{tier}.json").read_text())
    want = (qdir / "policies" / f"quorum-policy-{tier}.sha256").read_text().strip()
    errs = vq.validate_policy(pol)
    assert not errs, f"{tier} invalid: {errs}"
    got = vq.policy_sha256(pol)
    assert got == want, f"{tier} sha mismatch: {got} != {want}"
    print(f"OK {tier}: policy_sha256={got} k={pol['k']}/{len(pol['witnesses'])}")
PY
  echo "--- Current /etc/arda/quorum state"
  ls -la "$QUORUM_ETC" 2>&1 || echo "(absent)"
  echo "--- Measured paths check (must not touch measured files)"
  grep -n "/etc/arda/quorum" /etc/arda/measured-paths.list 2>/dev/null && { echo "REFUSE: in measured-paths.list"; return 1; } || echo "OK: not in measured-paths.list"
}

case "$MODE" in
  verify) verify ;;
  apply)
    need_root
    verify
    snapshot_path "$QUORUM_ETC"
    snapshot_path "$QUORUM_VAR"
    install -d -o root -g root -m 0755 "$QUORUM_ETC"
    install -d -o root -g root -m 0755 "$QUORUM_VAR"
    install -o root -g root -m 0644 "$Q_DIR/policies/quorum-policy-routine.json" "$QUORUM_ETC/policy-routine.json"
    install -o root -g root -m 0644 "$Q_DIR/policies/quorum-policy-routine.sha256" "$QUORUM_ETC/policy-routine.sha256"
    install -o root -g root -m 0644 "$Q_DIR/policies/quorum-policy-admission.json" "$QUORUM_ETC/policy-admission.json"
    install -o root -g root -m 0644 "$Q_DIR/policies/quorum-policy-admission.sha256" "$QUORUM_ETC/policy-admission.sha256"
    cat > "$QUORUM_ETC/shadow-mode.json" <<JSON
{
  "schema": "arda.quorum.shadow_mode.v1",
  "mode": "shadow",
  "tier": "routine",
  "never_alters_verdict": true,
  "installed_by": "gen16/quorum/install/q-10",
  "installed_at": "$(date -Is)"
}
JSON
    chown root:root "$QUORUM_ETC/shadow-mode.json"
    chmod 0644 "$QUORUM_ETC/shadow-mode.json"
    sha256sum "$QUORUM_ETC"/policy-*.json "$QUORUM_ETC"/policy-*.sha256 "$QUORUM_ETC/shadow-mode.json" | tee "$LOGDIR/installed.sha256"
    if ! check_arda_grade_green; then
      echo "GRADE NOT GREEN after q-10 -> auto-rollback"
      restore_from_stamp "$LOGDIR"
      exit 1
    fi
    echo "Q10_APPLY_PASS rollback_dir=$LOGDIR"
    ;;
  rollback)
    need_root
    dir="${ROLLBACK_DIR:-$(latest_stamp_dir q-10)}"
    [[ -n "$dir" ]] || { echo "REFUSE: no q-10 stamp dir found" >&2; exit 1; }
    restore_from_stamp "$dir"
    check_arda_grade_green
    echo "Q10_ROLLBACK_PASS from=$dir"
    ;;
esac
