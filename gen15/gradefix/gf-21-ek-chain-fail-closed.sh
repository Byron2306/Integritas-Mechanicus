#!/usr/bin/env bash
# gf-21: make manufacturer_rooted_tpm FAIL CLOSED on an unverified EK chain.
# Writes /etc/arda/os-grade-policy.json {"require_ek_chain_verified": true}. From then on the
# grader (installed by gf-20) only passes manufacturer_rooted_tpm when its own in-process
# re-verification of the captured EK chain succeeds and the capture is bound to the verdict's
# chain_hash. Run ONLY after gf-20 is installed and one timer run captured chain_verified=true;
# --apply refuses otherwise and auto-rolls back if arda-grade is not green afterwards.
#   sudo ./gf-21-ek-chain-fail-closed.sh --verify-only | --dry-run | --apply | --post-check | --rollback [LOGDIR]
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"
parse_mode "$@"
if [[ $MODE == help ]]; then sed -n 2,8p "$0"; exit 0; fi
gf_init gf-21 "$MODE"
GF20_LIVE_SHA=b9102f3e517bc4ec732527f8c1cce35af917a9b518477a6cb3eb4c443a62a65c
GF20_LIVE_SHA_V1=160bbebb1529ad58dd917826a34e5fc87dab895380d5a91229f652e29a0d017a

verify() {
  local ok=0
  echo "--- gf-20 installed?"
  if [[ -f "$SVC/valinor_os_grade_live.py" && "$(sha "$SVC/valinor_os_grade_live.py")" == "$GF20_LIVE_SHA_V1" ]]; then
    echo "REFUSE: first gf-20 grader installed (cannot find the EK certificate in the bundle); run: sudo ./gf-20-ek-chain-inprocess.sh --upgrade"; ok=1
  else
    expect_sha "$SVC/valinor_os_grade_live.py" "$GF20_LIVE_SHA" || { echo "REFUSE: run gf-20 first"; ok=1; }
  fi
  [[ -f "$SVC/tpm_ek_chain.py" ]] || { echo "REFUSE: tpm_ek_chain.py missing"; ok=1; }
  echo "--- latest capture"
  show_identity
  capture_ek_ok || { echo "REFUSE: latest capture has not verified the EK chain + SPKI"; ok=1; }
  echo "--- strict preview (nothing written)"
  python3 -B "$GF_DIR/gf_preview.py" --policy strict || { echo "REFUSE: strict preview is not green"; ok=1; }
  echo "--- current policy file"
  if [[ -e "$GRADE_POLICY" ]]; then cat "$GRADE_POLICY"; else echo "(absent: advisory)"; fi
  return $ok
}

write_policy() {
  local tmp="$GRADE_POLICY.gf-tmp.$$"
  cat > "$tmp" <<JSON
{
  "schema": "arda.valinor.os_grade.policy.v1",
  "require_ek_chain_verified": true,
  "installed_by": "gen15/gradefix/gf-21",
  "installed_at": "$(date -Is)",
  "note": "manufacturer_rooted_tpm requires the grader's in-process EK chain re-verification (Microsoft Pluton Root CA 2021, pinned) bound to the verdict chain_hash"
}
JSON
  chown root:root "$tmp"; chmod 0644 "$tmp"; mv -f "$tmp" "$GRADE_POLICY"
  echo "wrote $GRADE_POLICY"
}

grade_green_strict() { # arda-grade exit 0 AND fail_closed AND ek verified
  local f="$LOGDIR/gf-21.check.json" rc
  set +e; arda-grade > "$f" 2>&1; rc=$?; set -e
  python3 - "$f" "$rc" <<'PY'
import json, sys
raw = open(sys.argv[1]).read(); rc = int(sys.argv[2])
g = json.loads(raw[raw.index("{"):])
ok = rc == 0 and g.get("ok") is True and g.get("ek_chain_policy") == "fail_closed" and (g.get("ek_chain") or {}).get("verified") is True
print(json.dumps({"rc": rc, "ok": g.get("ok"), "policy": g.get("ek_chain_policy"), "ek_verified": (g.get("ek_chain") or {}).get("verified"), "failures": g.get("failures")}))
raise SystemExit(0 if ok else 1)
PY
}

case "$MODE" in
  verify) verify ;;
  dry) verify || true; echo "DRY-RUN would: snapshot $GRADE_POLICY; write it with require_ek_chain_verified=true; arda-grade must stay green (else auto-rollback); post-checks" ;;
  apply)
    need_root
    verify
    wait_postboot_idle
    snapshot "$GRADE_POLICY"; state_set SNAPSHOT_DIR "$LOGDIR"
    write_policy
    if ! grade_green_strict; then
      echo "GRADE NOT GREEN under fail-closed policy -> automatic rollback"
      restore_from "$LOGDIR" "$GRADE_POLICY"; post_checks gf-21-auto-rollback; exit 1
    fi
    post_checks gf-21-applied
    before="$(postboot_start_ts)"
    if (( ! NO_WAIT )) && wait_next_postboot "$before" 480; then post_checks gf-21-after-timer; fi ;;
  post) post_checks gf-21-post ;;
  rollback)
    need_root
    dir="${ROLLBACK_DIR:-$(latest_state_dir gf-21)}"
    [[ -n "$dir" && -f "$dir/gf-21.state" ]] || { echo "REFUSE: no gf-21 state found (pass the log dir)"; exit 1; }
    restore_from "$dir" "$GRADE_POLICY"
    post_checks gf-21-rollback ;;
esac
