#!/usr/bin/env bash
# g16-50 (Lenovo, GATED): switch the post-boot gate to the Acer-issued nonce + AK credential activation by adding
# ARDA_GEN16_VERIFIER_SESSION=1 to /etc/arda/attested-host.env (the postboot EnvironmentFile). Only after g16-31 is
# active on the Acer and g16-40 on the Lenovo. The file is edited by appending one line; its other contents (which can
# include secrets) are never printed. No service is restarted; the next timer-driven postboot run picks it up.
#   sudo ./g16-50-lenovo-verifier-session.sh --verify-only | --dry-run | --apply [--no-wait] | --post-check | --rollback [LOGDIR]
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"
parse_mode "$@"
if [[ $MODE == help ]]; then sed -n 2,7p "$0"; exit 0; fi
gf_init g16-50 "$MODE"

declare -A PRE=() POST=()
ORDER=()
ENVF=/etc/arda/attested-host.env

verify() {
  local ok=0
  repo_checks || ok=1
  expect_sha "$GATE" 33af39a2a45e101349ddc3e3148fd8e2158eb426c1d55e4334ec6e3d446e5e5c || { echo "REFUSE: g16-10 post-boot gate not installed"; ok=1; }
  [[ -f "$SVC/ak_credential_client.py" ]] || { echo "REFUSE: ak_credential_client.py missing"; ok=1; }
  expect_sha "$PCR_POLICY_DST" 2123650729293a914e222b9f9e32a8c931037c9ca964f2053b7014f11a81041e || { echo "REFUSE: g16-40 PCR policy not installed"; ok=1; }
  echo "--- $ENVF (names only)"
  grep -oE "^[A-Z0-9_]+=" "$ENVF" 2>/dev/null | tr '\n' ' ' || echo "(unreadable without root)"
  echo
  grep -q "^ARDA_GEN16_VERIFIER_SESSION=1" "$ENVF" 2>/dev/null && echo "already enabled" || echo "not enabled yet"
  return $ok
}

case "$MODE" in
  verify) verify ;;
  dry) verify || true; echo "DRY-RUN would: snapshot $ENVF; append ARDA_GEN16_VERIFIER_SESSION=1; rollback stamp; wait for next timer postboot; post-checks" ;;
  apply)
    need_root
    verify || { echo "REFUSE: verify failed"; exit 1; }
    if grep -q "^ARDA_GEN16_VERIFIER_SESSION=1" "$ENVF"; then echo "already enabled"; exit 0; fi
    wait_postboot_idle
    snapshot "$ENVF"; state_set SNAPSHOT_DIR "$LOGDIR"
    if [[ -s "$ENVF" && -n "$(tail -c1 "$ENVF")" ]]; then echo >> "$ENVF"; fi
    echo "ARDA_GEN16_VERIFIER_SESSION=1" >> "$ENVF"
    echo "appended ARDA_GEN16_VERIFIER_SESSION=1 to $ENVF"
    rollback_stamp
    before="$(postboot_start_ts)"
    if (( ! NO_WAIT )) && wait_next_postboot "$before" 480; then post_checks g16-50-after-timer; fi ;;
  post) post_checks g16-50-post
    python3 -c 'import json; v=json.load(open("/var/lib/arda/verifier/latest-verdict.json")); sv=v.get("signed_verdict") or {}; g=v.get("gate") or {}; c=g.get("verifier_checks") or {}; print(json.dumps({"schema": sv.get("schema_version"), "key_id": (sv.get("verification_material") or {}).get("key_id"), "ok": g.get("ok"), "failures": g.get("failures"), "nonce_issuer": ((sv.get("evidence_summary") or {}).get("quote") or {}).get("nonce_issuer"), "ak_credential": c.get("ak_credential"), "quote_check_ok": (c.get("quote_check") or {}).get("ok")}, indent=1))' 2>&1 || true ;;
  rollback)
    need_root
    dir="${ROLLBACK_DIR:-$(latest_state_dir g16-50)}"
    [[ -n "$dir" && -f "$dir/g16-50.state" ]] || { echo "REFUSE: no g16-50 state found"; exit 1; }
    restore_from "$dir" "$ENVF"
    echo "restored $ENVF (contents not printed)" ;;
esac
