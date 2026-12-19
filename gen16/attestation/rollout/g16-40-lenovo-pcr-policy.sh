#!/usr/bin/env bash
# g16-40 (Lenovo, GATED): turn on the gen16 PCR set by installing /etc/arda/attestation/pcr-policy.json
# (policy/pcr-policy-gen16.json: enforced 0,1,4,7,8,9,11; advisory 2,3,5,6,14). From the next capture the quote
# selection becomes sha256:0,1,4,7,8,9,11. Only run after the Acer runs g16-30 + g16-31 and the Lenovo runs g16-20,
# otherwise the gen15 gate rejects the new selection (local_evidence_pcr_selection).
# Before kernel/GRUB updates afterwards, run tools/pcr_predict.py and pre-approve (see ../ROLLOUT.md, U-steps).
#   sudo ./g16-40-lenovo-pcr-policy.sh --verify-only | --dry-run | --apply [--no-wait] | --post-check | --rollback [LOGDIR]
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"
parse_mode "$@"
if [[ $MODE == help ]]; then sed -n 2,8p "$0"; exit 0; fi
gf_init g16-40 "$MODE"

declare -A PRE=() POST=()
ORDER=()
POLICY_SHA=2123650729293a914e222b9f9e32a8c931037c9ca964f2053b7014f11a81041e

verify() {
  local ok=0
  repo_checks || ok=1
  expect_sha "$POLICY_SRC" "$POLICY_SHA" || ok=1
  expect_sha "$SVC/phase4_attestation_gate.py" f69b899a686587460aa31575ddac774f21e9a674a8abfd575ad225edaf09a806 || { echo "REFUSE: g16-20 (gen16 gate) not installed"; ok=1; }
  expect_sha "$SVC/phase4_live_attestation.py" e1789c3ff21679ad1fdd415e247c9a524dd8cb140b9692baa81cc180b56300b8 || { echo "REFUSE: g16-10 not installed"; ok=1; }
  if [[ -e "$PCR_POLICY_DST" ]]; then echo "present $PCR_POLICY_DST $(sha "$PCR_POLICY_DST" | cut -c1-16)..."; else echo "absent  $PCR_POLICY_DST (legacy 0,1,7,11)"; fi
  echo "--- current quote selection / PCR drift against the advisory baseline"
  python3 -c 'import json; b=json.load(open("/var/lib/arda/attestation/latest/07_sovereign_attestation.json")); print("selection", b["tpm_pcr_quote"].get("pcr_selection"))' 2>&1 || true
  python3 - "$G16_DIR/../patched" "$POLICY_SRC" <<'PY' 2>&1 || true
import json, sys
sys.path.insert(0, sys.argv[1])
import pcr_policy as P
pol = P.parse_policy(json.load(open(sys.argv[2])))
try:
    live = json.load(open("/var/lib/arda/attestation/latest/02_pcr_values.json")).get("pcrs") or {}
    adv = json.load(open("/var/lib/arda/attestation/baselines/extended-pcr-advisory.json")).get("pcrs") or {}
except Exception as e:
    print("cannot read live/advisory PCRs:", e); raise SystemExit(0)
live = {str(k): str(v).lower() for k, v in live.items()}
adv = {str(k): str(v).lower() for k, v in adv.items()}
for k in pol.enforced_keys:
    if k == "11":
        print(f"PCR 11 live {live.get(k, '')[:16]}... (baseline is re-baselined per generation; not compared here)")
    else:
        if k not in live:
            print(f"PCR {k:>2} not in the current capture (selection lacks it); advisory {adv.get(k, '')[:16]}... - predict/compare with tools/pcr_predict.py before g16-40")
        else:
            print(f"PCR {k:>2} live==advisory: {live.get(k) == adv.get(k)}")
PY
  return $ok
}

case "$MODE" in
  verify) verify ;;
  dry) verify || true; echo "DRY-RUN would: snapshot $PCR_POLICY_DST; install $POLICY_SRC there; rollback stamp; wait for next timer postboot; post-checks" ;;
  apply)
    need_root
    verify || { echo "REFUSE: verify failed"; exit 1; }
    wait_postboot_idle
    snapshot "$PCR_POLICY_DST"; state_set SNAPSHOT_DIR "$LOGDIR"
    install -d -m 0755 -o root -g root "$(dirname "$PCR_POLICY_DST")"
    atomic_install "$POLICY_SRC" "$PCR_POLICY_DST" 0644
    rollback_stamp
    post_checks g16-40-applied
    before="$(postboot_start_ts)"
    if (( ! NO_WAIT )) && wait_next_postboot "$before" 480; then post_checks g16-40-after-timer; fi ;;
  post) post_checks g16-40-post
    python3 -c 'import json; b=json.load(open("/var/lib/arda/attestation/latest/07_sovereign_attestation.json")); print("selection", b["tpm_pcr_quote"].get("pcr_selection"))' 2>&1 || true ;;
  rollback)
    need_root
    dir="${ROLLBACK_DIR:-$(latest_state_dir g16-40)}"
    [[ -n "$dir" && -f "$dir/g16-40.state" ]] || { echo "REFUSE: no g16-40 state found"; exit 1; }
    restore_from "$dir" "$PCR_POLICY_DST"
    post_checks g16-40-rollback ;;
esac
