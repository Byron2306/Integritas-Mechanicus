#!/usr/bin/env bash
# g16-10 (Lenovo): install the gen16 files that are NOT measured, so the live behaviour stays gen15.
#   backend/services/pcr_policy.py            NEW  (inert until /etc/arda/attestation/pcr-policy.json exists)
#   backend/services/verdict_evidence.py      NEW  (request_digest v2 builder)
#   backend/services/ak_credential_client.py  NEW  (inert until ARDA_GEN16_VERIFIER_SESSION=1)
#   backend/services/phase4_live_attestation.py  PCR policy selection (legacy without policy file) + nonce hook
#   kernel/valinor/scripts/post_boot_valinor_gate.py  v2 local fallback + session client (off by default)
# With no policy file and no ARDA_GEN16_VERIFIER_SESSION the quote selection stays sha256:0,1,7,11 and the nonce
# stays local, so the Acer (still gen15) keeps accepting. The signed verdict becomes v2 only in the LOCAL fallback;
# the Acer keeps signing v1 until g16-20.
#   sudo ./g16-10-lenovo-unmeasured.sh --verify-only | --dry-run | --apply [--no-wait] | --post-check | --rollback [LOGDIR]
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"
parse_mode "$@"
if [[ $MODE == help ]]; then sed -n 2,12p "$0"; exit 0; fi
gf_init g16-10 "$MODE"

declare -A PRE=(
  [phase4_live_attestation.py]=76fb3fd983623c3f86c2e5432a0e953d5c986399f3ec89b538dddb639c82677e
  [post_boot_valinor_gate.py]=a19a7090f0680f83bc20eb4c00afbf38dcf61a596c35198b9bd48a8707465740
)
declare -A POST=(
  [pcr_policy.py]=46c2a4855ee6573bbdc01aff8f4fe14fe987f6a694a9b964a07c0f2f8c00e4f2
  [verdict_evidence.py]=25ff3a8b3ab6214ddd81a80a79183b688dec4a46e7b29f9061c449fa3e0f99cf
  [ak_credential_client.py]=c0f7598eb8a090d8b17414b6335e5b5d58ed93448a768714ede2f48837331cb9
  [phase4_live_attestation.py]=e1789c3ff21679ad1fdd415e247c9a524dd8cb140b9692baa81cc180b56300b8
  [post_boot_valinor_gate.py]=33af39a2a45e101349ddc3e3148fd8e2158eb426c1d55e4334ec6e3d446e5e5c
)
declare -A MODE_FOR=( [post_boot_valinor_gate.py]=0755 )
ORDER=(pcr_policy.py verdict_evidence.py ak_credential_client.py phase4_live_attestation.py post_boot_valinor_gate.py)

verify() {
  local ok=0 n
  repo_checks || ok=1
  echo "--- live files"
  show_live
  for n in "${ORDER[@]}"; do not_measured "$(target_for "$n")" || ok=1; done
  [[ "$(live_state)" != mixed ]] || { echo "REFUSE: live files are neither the gen15 pre-images nor the gen16 post-images"; ok=1; }
  echo "--- switches that must still be OFF at this step"
  [[ -e "$PCR_POLICY_DST" ]] && echo "note: $PCR_POLICY_DST exists (g16-40 already run?)" || echo "ok   no $PCR_POLICY_DST (legacy PCR selection 0,1,7,11)"
  grep -q "^ARDA_GEN16_VERIFIER_SESSION=" /etc/arda/attested-host.env 2>/dev/null && echo "note: ARDA_GEN16_VERIFIER_SESSION present in attested-host.env" || echo "ok   ARDA_GEN16_VERIFIER_SESSION not set"
  echo "--- tools for piece 5"
  for t in tpm2_activatecredential; do [[ -e "/usr/bin/$t" ]] && echo "ok   /usr/bin/$t -> $(readlink -f /usr/bin/$t)" || { echo "MISSING $t"; ok=1; }; done
  return $ok
}

case "$MODE" in
  verify) verify ;;
  dry) verify || true; echo "DRY-RUN would: snapshot ${ORDER[*]} into $LOGDIR/snapshots; install patched copies; write rollback stamp; wait for next timer postboot; post-checks" ;;
  apply)
    need_root
    verify || { echo "REFUSE: verify failed"; exit 1; }
    if [[ "$(live_state)" == post ]]; then echo "already installed; running post-checks only"; post_checks g16-10-already; exit 0; fi
    wait_postboot_idle
    install_set
    verify_installed || echo "WARN: installed sha mismatch"
    post_checks g16-10-applied
    before="$(postboot_start_ts)"
    if (( ! NO_WAIT )) && wait_next_postboot "$before" 480; then post_checks g16-10-after-timer; fi ;;
  post) post_checks g16-10-post; show_live ;;
  rollback) rollback_set; post_checks g16-10-rollback ;;
esac
