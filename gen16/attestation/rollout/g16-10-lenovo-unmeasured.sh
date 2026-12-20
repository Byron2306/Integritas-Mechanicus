#!/usr/bin/env bash
# g16-10 (Lenovo): install the gen16 files that are NOT measured, so the live behaviour stays gen15.
#   backend/services/pcr_policy.py            NEW  (inert until /etc/arda/attestation/pcr-policy.json exists)
#   backend/services/verdict_evidence.py      NEW  (request_digest v2 builder)
#   backend/services/ak_credential_client.py  NEW  (inert until ARDA_GEN16_VERIFIER_SESSION=1)
#   backend/services/tpm_quote_verify.py      NEW  (imported by the Lenovo gen16 modules; installed by hand on
#                                                   20 Dec 2026 because g16-10 originally omitted it)
# ak_credential_client.py carries the live Pluton fix (endorsement PolicySecret session, -P session:<ctx>).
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
  [ak_credential_client.py]=889e42e0f4d1f13a06aa9306d35d9b1a472ac77c8920492ab5896f25dfef3ee8
  [tpm_quote_verify.py]=ab862c0df05113b3a4c0c175ac6c21f158d7f6a597cd8943a08deb5e498e97ae
  [phase4_live_attestation.py]=e1789c3ff21679ad1fdd415e247c9a524dd8cb140b9692baa81cc180b56300b8
  [post_boot_valinor_gate.py]=33af39a2a45e101349ddc3e3148fd8e2158eb426c1d55e4334ec6e3d446e5e5c
)
declare -A MODE_FOR=( [post_boot_valinor_gate.py]=0755 )
ORDER=(pcr_policy.py verdict_evidence.py ak_credential_client.py tpm_quote_verify.py phase4_live_attestation.py post_boot_valinor_gate.py)


# Files of the first g16-10 whose live copy may predate the live hardware fixes (20 Dec 2026).
# ak_credential_client.py c0f7598e = first g16-10 copy; the 01:42 policy fix without the session: prefix is
# accepted too only as an upgrade source (either may be replaced by the pinned 889e42e0 copy).
declare -A UPGRADE_FROM=(
  [ak_credential_client.py]="c0f7598eb8a090d8b17414b6335e5b5d58ed93448a768714ede2f48837331cb9 56c34189e4959771f1745197f4a82d09b459fa3ee51f133960cf07f92b6dc680"
)
UPGRADE_SET=(ak_credential_client.py tpm_quote_verify.py)

file_state() { # name -> post | pre | upgrade | other
  local n="$1" t cur
  t="$(target_for "$n")"
  if [[ -e "$t" ]]; then cur="$(sha "$t")"; else cur="ABSENT"; fi
  if [[ "$cur" == "${POST[$n]}" ]]; then echo post; return; fi
  if [[ -n "${PRE[$n]:-}" ]]; then [[ "$cur" == "${PRE[$n]}" ]] && { echo pre; return; }
  else [[ "$cur" == ABSENT ]] && { echo pre; return; }; fi
  local u
  for u in ${UPGRADE_FROM[$n]:-}; do [[ "$cur" == "$u" ]] && { echo upgrade; return; }; done
  echo other
}

upgrade_pending() { # true when the mixed state is exactly: every non-upgrade file post, upgrade files post/pre/upgrade,
                    # and at least one upgrade file not yet post
  local n s pending=0
u_in() { local x; for x in "${UPGRADE_SET[@]}"; do [[ "$x" == "$1" ]] && return 0; done; return 1; }
  for n in "${ORDER[@]}"; do
    s="$(file_state "$n")"
    if u_in "$n"; then
      [[ "$s" == other ]] && return 1
      [[ "$s" == post ]] || pending=1
    else
      [[ "$s" == post ]] || return 1
    fi
  done
  (( pending ))
}

upgrade_set() { # snapshot + install only the upgrade files that are not yet post
  local n t
  for n in "${UPGRADE_SET[@]}"; do [[ "$(file_state "$n")" == post ]] || snapshot "$(target_for "$n")"; done
  state_set SNAPSHOT_DIR "$LOGDIR"
  state_set MODE upgrade
  for n in "${UPGRADE_SET[@]}"; do
    t="$(target_for "$n")"
    [[ "$(file_state "$n")" == post ]] || atomic_install "$PATCHED/$n" "$t" "${MODE_FOR[$n]:-0644}"
  done
  rollback_stamp
}

verify() {
  local ok=0 n
  repo_checks || ok=1
  echo "--- live files"
  show_live
  for n in "${ORDER[@]}"; do not_measured "$(target_for "$n")" || ok=1; done
  st="$(live_state)"
  echo "--- state detail"
  for n in "${ORDER[@]}"; do echo "  $n: $(file_state "$n")"; done
  if [[ "$st" == mixed ]]; then
    if upgrade_pending; then
      echo "note: UPGRADE pending: gen16 files from the first g16-10 are installed, but tpm_quote_verify.py and/or the"
      echo "      Pluton-fixed ak_credential_client.py are not yet at the pinned post sha. --apply installs only those."
    else
      echo "REFUSE: live files are neither the gen15 pre-images nor the gen16 post-images"; ok=1
    fi
  fi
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
    if [[ "$(live_state)" == mixed ]] && upgrade_pending; then
      echo "--- upgrade: installing the live-fix copies (${UPGRADE_SET[*]}) only"
      upgrade_set
      verify_installed || echo "WARN: installed sha mismatch"
      post_checks g16-10-upgraded
      exit 0
    fi
    install_set
    verify_installed || echo "WARN: installed sha mismatch"
    post_checks g16-10-applied
    before="$(postboot_start_ts)"
    if (( ! NO_WAIT )) && wait_next_postboot "$before" 480; then post_checks g16-10-after-timer; fi ;;
  post) post_checks g16-10-post; show_live ;;
  rollback)
    need_root
    dir="${ROLLBACK_DIR:-$(latest_state_dir g16-10)}"
    [[ -n "$dir" && -f "$dir/g16-10.state" ]] || { echo "REFUSE: no g16-10 state found (pass the log dir)"; exit 1; }
    if grep -qx "MODE=upgrade" "$dir/g16-10.state"; then
      # upgrade run: restore only the files that upgrade snapshotted (the earlier live copies)
      echo "rolling back the upgrade from snapshots in $dir"
      for n in "${UPGRADE_SET[@]}"; do
        t="$(target_for "$n")"
        if grep -qE " $t\$" "$dir/snapshots/MANIFEST"; then snapshot "$t"; restore_from "$dir" "$t"; fi
      done
    else
      rollback_set
      # g16-10 runs from before tpm_quote_verify.py joined this step have no snapshot record for it;
      # it was absent before gen16, so remove it if it is still the pinned gen16 copy.
      t="$SVC/tpm_quote_verify.py"
      if ! grep -qE " $t\$" "$dir/snapshots/MANIFEST"; then
        if [[ -e "$t" && "$(sha "$t")" == "${POST[tpm_quote_verify.py]}" ]]; then
          snapshot "$t"; rm -f -- "$t"; echo "restored: removed $t (absent before gen16; not in that snapshot)"
        fi
      fi
    fi
    echo "install state after rollback: $(live_state)"
    post_checks g16-10-rollback ;;
esac
