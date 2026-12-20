#!/usr/bin/env bash
# g16-30 (ACER debian-1, run ON the Acer): install the gen16 Acer-side verifier (piece 3) next to the existing one.
#   backend/services/arda_phase4_verifier_service.py  /challenge/phase4 + session-aware /verify/phase4
#   backend/services/verifier_session.py, tpm_quote_verify.py, verdict_evidence.py, pcr_policy.py   NEW
#   backend/services/tpm_ek_chain.py                   in-process Pluton EK chain (installed if absent/different)
#   backend/services/phase4_attestation_gate.py        gen16 gate: PCR set from policy (gen15 copy hard-codes
#   backend/services/attestation_service.py            0,1,7,11 -> local_evidence_pcr_selection), LAWFUL_FULL envelope
# The live Lenovo-facing Acer verifier is arda-lenovo-r13-verifier.service, which loads a gen16 OVERLAY copy of
# arda_os (PYTHONPATH drop-in .../arda-lenovo-r13-gen16/arda_os), not /usr/lib/arda. When that overlay exists the
# same files are installed there too (live fix 20 Dec 2026: the overlay still had the gen15 gate).
# Override the overlay with G16_ACER_OVERLAY=<dir containing arda_os/>; set it empty to skip the overlay.
# The new behaviour only turns on when ARDA_VERIFIER_CONFIG points at a config file (g16-31 writes it). Without it
# the service keeps gen15 behaviour, except that signed verdicts become v2 (request_digest v2).
# Does NOT restart the verifier service: the new code loads at the next restart, which Byron does separately.
# Does NOT change the signing key (see ../SIGNING-KEY.md: keep arda-lenovo-r13-20261015).
#   sudo ./g16-30-acer-verifier.sh --verify-only | --dry-run | --apply | --post-check | --rollback [LOGDIR]
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"
parse_mode "$@"
if [[ $MODE == help ]]; then sed -n 2,11p "$0"; exit 0; fi
gf_init g16-30 "$MODE"

declare -A PRE=(
  [arda_phase4_verifier_service.py]=26c333ab6b07828fec282d25aebd9dfa5d4642852ec7f6c440db6dc2052c64d8
  [phase4_attestation_gate.py]=2755c719329742ccdc8d694d6e53d5ddb3fefc7016578a6ea37f2dd9ecf8cf6e
  [attestation_service.py]=04414980882ab2a0a2989b92bd36694b1300357189c0e73d499676ac3d0395f0
)
declare -A POST=(
  [arda_phase4_verifier_service.py]=64a728ea18052b51cc76ede2165163bcb1004f2725e690c92d5c67a7abb516ce
  [verifier_session.py]=3b6b3d974070fab82ba81dbfeb11d72cb96243521ab90e9119f137c3572e8d21
  [tpm_quote_verify.py]=ab862c0df05113b3a4c0c175ac6c21f158d7f6a597cd8943a08deb5e498e97ae
  [verdict_evidence.py]=25ff3a8b3ab6214ddd81a80a79183b688dec4a46e7b29f9061c449fa3e0f99cf
  [pcr_policy.py]=46c2a4855ee6573bbdc01aff8f4fe14fe987f6a694a9b964a07c0f2f8c00e4f2
  [phase4_attestation_gate.py]=f69b899a686587460aa31575ddac774f21e9a674a8abfd575ad225edaf09a806
  [attestation_service.py]=f072c76ceceae394cbc4151608cafb48bcee6490576e84388d22f1f2a85cb905
)
ORDER=(verifier_session.py tpm_quote_verify.py verdict_evidence.py pcr_policy.py arda_phase4_verifier_service.py
       phase4_attestation_gate.py attestation_service.py)
OVERLAY="${G16_ACER_OVERLAY-/home/byron/arda-lenovo-r13-gen16}"
OVERLAY_SVC=""
[[ -n "$OVERLAY" && -d "$OVERLAY/arda_os/backend/services" ]] && OVERLAY_SVC="$OVERLAY/arda_os/backend/services"
overlay_files() { # absolute overlay paths this step manages
  local n
  [[ -n "$OVERLAY_SVC" ]] || return 0
  for n in "${ORDER[@]}" tpm_ek_chain.py; do echo "$OVERLAY_SVC/$n"; done
}
overlay_state() { # prints none | post | pending for the overlay copies
  local f n bad=0
  [[ -n "$OVERLAY_SVC" ]] || { echo none; return; }
  for n in "${ORDER[@]}"; do
    f="$OVERLAY_SVC/$n"
    [[ -f "$f" && "$(sha "$f")" == "${POST[$n]}" ]] || bad=1
  done
  [[ -f "$OVERLAY_SVC/tpm_ek_chain.py" && "$(sha "$OVERLAY_SVC/tpm_ek_chain.py")" == "$EKCHAIN_SHA" ]] || bad=1
  (( bad )) && echo pending || echo post
}
show_overlay() {
  local f
  if [[ -z "$OVERLAY_SVC" ]]; then echo "overlay: none (${OVERLAY:-unset})"; return; fi
  echo "--- overlay $OVERLAY_SVC (loaded by arda-lenovo-r13-verifier.service when its drop-in sets PYTHONPATH there)"
  while read -r f; do
    if [[ -e "$f" ]]; then echo "overlay $(sha "$f" | cut -c1-16)... $f"; else echo "overlay ABSENT $f"; fi
  done < <(overlay_files)
  echo "overlay state: $(overlay_state)"
}
install_overlay() {
  local n f
  [[ -n "$OVERLAY_SVC" ]] || return 0
  while read -r f; do snapshot "$f"; done < <(overlay_files)
  state_set SNAPSHOT_DIR "$LOGDIR"
  for n in "${ORDER[@]}"; do
    f="$OVERLAY_SVC/$n"
    if [[ ! -f "$f" || "$(sha "$f")" != "${POST[$n]}" ]]; then atomic_install "$PATCHED/$n" "$f" 0644; fi
  done
  f="$OVERLAY_SVC/tpm_ek_chain.py"
  if [[ ! -f "$f" || "$(sha "$f")" != "$EKCHAIN_SHA" ]]; then atomic_install "$G16_DIR/../src/tpm_ek_chain.py" "$f" 0644; fi
  rollback_stamp
}
rollback_overlay() { # restore overlay files recorded in this step's snapshot (older snapshots have none)
  local dir="$1" f
  [[ -f "$dir/snapshots/MANIFEST" ]] || return 0
  while read -r f; do
    [[ "$f" == "$SVC/"* ]] && continue
    snapshot "$f"
    restore_from "$dir" "$f"
  done < <(awk '{print $NF}' "$dir/snapshots/MANIFEST" | grep -F "/arda_os/backend/services/" | sort -u)
}
declare -A MODE_FOR=()
EKCHAIN_SHA=028973b242af58819147aa9f3a713f87946acc9344f8ee4690ee8338bbf817d8
ROLLBACK_EXTRA=("$SVC/tpm_ek_chain.py")

verify() {
  local ok=0
  echo "--- host: $(hostname) (expected the Acer, debian-1)"
  [[ "$(hostname)" == debian-1 ]] || echo "note: hostname is not debian-1; make sure this is the Acer"
  repo_checks || ok=1
  expect_sha "$G16_DIR/../src/tpm_ek_chain.py" "$EKCHAIN_SHA" || ok=1
  echo "--- live files"
  show_live
  if [[ -e "$SVC/tpm_ek_chain.py" ]]; then echo "live $(sha "$SVC/tpm_ek_chain.py" | cut -c1-16)... tpm_ek_chain.py"; else echo "live ABSENT tpm_ek_chain.py (will be installed)"; fi
  show_overlay
  if [[ "$(live_state)" == mixed ]]; then
    if [[ "$(overlay_state)" == pending || "$(overlay_state)" == post ]]; then
      echo "note: $SVC is mixed; the live verifier loads the overlay instead (see overlay state)"
    else
      echo "REFUSE: live files are neither the gen15 pre-images nor the gen16 post-images (Acer copy may differ from the Lenovo's; compare before continuing)"; ok=1
    fi
  fi
  echo "--- tools / trust"
  command -v tpm2_makecredential >/dev/null || command -v tpm2 >/dev/null && echo "ok   tpm2_makecredential available" || { echo "MISSING tpm2_makecredential"; ok=1; }
  python3 -c 'import cryptography; print("ok   python cryptography", cryptography.__version__)' || { echo "MISSING python3 cryptography"; ok=1; }
  ls -l /etc/arda/trust/microsoft-pluton 2>&1 | sed 's/^/  /'
  echo "--- verifier health (read-only)"
  curl -s -m 5 http://127.0.0.1:8766/api/health | python3 -c 'import json,sys; d=json.load(sys.stdin); s=d.get("signer") or {}; print(json.dumps({"ok": d.get("ok"), "verifier_id": d.get("verifier_id"), "signer_key_id": s.get("key_id"), "signed_verdicts_enabled": d.get("signed_verdicts_enabled")}))' 2>&1 || echo "health endpoint not reachable on 127.0.0.1:8766"
  return $ok
}

acer_post() {
  local tag="$1"
  verify_installed || echo "installed sha mismatch"
  curl -s -m 5 http://127.0.0.1:8766/api/health > "$LOGDIR/$tag.health.json" 2>&1 || true
  echo "health saved: $LOGDIR/$tag.health.json (service not restarted by this script)"
}

case "$MODE" in
  verify) verify ;;
  dry) verify || true; echo "DRY-RUN would: snapshot ${ORDER[*]} + tpm_ek_chain.py (and the overlay copies if present); install patched copies; rollback stamp; no restart" ;;
  apply)
    need_root
    verify || { echo "REFUSE: verify failed"; exit 1; }
    if [[ "$(live_state)" == post && "$(overlay_state)" != pending ]]; then echo "already installed"; acer_post g16-30-already; exit 0; fi
    if [[ "$(live_state)" == pre ]]; then
      install_set
    elif [[ "$(live_state)" == mixed ]]; then
      echo "note: leaving $SVC untouched (mixed); updating the overlay only"
    fi
    if [[ "$(live_state)" != mixed ]] && [[ ! -f "$SVC/tpm_ek_chain.py" || "$(sha "$SVC/tpm_ek_chain.py")" != "$EKCHAIN_SHA" ]]; then
      snapshot "$SVC/tpm_ek_chain.py"; atomic_install "$G16_DIR/../src/tpm_ek_chain.py" "$SVC/tpm_ek_chain.py" 0644
    fi
    if [[ "$(overlay_state)" == pending ]]; then echo "--- overlay: installing gen16 copies"; install_overlay; fi
    acer_post g16-30-applied ;;
  post) acer_post g16-30-post; show_live ;;
  rollback)
    dir="${ROLLBACK_DIR:-$(latest_state_dir g16-30)}"
    rollback_set
    [[ -n "$dir" ]] && rollback_overlay "$dir"
    acer_post g16-30-rollback ;;
esac
