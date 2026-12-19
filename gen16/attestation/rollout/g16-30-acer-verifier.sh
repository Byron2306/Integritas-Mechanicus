#!/usr/bin/env bash
# g16-30 (ACER debian-1, run ON the Acer): install the gen16 Acer-side verifier (piece 3) next to the existing one.
#   backend/services/arda_phase4_verifier_service.py  /challenge/phase4 + session-aware /verify/phase4
#   backend/services/verifier_session.py, tpm_quote_verify.py, verdict_evidence.py, pcr_policy.py   NEW
#   backend/services/tpm_ek_chain.py                   in-process Pluton EK chain (installed if absent/different)
# The new behaviour only turns on when ARDA_VERIFIER_CONFIG points at a config file (g16-31 writes it). Without it
# the service keeps gen15 behaviour, except that signed verdicts become v2 (request_digest v2).
# Does NOT restart the verifier service: the new code loads at the next restart, which Byron does separately.
# Does NOT change the signing key (see ../SIGNING-KEY.md: keep arda-lenovo-r13-20261015).
#   sudo ./g16-30-acer-verifier.sh --verify-only | --dry-run | --apply | --post-check | --rollback [LOGDIR]
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"
parse_mode "$@"
if [[ $MODE == help ]]; then sed -n 2,11p "$0"; exit 0; fi
gf_init g16-30 "$MODE"

declare -A PRE=( [arda_phase4_verifier_service.py]=26c333ab6b07828fec282d25aebd9dfa5d4642852ec7f6c440db6dc2052c64d8 )
declare -A POST=(
  [arda_phase4_verifier_service.py]=64a728ea18052b51cc76ede2165163bcb1004f2725e690c92d5c67a7abb516ce
  [verifier_session.py]=3b6b3d974070fab82ba81dbfeb11d72cb96243521ab90e9119f137c3572e8d21
  [tpm_quote_verify.py]=ab862c0df05113b3a4c0c175ac6c21f158d7f6a597cd8943a08deb5e498e97ae
  [verdict_evidence.py]=25ff3a8b3ab6214ddd81a80a79183b688dec4a46e7b29f9061c449fa3e0f99cf
  [pcr_policy.py]=46c2a4855ee6573bbdc01aff8f4fe14fe987f6a694a9b964a07c0f2f8c00e4f2
)
ORDER=(verifier_session.py tpm_quote_verify.py verdict_evidence.py pcr_policy.py arda_phase4_verifier_service.py)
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
  [[ "$(live_state)" != mixed ]] || { echo "REFUSE: live files are neither the gen15 pre-images nor the gen16 post-images (Acer copy may differ from the Lenovo's; compare before continuing)"; ok=1; }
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
  dry) verify || true; echo "DRY-RUN would: snapshot ${ORDER[*]} + tpm_ek_chain.py; install patched copies; rollback stamp; no restart" ;;
  apply)
    need_root
    verify || { echo "REFUSE: verify failed"; exit 1; }
    if [[ "$(live_state)" == post ]]; then echo "already installed"; acer_post g16-30-already; exit 0; fi
    install_set
    if [[ ! -f "$SVC/tpm_ek_chain.py" || "$(sha "$SVC/tpm_ek_chain.py")" != "$EKCHAIN_SHA" ]]; then
      snapshot "$SVC/tpm_ek_chain.py"; atomic_install "$G16_DIR/../src/tpm_ek_chain.py" "$SVC/tpm_ek_chain.py" 0644
    fi
    acer_post g16-30-applied ;;
  post) acer_post g16-30-post; show_live ;;
  rollback) rollback_set; acer_post g16-30-rollback ;;
esac
