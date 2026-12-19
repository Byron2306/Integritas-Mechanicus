#!/usr/bin/env bash
# g16-20 (Lenovo, MEASURED files, GATED: gen16 admission): install the gen16 gate and envelope service.
#   backend/services/phase4_attestation_gate.py  PCR set from policy, strict baseline (fs-verity, measured-paths.list)
#   backend/services/attestation_service.py      LAWFUL_FULL in the envelope boot_context (fs-verity, measured)
# Both carry fs-verity ('V' in lsattr). --apply therefore refuses while verity is enabled unless
# G16_ALLOW_MEASURED_REPLACE=1 is set, and even then the change alters the measured set: it belongs to the gen16
# admission (re-measure, CF leaf, Rekor), which needs Byron's explicit go. Run g16-10 first.
#   sudo ./g16-20-lenovo-measured.sh --verify-only | --dry-run | --apply | --post-check | --rollback [LOGDIR]
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"
parse_mode "$@"
if [[ $MODE == help ]]; then sed -n 2,9p "$0"; exit 0; fi
gf_init g16-20 "$MODE"

declare -A PRE=(
  [phase4_attestation_gate.py]=2755c719329742ccdc8d694d6e53d5ddb3fefc7016578a6ea37f2dd9ecf8cf6e
  [attestation_service.py]=04414980882ab2a0a2989b92bd36694b1300357189c0e73d499676ac3d0395f0
)
declare -A POST=(
  [phase4_attestation_gate.py]=f69b899a686587460aa31575ddac774f21e9a674a8abfd575ad225edaf09a806
  [attestation_service.py]=f072c76ceceae394cbc4151608cafb48bcee6490576e84388d22f1f2a85cb905
)
declare -A MODE_FOR=()
ORDER=(phase4_attestation_gate.py attestation_service.py)
G16_10_LIVE=e1789c3ff21679ad1fdd415e247c9a524dd8cb140b9692baa81cc180b56300b8

verify() {
  local ok=0 n
  repo_checks || ok=1
  echo "--- g16-10 installed?"
  expect_sha "$SVC/phase4_live_attestation.py" "$G16_10_LIVE" || { echo "REFUSE: run g16-10 first"; ok=1; }
  for n in pcr_policy.py verdict_evidence.py ak_credential_client.py; do [[ -f "$SVC/$n" ]] && echo "ok   $n present" || { echo "MISSING $SVC/$n (g16-10)"; ok=1; }; done
  echo "--- live measured files"
  show_live
  for n in "${ORDER[@]}"; do echo "lsattr $(lsattr "$(target_for "$n")" 2>/dev/null)"; done
  [[ "$(live_state)" != mixed ]] || { echo "REFUSE: live files are neither the gen15 pre-images nor the gen16 post-images"; ok=1; }
  echo "--- current envelope boot_context classification"
  python3 -c 'import json; e=json.load(open("/var/lib/arda/attestation/latest/09_attestation_envelope.json")); b=json.load(open("/var/lib/arda/attestation/latest/07_sovereign_attestation.json")); print(json.dumps({"envelope": (e.get("payload") or {}).get("boot_context", {}).get("classification"), "local_evidence": b.get("boot_state")}))' 2>&1 || true
  return $ok
}

verity_blocks() {
  local n
  for n in "${ORDER[@]}"; do fsverity measure "$(target_for "$n")" >/dev/null 2>&1 && return 0; done
  return 1
}

case "$MODE" in
  verify) verify ;;
  dry) verify || true; echo "DRY-RUN would: refuse while fs-verity is enabled (unless G16_ALLOW_MEASURED_REPLACE=1); snapshot ${ORDER[*]}; install patched copies; rollback stamp; post-checks" ;;
  apply)
    need_root
    verify || { echo "REFUSE: verify failed"; exit 1; }
    if [[ "$(live_state)" == post ]]; then echo "already installed; running post-checks only"; post_checks g16-20-already; exit 0; fi
    if verity_blocks && [[ "${G16_ALLOW_MEASURED_REPLACE:-0}" != 1 ]]; then
      echo "REFUSE: target files have fs-verity. Replacing measured code is part of the gen16 admission; see ROLLOUT.md (G-steps)."
      exit 3
    fi
    wait_postboot_idle
    install_set
    verify_installed || echo "WARN: installed sha mismatch"
    post_checks g16-20-applied ;;
  post) post_checks g16-20-post; show_live ;;
  rollback)
    rollback_set
    echo "--- restoring fs-verity on rolled-back gen15 measured files (required for restore_ring0_boot_state at reboot)"
    declare -A GEN15_VERITY=(
      [attestation_service.py]=sha256:0d602b4ae2d3bfff430ceb45ff41a3a761f3c5449b63298ed19d407190c24ed7
      [phase4_attestation_gate.py]=sha256:e2e14c3e49bf639a0aaf0d2b3a82d2e66e4c1f5fe2afb4a94bd788770512e73d
    )
    for n in "${ORDER[@]}"; do
      t="$(target_for "$n")"
      if ! fsverity measure "$t" >/dev/null 2>&1; then
        fsverity enable "$t"
        echo "enabled fs-verity on $t"
      fi
      got="$(fsverity measure "$t" | awk '{print $1}')"
      want="${GEN15_VERITY[$n]}"
      if [[ "$got" == "$want" ]]; then
        echo "ok   fs-verity $t $got"
      else
        echo "WARN fs-verity mismatch on $t: got=$got want=$want (DO NOT REBOOT until fixed)"
      fi
    done
    post_checks g16-20-rollback ;;
esac
