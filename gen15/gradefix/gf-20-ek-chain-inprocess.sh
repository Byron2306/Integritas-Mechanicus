#!/usr/bin/env bash
# gf-20: verify the TPM EK chain in-process (no openssl exec) and report it honestly.
#
# Root cause: phase4_live_attestation._verify_microsoft_pluton_nv_ek_certificate exec's
# /usr/bin/openssl. The post-boot gate enrolls its own cgroup in the ARDA scoped_strict LSM
# and projects measured-exec rows only for REQUIRED_TOOLS (tpm2*) + python3/env/bash
# (post_boot_valinor_gate.py:285-302,348-412), so the LSM returns -EPERM for openssl
# (arda_physical_lsm.c bprm_check: MEASURED_EXEC_MISS). The capture then records
# chain_verified=false, but manufacturer_rooted is computed without chain_verified.
#
# Installs (all four are unmeasured: not in measured-paths.list, no fs-verity):
#   backend/services/tpm_ek_chain.py            NEW  in-process chain + SPKI verification (pinned anchors)
#   backend/services/phase4_live_attestation.py the Pluton path uses tpm_ek_chain, execs only tpm2
#   backend/services/valinor_os_grade.py        ek_chain advisory / fail-closed switch
#   backend/services/valinor_os_grade_live.py   grader re-verifies the captured chain in-process
# Grade stays exactly as today (advisory) until gf-21 writes /etc/arda/os-grade-policy.json.
#   sudo ./gf-20-ek-chain-inprocess.sh --verify-only | --dry-run | --apply [--no-wait] | --upgrade | --post-check | --rollback [LOGDIR]
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"
parse_mode "$@"
if [[ $MODE == help ]]; then sed -n 2,19p "$0"; exit 0; fi
gf_init gf-20 "$MODE"

declare -A PRE=(
  [phase4_live_attestation.py]=884fd6b56695e2d0992d63f463c80414b2e62eaf5d8a0373d65f1c8d44e4a90f
  [valinor_os_grade.py]=9f879da605f02b511f74e52e1bab1b133fae46d3c5c51758baaf89fb57793c21
  [valinor_os_grade_live.py]=00942574bdf4d88f113b150e91ff2e0ed4975fbf19d92f08353f44d39a7dbb48
)
declare -A POST=(
  [tpm_ek_chain.py]=028973b242af58819147aa9f3a713f87946acc9344f8ee4690ee8338bbf817d8
  [phase4_live_attestation.py]=76fb3fd983623c3f86c2e5432a0e953d5c986399f3ec89b538dddb639c82677e
  [valinor_os_grade.py]=bc3df70f85b3b240cfa1af7a6deb3d451e5daad449bd6d7acd6e337e69b22492
  [valinor_os_grade_live.py]=b9102f3e517bc4ec732527f8c1cce35af917a9b518477a6cb3eb4c443a62a65c
)
# first gf-20 post-images (installed 2026-12-15 02:48): grader looked for certificate_path in
# 07_sovereign_attestation.json, which _assemble_bundle never writes -> "evidence_file_missing:".
declare -A PREV=(
  [tpm_ek_chain.py]=028973b242af58819147aa9f3a713f87946acc9344f8ee4690ee8338bbf817d8
  [phase4_live_attestation.py]=76fb3fd983623c3f86c2e5432a0e953d5c986399f3ec89b538dddb639c82677e
  [valinor_os_grade.py]=bc3df70f85b3b240cfa1af7a6deb3d451e5daad449bd6d7acd6e337e69b22492
  [valinor_os_grade_live.py]=160bbebb1529ad58dd917826a34e5fc87dab895380d5a91229f652e29a0d017a
)
ORDER=(tpm_ek_chain.py valinor_os_grade.py valinor_os_grade_live.py phase4_live_attestation.py)

installed_state() { # prints pre|prev|post|mixed
  # post and prev share three files, so classify per file against each pinned set.
  local n tot=0 is_pre is_prev is_post all_pre=1 all_prev=1 all_post=1 cur
  for n in "${ORDER[@]}"; do
    tot=$((tot + 1)); is_pre=0; is_prev=0; is_post=0
    if [[ -f "$SVC/$n" ]]; then
      cur="$(sha "$SVC/$n")"
      [[ "$cur" == "${POST[$n]}" ]] && is_post=1
      [[ "$cur" == "${PREV[$n]}" ]] && is_prev=1
      [[ -n "${PRE[$n]:-}" && "$cur" == "${PRE[$n]}" ]] && is_pre=1
    elif [[ $n == tpm_ek_chain.py ]]; then
      is_pre=1
    fi
    (( is_pre )) || all_pre=0
    (( is_prev )) || all_prev=0
    (( is_post )) || all_post=0
  done
  if (( all_post )); then echo post; elif (( all_prev )); then echo prev; elif (( all_pre )); then echo pre; else echo mixed; fi
}

verify() {
  local ok=0 n
  echo "--- 1. repo post-images rebuild from pinned pre-images"
  (cd "$GF_DIR" && python3 -B make_gradefix.py --check) || ok=1
  for n in "${ORDER[@]}"; do expect_sha "$GF_DIR/patched/$n" "${POST[$n]}" || ok=1; done
  echo "--- 2. live files"
  for n in "${ORDER[@]}"; do
    if [[ -e "$SVC/$n" ]]; then echo "live $(sha "$SVC/$n" | cut -c1-16)... $n"; else echo "live ABSENT $n"; fi
    not_measured "$SVC/$n" || ok=1
  done
  echo "install state: $(installed_state)"
  [[ "$(installed_state)" != mixed ]] || { echo "REFUSE: live files are neither the pinned pre-images, the first gf-20 post-images, nor the current post-images"; ok=1; }
  [[ "$(installed_state)" != prev ]] || echo "UPGRADE AVAILABLE: first gf-20 post-images installed -> sudo $0 --upgrade (snapshots first; rollback restores them)"
  echo "--- 3. python3 + cryptography (in-process, no exec)"
  /usr/bin/python3 -c 'import cryptography; print("cryptography", cryptography.__version__)' || ok=1
  echo "--- 4. trust anchors /etc/arda/trust/microsoft-pluton match the pinned official certificates"
  /usr/bin/python3 -B - "$GF_DIR/patched/tpm_ek_chain.py" <<'PY' || ok=1
import importlib.util, sys
spec = importlib.util.spec_from_file_location("tec", sys.argv[1]); m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
from pathlib import Path
bad = 0
for name, pin in m.PINNED_ANCHOR_SHA256.items():
    got = m._fp(m._load_cert((Path(m.PLUTON_TRUST_DIR) / name).read_bytes()))
    print(("ok  " if got == pin else "BAD ") + name + " " + got[:16] + "...")
    bad |= got != pin
raise SystemExit(bad)
PY
  echo "--- 5. why openssl is denied today (from the last timer run; no BPF access)"
  python3 - /var/lib/arda/postboot/latest.json <<'PY' || true
import json, sys
d = json.load(open(sys.argv[1]))
out = (d.get("live_attestation") or {}).get("output") or ""
try:
    ctx = json.loads(out)
except Exception:
    ctx = {}
proj = ctx.get("current_cgroup_projection") or {}
paths = sorted({e.get("path") for e in proj.get("projected_exec_entries", []) if isinstance(e, dict)})
print("postboot cgroup measured-exec projection:", paths or "(not in this diagnostics file; a manual gate run overwrites it until the next timer run)")
print("openssl projected:", any(p and p.endswith("/openssl") for p in paths))
print("last_deny_event:", json.dumps(ctx.get("last_deny_event"))[:300])
PY
  echo "--- 6. dry chain verification of the CURRENT evidence with the new in-process verifier"
  set +e
  /usr/bin/python3 -B "$GF_DIR/patched/tpm_ek_chain.py" \
      --ek-cert "$EVID/03_ek_cert_0x01c00002.bin" \
      --device-ekica "$EVID/03_pluton_device_ekica.der" \
      --tpm-ek-public-pem "$EVID/03_ek_public.pem" > "$LOGDIR/gf-20.dry-chain.json"; rc=$?
  set -e
  echo "EK public key source: $EVID/03_ek_public.pem (tpm2 readpublic default output = binary TPM2B_PUBLIC, despite the .pem name)"
  python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print({k:d.get(k) for k in ("chain_verified","spki_match","reason","tpm_ek_public_format","tpm_ek_spki_sha256","leaf_spki_sha256","spki_error","root_sha256")}); print([c["subject"] for c in d.get("chain",[])])' "$LOGDIR/gf-20.dry-chain.json"
  (( rc == 0 )) || { echo "REFUSE: the in-process verifier does not verify today's evidence"; ok=1; }
  if [[ -r "$EVID/03_pluton_ek_public.pem" ]]; then
    echo "cross-check with $EVID/03_pluton_ek_public.pem (the PEM the live capture compares; used by the installed verifier and the grader)"
    set +e
    /usr/bin/python3 -B "$GF_DIR/patched/tpm_ek_chain.py" \
        --ek-cert "$EVID/03_ek_cert_0x01c00002.bin" \
        --device-ekica "$EVID/03_pluton_device_ekica.der" \
        --tpm-ek-public-pem "$EVID/03_pluton_ek_public.pem" > "$LOGDIR/gf-20.dry-chain-pluton-pem.json"; rc2=$?
    set -e
    python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print({k:d.get(k) for k in ("chain_verified","spki_match","reason","tpm_ek_public_format","tpm_ek_spki_sha256","leaf_spki_sha256","spki_error")})' "$LOGDIR/gf-20.dry-chain-pluton-pem.json"
    (( rc2 == 0 )) || { echo "REFUSE: the PEM EK public key does not match the EK certificate"; ok=1; }
  else
    echo "note: $EVID/03_pluton_ek_public.pem absent or unreadable here (written by the Pluton capture path; run as root to include this cross-check)"
  fi
  echo "--- 7. grade preview with the new modules (nothing installed)"
  python3 -B "$GF_DIR/gf_preview.py" --policy advisory || { echo "advisory preview NOT ok"; ok=1; }
  python3 -B "$GF_DIR/gf_preview.py" --policy strict || echo "(expected before the next capture: strict fails while the capture still says chain_verified=false; that is why gf-21 comes after gf-20 + one timer run)"
  echo "--- 8. patched grader re-verification of the current evidence (read-only)"
  grader_regrade_preview || ok=1
  echo "--- current capture"
  show_identity
  return $ok
}

grader_regrade_preview() {
  python3 -B - "$GF_DIR/patched/valinor_os_grade_live.py" "$GF_DIR/patched/tpm_ek_chain.py" "$EVID/07_sovereign_attestation.json" /var/lib/arda/verifier/latest-verdict.json <<'PY'
import importlib.util, json, os, sys
from pathlib import Path
sys.path.insert(0, os.environ.get("ARDA_SRC_ROOT", "/usr/lib/arda/src/arda_os"))
def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path); m = importlib.util.module_from_spec(spec)
    sys.modules[name] = m; spec.loader.exec_module(m); return m
live = load("gf_live_preview", sys.argv[1])
tec = load("backend.services.tpm_ek_chain", sys.argv[2])
live.verify_pluton_ek = tec.verify_pluton_ek
verdict = json.loads(Path(sys.argv[4]).read_text())
r = live.inspect_ek_chain_evidence(verdict, Path(sys.argv[3]))
print(json.dumps({k: r.get(k) for k in ("verified", "reason", "ek_cert_name", "ek_cert_name_source",
      "capture_chain_verified", "regrade_chain_verified", "regrade_spki_match", "bundle_chain_hash",
      "verdict_chain_hash")}, indent=1))
raise SystemExit(0 if r.get("verified") is True else 1)
PY
}

apply() {
  need_root
  [[ -e "$GRADE_POLICY" ]] && echo "note: $GRADE_POLICY exists: $(cat "$GRADE_POLICY")"
  if [[ "$(installed_state)" == post ]]; then echo "already installed"; post_checks gf-20-already; return 0; fi
  if [[ "$(installed_state)" == prev ]]; then echo "REFUSE: first gf-20 post-images installed; use --upgrade (snapshots first, rollback restores them)"; exit 1; fi
  verify
  wait_postboot_idle
  local n before
  for n in "${ORDER[@]}"; do snapshot "$SVC/$n"; done
  state_set SNAPSHOT_DIR "$LOGDIR"
  before="$(postboot_start_ts)"
  for n in "${ORDER[@]}"; do atomic_install "$GF_DIR/patched/$n" "$SVC/$n" 0644; done
  for n in "${ORDER[@]}"; do expect_sha "$SVC/$n" "${POST[$n]}"; done
  echo "--- import check (no bytecode written)"
  if ! (cd "$ARDA_SRC" && PYTHONPATH="$ARDA_SRC" python3 -B -c 'import backend.services.tpm_ek_chain, backend.services.valinor_os_grade, backend.services.valinor_os_grade_live, backend.services.phase4_live_attestation; print("imports ok")'); then
    echo "IMPORT FAILED -> automatic rollback"; rollback_from "$LOGDIR"; exit 1
  fi
  post_checks gf-20-installed
  if (( NO_WAIT )); then echo "--no-wait: run '$0 --post-check' after the next postboot timer run"; return 0; fi
  wait_next_postboot "$before" 480 || return 0
  echo "--- capture after install"
  show_identity
  if capture_ek_ok; then echo "CAPTURE: EK chain + SPKI verified in-process"; else echo "CAPTURE: EK chain NOT verified - do not run gf-21; inspect $EVID/03_tpm_identity.json"; fi
  post_checks gf-20-after-capture
}

upgrade() {
  need_root
  local st n
  st="$(installed_state)"
  if [[ "$st" == post ]]; then echo "already on the current post-images"; post_checks gf-20-upgrade-already; return 0; fi
  if [[ "$st" != prev ]]; then echo "REFUSE: --upgrade needs the first gf-20 post-images installed (state: $st)"; exit 1; fi
  verify
  wait_postboot_idle
  for n in "${ORDER[@]}"; do snapshot "$SVC/$n"; done
  state_set SNAPSHOT_DIR "$LOGDIR"
  state_set UPGRADE_FROM prev
  atomic_install "$GF_DIR/patched/valinor_os_grade_live.py" "$SVC/valinor_os_grade_live.py" 0644
  for n in "${ORDER[@]}"; do expect_sha "$SVC/$n" "${POST[$n]}"; done
  echo "--- import check (no bytecode written)"
  if ! (cd "$ARDA_SRC" && PYTHONPATH="$ARDA_SRC" python3 -B -c 'import backend.services.tpm_ek_chain, backend.services.valinor_os_grade, backend.services.valinor_os_grade_live, backend.services.phase4_live_attestation; print("imports ok")'); then
    echo "IMPORT FAILED -> automatic rollback to the first gf-20 post-images"; rollback_from "$LOGDIR"; exit 1
  fi
  echo "--- installed grader re-verification (read-only)"
  (cd "$ARDA_SRC" && PYTHONPATH="$ARDA_SRC" python3 -B - <<'PY'
import json
from pathlib import Path
from backend.services.valinor_os_grade_live import inspect_ek_chain_evidence
v = json.loads(Path("/var/lib/arda/verifier/latest-verdict.json").read_text())
r = inspect_ek_chain_evidence(v)
print(json.dumps({k: r.get(k) for k in ("verified", "reason", "ek_cert_name", "ek_cert_name_source",
      "capture_chain_verified", "regrade_chain_verified", "regrade_spki_match")}, indent=1))
PY
  ) || true
  post_checks gf-20-upgraded
  echo "note: the os-grade receipt updates on the next postboot timer run (every 5 min); arda-grade above reads the evidence directly."
  echo "rollback of this upgrade (restores the first gf-20 post-images): sudo $0 --rollback $LOGDIR"
}

rollback_from() {
  local dir="$1" n
  for n in phase4_live_attestation.py valinor_os_grade_live.py valinor_os_grade.py tpm_ek_chain.py; do restore_from "$dir" "$SVC/$n"; done
  for n in "${!PRE[@]}"; do expect_sha "$SVC/$n" "${PRE[$n]}" || true; done
}

case "$MODE" in
  verify) verify ;;
  dry)
    verify || true
    echo "DRY-RUN would: wait for postboot idle; snapshot ${ORDER[*]} under $LOGDIR/snapshots;"
    echo "  atomically install them (tpm_ek_chain.py first) with mode 0644 root:root; import-check;"
    echo "  arda-grade/health/os-grade post-checks; wait for the next timer run; check the capture." ;;
  apply) apply ;;
  upgrade) upgrade ;;
  post) show_identity; capture_ek_ok && echo "CAPTURE: EK chain + SPKI verified" || echo "CAPTURE: not verified"; post_checks gf-20-post ;;
  rollback)
    need_root
    if [[ -f "$GRADE_POLICY" ]] && grep -q '"require_ek_chain_verified": *true' "$GRADE_POLICY"; then
      echo "REFUSE: fail-closed EK policy is active; roll back gf-21 first"; exit 1
    fi
    dir="${ROLLBACK_DIR:-$(latest_state_dir gf-20)}"
    [[ -n "$dir" && -f "$dir/gf-20.state" ]] || { echo "REFUSE: no gf-20 state found (pass the log dir)"; exit 1; }
    wait_postboot_idle
    rollback_from "$dir"
    post_checks gf-20-rollback ;;
esac
