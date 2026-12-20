#!/usr/bin/env bash
# g16-31 (ACER, GATED): write the Acer's own gen16 verifier config, PCR policy and pinned baseline, and point the
# verifier service at it. After this (and a service restart by Byron) the Acer issues the nonce, runs its own quote
# check, checks the EK chain against its own anchors, requires the AK credential proof and uses its own baseline.
#   /etc/arda/gen16-verifier/verifier-config.json
#   /etc/arda/gen16-verifier/pcr-policy.json              (copy of policy/pcr-policy-gen16.json)
#   /etc/arda/gen16-verifier/approved-pcr-baseline.json   (built from the Acer's current approved baseline +
#                                                          the replay-confirmed PCRs 4, 8, 9 from gf-30's
#                                                          extended-pcr-advisory.json, copied over by Byron)
# Inputs (environment): G16_ACER_BASELINE=<Acer's approved-pcr-baseline.json>
#                       G16_LENOVO_ADVISORY=<extended-pcr-advisory.json copied from the Lenovo>
# The service environment (ARDA_VERIFIER_CONFIG=...) is a drop-in written by --apply but the service is NOT restarted.
#   sudo G16_ACER_BASELINE=... G16_LENOVO_ADVISORY=... ./g16-31-acer-verifier-config.sh --verify-only | --dry-run | --apply | --rollback [LOGDIR]
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"
parse_mode "$@"
if [[ $MODE == help ]]; then sed -n 2,14p "$0"; exit 0; fi
gf_init g16-31 "$MODE"

CONF_DIR=/etc/arda/gen16-verifier
CONF="$CONF_DIR/verifier-config.json"
POL="$CONF_DIR/pcr-policy.json"
BASE="$CONF_DIR/approved-pcr-baseline.json"
# The live Lenovo-facing verifier on the Acer is arda-lenovo-r13-verifier.service (overlay
# /home/byron/arda-lenovo-r13-gen16, drop-in gen16.conf). arda-phase4-remote-verifier.service does not exist there.
# Pick the r13 unit when it is installed; G16_ACER_UNIT overrides.
if [[ -n "${G16_ACER_UNIT:-}" ]]; then
  ACER_UNIT="$G16_ACER_UNIT"
elif [[ -f /etc/systemd/system/arda-lenovo-r13-verifier.service ]]; then
  ACER_UNIT=arda-lenovo-r13-verifier.service
else
  ACER_UNIT=arda-phase4-remote-verifier.service
fi
DROPIN_DIR="/etc/systemd/system/$ACER_UNIT.d"
if [[ "$ACER_UNIT" == arda-lenovo-r13-verifier.service ]]; then DROPIN="$DROPIN_DIR/gen16.conf"; else DROPIN="$DROPIN_DIR/gen16-verifier-config.conf"; fi
OVERLAY="${G16_ACER_OVERLAY-/home/byron/arda-lenovo-r13-gen16}"
ROLLBACK_EXTRA=("$CONF" "$POL" "$BASE" "$DROPIN")
declare -A PRE=() POST=()
ORDER=()

build_baseline() { # out
  python3 - "$G16_ACER_BASELINE" "$G16_LENOVO_ADVISORY" "$1" <<'PY'
import json, sys
base = json.load(open(sys.argv[1]))
adv = json.load(open(sys.argv[2]))
pcrs = {str(k): str(v).lower() for k, v in (base.get("pcrs") or {}).items()}
adv_pcrs = {str(k): str(v).lower() for k, v in (adv.get("pcrs") or {}).items()}
replayed = {str(x) for x in adv.get("replay_confirmed") or []}
missing = []
for k in ("4", "8", "9"):
    if not adv_pcrs.get(k):
        missing.append(k)
    elif replayed and k not in replayed:
        missing.append(k + "(not replay-confirmed)")
    else:
        pcrs.setdefault(k, adv_pcrs[k])
need = [k for k in ("0", "1", "4", "7", "8", "9", "11") if not pcrs.get(k)]
if missing or need:
    print(json.dumps({"ok": False, "advisory_missing": missing, "baseline_missing": need}))
    raise SystemExit(1)
out = dict(base)
out["pcrs"] = dict(sorted(pcrs.items(), key=lambda kv: int(kv[0])))
out["gen16_note"] = "PCRs 4,8,9 added from the Lenovo gf-30 extended-pcr-advisory (replay-confirmed)"
json.dump(out, open(sys.argv[3], "w"), indent=2, sort_keys=True)
print(json.dumps({"ok": True, "baseline_pcrs": sorted(out["pcrs"], key=int)}))
PY
}

verify() {
  local ok=0
  echo "--- g16-30 installed?"
  [[ -f "$SVC/verifier_session.py" ]] || echo "absent $SVC/verifier_session.py"
  expect_sha "$SVC/verifier_session.py" 3b6b3d974070fab82ba81dbfeb11d72cb96243521ab90e9119f137c3572e8d21 || { echo "REFUSE: run g16-30 first"; ok=1; }
  echo "--- inputs"
  [[ -n "${G16_ACER_BASELINE:-}" && -r "${G16_ACER_BASELINE:-/nonexistent}" ]] && echo "ok   Acer baseline $G16_ACER_BASELINE" || { echo "MISSING G16_ACER_BASELINE (readable approved-pcr-baseline.json)"; ok=1; }
  [[ -n "${G16_LENOVO_ADVISORY:-}" && -r "${G16_LENOVO_ADVISORY:-/nonexistent}" ]] && echo "ok   Lenovo advisory $G16_LENOVO_ADVISORY" || { echo "MISSING G16_LENOVO_ADVISORY"; ok=1; }
  ls -l /etc/arda/trust/microsoft-pluton 2>&1 | sed 's/^/  /'
  [[ -d /etc/arda/trust/microsoft-pluton ]] || { echo "MISSING /etc/arda/trust/microsoft-pluton"; ok=1; }
  if [[ -n "${G16_ACER_BASELINE:-}" && -r "${G16_ACER_BASELINE:-/nonexistent}" && -n "${G16_LENOVO_ADVISORY:-}" && -r "${G16_LENOVO_ADVISORY:-/nonexistent}" ]]; then
    echo "--- baseline preview"
    build_baseline "$LOGDIR/baseline-preview.json" || ok=1
  fi
  echo "--- current config state (unit $ACER_UNIT)"
  for f in "$CONF" "$POL" "$BASE" "$DROPIN"; do [[ -e "$f" ]] && echo "present $f" || echo "absent  $f"; done
  return $ok
}

case "$MODE" in
  verify) verify ;;
  dry) verify || true; echo "DRY-RUN would: snapshot $CONF_DIR files and $DROPIN; write config, policy, baseline, drop-in; rollback stamp; daemon-reload NOT done, service NOT restarted" ;;
  apply)
    need_root
    verify || { echo "REFUSE: verify failed"; exit 1; }
    for f in "$CONF" "$POL" "$BASE" "$DROPIN"; do snapshot "$f"; done
    state_set SNAPSHOT_DIR "$LOGDIR"
    install -d -m 0755 -o root -g root "$CONF_DIR"
    build_baseline "$LOGDIR/approved-pcr-baseline.json"
    atomic_install "$LOGDIR/approved-pcr-baseline.json" "$BASE" 0644
    atomic_install "$POLICY_SRC" "$POL" 0644
    cat > "$LOGDIR/verifier-config.json" <<JSON
{
  "verifier_id": "arda-acer-gen16-verifier",
  "pcr_policy_path": "$POL",
  "pcr_baseline_path": "$BASE",
  "ek_trust_dir": "/etc/arda/trust/microsoft-pluton",
  "require_session": true,
  "require_ak_credential": true,
  "session_ttl_seconds": 300
}
JSON
    atomic_install "$LOGDIR/verifier-config.json" "$CONF" 0644
    install -d -m 0755 -o root -g root "$DROPIN_DIR"
    # Keep an existing overlay PYTHONPATH line; add ARDA_PCR_POLICY_PATH (live fix 20 Dec 2026: without the gen16
    # gate + this variable the Acer gate fell back to the legacy selection 0,1,7,11).
    {
      echo '[Service]'
      if [[ -f "$DROPIN" ]]; then grep -E '^Environment=PYTHONPATH=' "$DROPIN" || true
      elif [[ "$ACER_UNIT" == arda-lenovo-r13-verifier.service && -d "$OVERLAY/arda_os" ]]; then echo "Environment=PYTHONPATH=$OVERLAY/arda_os"; fi
      echo "Environment=ARDA_VERIFIER_CONFIG=$CONF"
      echo "Environment=ARDA_PCR_POLICY_PATH=$POL"
    } > "$LOGDIR/gen16-verifier-config.conf"
    atomic_install "$LOGDIR/gen16-verifier-config.conf" "$DROPIN" 0644
    rollback_stamp
    echo "written. Not active until: sudo systemctl daemon-reload && sudo systemctl restart $ACER_UNIT (Byron, separately)" ;;
  rollback)
    need_root
    dir="${ROLLBACK_DIR:-$(latest_state_dir g16-31)}"
    [[ -n "$dir" && -f "$dir/g16-31.state" ]] || { echo "REFUSE: no g16-31 state found"; exit 1; }
    for f in "$CONF" "$POL" "$BASE" "$DROPIN"; do restore_from "$dir" "$f"; done
    echo "restored; takes effect at the next restart of the verifier (Byron)" ;;
esac
