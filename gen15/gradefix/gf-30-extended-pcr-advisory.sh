#!/usr/bin/env bash
# gf-30: ADVISORY extended PCR baseline (PCRs 0-9, 14 replayed + 11) - does NOT change the grade.
# The quote selection and the baseline comparison are hard-coded to 0,1,7,11 in measured,
# fs-verity code (phase4_attestation_gate.py:198,210,273 - on the Lenovo AND on the Acer
# verifier) and in phase4_live_attestation.py:60. Adding 4/8/9 to approved-pcr-baseline.json
# would be ignored by the gate, and changing the quote selection alone turns the Acer's
# verdict red (local_evidence_pcr_selection). So no-reboot work is limited to recording the
# live values (cross-checked against the TCG event-log replay) in a SEPARATE advisory file
# and checking drift on demand. approved-pcr-baseline.json is never touched.
#   sudo ./gf-30-extended-pcr-advisory.sh --verify-only | --dry-run | --apply | --check | --rollback [LOGDIR]
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"
ADV=/var/lib/arda/attestation/baselines/extended-pcr-advisory.json
APPROVED=/var/lib/arda/attestation/baselines/approved-pcr-baseline.json
CHECK=0
args=()
for a in "$@"; do if [[ $a == --check ]]; then CHECK=1; args+=(--verify-only); else args+=("$a"); fi; done
parse_mode "${args[@]}"
if [[ $MODE == help ]]; then sed -n 2,10p "$0"; exit 0; fi
gf_init gf-30 "$MODE$([[ $CHECK == 1 ]] && echo ' (check)')"

measure() { # writes $LOGDIR/gf-30.measure.json
  tpm2_pcrread sha256:0,1,2,3,4,5,6,7,8,9,11,14 > "$LOGDIR/gf-30.pcrread.txt" 2>&1
  tpm2_eventlog /sys/kernel/security/tpm0/binary_bios_measurements > "$LOGDIR/gf-30.eventlog.yaml" 2>&1 || true
  python3 - "$LOGDIR/gf-30.pcrread.txt" "$LOGDIR/gf-30.eventlog.yaml" "$LOGDIR/gf-30.measure.json" <<'PY'
import json, re, sys
def parse(text, after=None):
    if after is not None:
        i = text.rfind(after)
        text = text[i:] if i >= 0 else ""
    out, in256 = {}, False
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("sha256:"):
            in256 = True; continue
        if re.match(r"^sha(1|384|512):", s):
            in256 = False; continue
        m = re.match(r"^(\d+)\s*:\s*0x([0-9A-Fa-f]{64})$", s)
        if in256 and m:
            out[m.group(1)] = m.group(2).lower()
    return out
live = parse(open(sys.argv[1]).read())
replay = parse(open(sys.argv[2]).read(), after="\npcrs:")
cmp = {p: {"live": live.get(p), "replay": replay.get(p), "match": (replay.get(p) == live.get(p)) if p in replay else None} for p in sorted(live, key=int)}
json.dump({"live": live, "replay": replay, "compare": cmp}, open(sys.argv[3], "w"), indent=1)
for p, c in cmp.items():
    print(f"PCR {p:>2}: live {str(c['live'])[:16]}...  replay {'n/a (not in event log)' if c['match'] is None else ('MATCH' if c['match'] else 'MISMATCH')}")
PY
}

verify() {
  local ok=0
  measure
  python3 - "$LOGDIR/gf-30.measure.json" <<'PY' || ok=1
import json, sys
d = json.load(open(sys.argv[1]))
bad = [p for p, c in d["compare"].items() if c["match"] is False]
need = [p for p in ("4", "8", "9") if d["compare"].get(p, {}).get("match") is not True]
print("replay mismatches:", bad or "none", "| 4/8/9 replay-confirmed:", not need)
raise SystemExit(1 if bad or need else 0)
PY
  echo "approved baseline (unchanged by this script): $(sha "$APPROVED" | cut -c1-16)... pcrs=$(python3 -c 'import json,sys;print(sorted(json.load(open(sys.argv[1]))["pcrs"],key=int))' "$APPROVED")"
  if [[ -f "$ADV" ]]; then
    echo "--- drift vs $ADV"
    python3 - "$ADV" "$LOGDIR/gf-30.measure.json" <<'PY' || ok=1
import json, sys
adv = json.load(open(sys.argv[1]))["pcrs"]; live = json.load(open(sys.argv[2]))["live"]
drift = {p: (v[:16], (live.get(p) or "")[:16]) for p, v in adv.items() if live.get(p) != v}
print("DRIFT" if drift else "MATCH", json.dumps(drift))
raise SystemExit(1 if drift else 0)
PY
  else
    echo "(no advisory baseline installed yet)"
  fi
  return $ok
}

case "$MODE" in
  verify) verify ;;
  dry) verify || true; echo "DRY-RUN would: snapshot $ADV; write PCRs 0-9,14 (replay-confirmed) + 11 (live) to it; never touch $APPROVED" ;;
  apply)
    need_root
    measure
    python3 - "$LOGDIR/gf-30.measure.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
bad = [p for p, c in d["compare"].items() if c["match"] is False or (p in ("4", "8", "9") and c["match"] is not True)]
if bad:
    print("REFUSE: live PCRs do not match the event-log replay for", bad); raise SystemExit(1)
PY
    snapshot "$ADV"; snapshot "$APPROVED"; state_set SNAPSHOT_DIR "$LOGDIR"
    before_approved="$(sha "$APPROVED")"
    tmp="$ADV.gf-tmp.$$"
    python3 - "$LOGDIR/gf-30.measure.json" "$tmp" <<'PY'
import json, sys, datetime, socket
d = json.load(open(sys.argv[1]))
pcrs = {p: v for p, v in d["live"].items()}
out = {
  "schema_version": "arda.gradefix.extended_pcr_advisory.v1",
  "advisory_only": True,
  "graded": False,
  "note": "Not read by the phase4 gate or the os-grade. Real enforcement of 4/8/9 needs the gen16 gate/quote change (PLAN.md gap 3).",
  "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
  "node_id": socket.gethostname(),
  "pcr_bank": "sha256",
  "pcrs": pcrs,
  "replay_confirmed": sorted([p for p, c in d["compare"].items() if c["match"] is True], key=int),
  "live_only": sorted([p for p, c in d["compare"].items() if c["match"] is None], key=int),
}
json.dump(out, open(sys.argv[2], "w"), indent=1, sort_keys=True)
PY
    chown root:root "$tmp"; chmod 0644 "$tmp"; mv -f "$tmp" "$ADV"
    echo "wrote $ADV"
    [[ "$(sha "$APPROVED")" == "$before_approved" ]] && echo "ok   approved baseline untouched"
    verify
    post_checks gf-30-applied ;;
  post) verify ;;
  rollback)
    need_root
    dir="${ROLLBACK_DIR:-$(latest_state_dir gf-30)}"
    [[ -n "$dir" && -f "$dir/gf-30.state" ]] || { echo "REFUSE: no gf-30 state found (pass the log dir)"; exit 1; }
    restore_from "$dir" "$ADV"
    post_checks gf-30-rollback ;;
esac
