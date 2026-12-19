#!/usr/bin/env bash
# shellcheck disable=SC2034,SC2045  # variables are consumed by the sourcing gf-* scripts
# gen16/attestation/rollout/lib.sh - shared helpers for the g16-* root scripts (copied from gen15/gradefix/lib.sh).
# Every script: logs with tee to ~<operator>/gen16-attestation-<stamp>/, snapshots each file
# before touching it, supports --verify-only / --dry-run / --apply / --rollback [DIR], and
# runs post-checks. Nothing here prints key material or the ring0 handoff secret.
set -Eeuo pipefail

GF_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ARDA_SRC=/usr/lib/arda/src/arda_os
SVC="$ARDA_SRC/backend/services"
GATE="$ARDA_SRC/kernel/valinor/scripts/post_boot_valinor_gate.py"
HEALTH="$ARDA_SRC/kernel/valinor/scripts/valinor_health_report.py"
EVID=/var/lib/arda/attestation/latest
OSGRADE=/var/lib/arda/os-grade/current.json
VERDICT=/var/lib/arda/verifier/latest-verdict.json
GRADE_POLICY=/etc/arda/os-grade-policy.json
MEASURED_LIST=/etc/arda/measured-paths.list
EXPECTED_KERNEL=6.12.111-valinor

OPERATOR="${SUDO_USER:-$(id -un)}"
OPHOME="$(getent passwd "$OPERATOR" | cut -d: -f6)"
GF_STAMP="${GF_STAMP:-$(date +%Y%m%dT%H%M%S)}"
LOGDIR="${GF_LOGDIR:-$OPHOME/gen16-attestation-$GF_STAMP}"
GF_NAME=""
LOG=""

gf_init() {
  GF_NAME="$1"; shift
  mkdir -p "$LOGDIR/snapshots"
  LOG="$LOGDIR/$GF_NAME.log"
  exec > >(tee -a "$LOG") 2>&1
  trap 'gf_finish $?' EXIT
  echo "=== $GF_NAME $* | $(date -Is) | host=$(hostname) | boot=$(cat /proc/sys/kernel/random/boot_id) | uid=$EUID"
  echo "log: $LOG"
}

gf_finish() {
  local rc="$1"
  chown -R "$OPERATOR": "$LOGDIR" 2>/dev/null || true
  echo "=== $GF_NAME exit=$rc | $(date -Is) | log: $LOG"
}

need_root() { [[ $EUID -eq 0 ]] || { echo "REFUSE: run with sudo"; exit 2; }; }
sha() { sha256sum "$1" | cut -d' ' -f1; }

expect_sha() { # file want
  local got; got="$(sha "$1")"
  if [[ "$got" != "$2" ]]; then echo "MISMATCH $1 sha=$got want=$2"; return 1; fi
  echo "ok   sha $1 ${got:0:16}..."
}

state_set() { echo "$1=$2" >> "$LOGDIR/$GF_NAME.state"; }

snapshot() { # path : copy (with mode/owner) into $LOGDIR/snapshots, or record ABSENT
  local f="$1" dest="$LOGDIR/snapshots$1"
  mkdir -p "$(dirname "$dest")"
  if [[ -e "$f" ]]; then
    cp -a "$f" "$dest"
    echo "PRESENT $(stat -c '%a %U:%G' "$f") $(sha "$f") $f" >> "$LOGDIR/snapshots/MANIFEST"
    echo "snapshot: $f -> $dest"
  else
    echo "ABSENT $f" >> "$LOGDIR/snapshots/MANIFEST"
    echo "snapshot: $f (absent)"
  fi
}

restore_from() { # snapdir path : restore exactly what the snapshot recorded
  local dir="$1" f="$2" line
  line="$(grep -E " $f\$" "$dir/snapshots/MANIFEST" | head -1 || true)"
  if [[ -z "$line" ]]; then echo "no snapshot record for $f in $dir"; return 1; fi
  if [[ "$line" == ABSENT* ]]; then
    rm -f -- "$f"; echo "restored: removed $f (was absent)"
  else
    local tmp="$f.g16-restore.$$"
    cp -a "$dir/snapshots$f" "$tmp" && mv -f "$tmp" "$f"
    echo "restored: $f (mode $(stat -c '%a' "$f"), recorded: ${line#PRESENT })"
  fi
}

atomic_install() { # src dst [mode]
  local tmp="$2.g16-tmp.$$"
  install -m "${3:-0644}" -o root -g root "$1" "$tmp"
  mv -f "$tmp" "$2"
  echo "installed: $2 ($(sha "$2" | cut -c1-16)...)"
}

latest_state_dir() { # name -> newest log dir that has <name>.state
  local d
  for d in $(ls -1dt "$OPHOME"/gen16-attestation-*/ 2>/dev/null); do
    if [[ -f "$d/$1.state" ]]; then echo "${d%/}"; return 0; fi
  done
  return 0
}

not_measured() { # path : refuse if the path is measured (fs-verity / measured-paths.list)
  local f="$1"
  if grep -qxF "$f" "$MEASURED_LIST" 2>/dev/null; then echo "REFUSE: $f is in $MEASURED_LIST"; return 1; fi
  if [[ -e "$f" ]] && fsverity measure "$f" >/dev/null 2>&1; then echo "REFUSE: $f has fs-verity"; return 1; fi
  echo "ok   unmeasured (not in measured-paths.list, no fs-verity): $f"
}

units_busy() { # true while postboot or os-grade is running
  local s
  for s in arda-valinor-postboot.service arda-valinor-os-grade.service; do
    case "$(systemctl is-active "$s" 2>/dev/null || true)" in active|activating|deactivating|reloading) return 0 ;; esac
  done
  return 1
}

wait_postboot_idle() { # avoid racing arda-valinor-postboot (timer every 5 min)
  local next secs i
  next="$(systemctl show arda-valinor-postboot.timer -p NextElapseUSecRealtime --value 2>/dev/null || true)"
  if [[ -n "$next" && "$next" != "n/a" ]]; then
    secs=$(( $(date -d "$next" +%s 2>/dev/null || date +%s) - $(date +%s) ))
    if (( secs >= 0 && secs < 50 )); then echo "postboot timer fires in ${secs}s; waiting for that run"; sleep $((secs + 5)); fi
  fi
  for i in $(seq 1 60); do
    if ! units_busy; then echo "postboot/os-grade idle"; return 0; fi
    sleep 5
  done
  echo "REFUSE: postboot/os-grade still running after 5 min"; return 1
}

postboot_start_ts() { systemctl show arda-valinor-postboot.service -p ExecMainStartTimestampMonotonic --value 2>/dev/null || echo 0; }

wait_next_postboot() { # before_ts [max_seconds] : wait for the timer's next run + os-grade to finish
  local before="$1" max="${2:-480}" waited=0
  echo "waiting (max ${max}s) for the next timer-driven arda-valinor-postboot run (not starting it by hand)..."
  while (( waited < max )); do
    if [[ "$(postboot_start_ts)" != "$before" ]] && ! units_busy; then
      sleep 5
      units_busy && { sleep 10; continue; }
      echo "new postboot run finished after ~${waited}s; Result=$(systemctl show arda-valinor-postboot.service -p Result --value)"
      return 0
    fi
    sleep 10; waited=$((waited + 10))
  done
  echo "TIMEOUT waiting for postboot; re-run this script with --post-check later"; return 1
}

show_identity() { # only the EK/AK verdict fields of the latest capture (no keys)
  python3 - "$EVID/03_tpm_identity.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
ek = d.get("ek_certificate") or {}
keep = ("present", "source", "chain_verified", "spki_match", "chain_signature_verified", "reason",
        "error", "verification_engine", "verify_reason", "root_sha256")
print(json.dumps({"captured_at": d.get("captured_at"),
                  "ek_certificate": {k: ek.get(k) for k in keep if k in ek},
                  "ak_certified_by_ek": d.get("ak_certified_by_ek"),
                  "ak_certification_ok": (d.get("ak_certification") or {}).get("ok")}, indent=1))
PY
}

capture_ek_ok() { # exit 0 when the latest capture verified the EK chain and SPKI
  python3 - "$EVID/03_tpm_identity.json" <<'PY'
import json, sys
ek = (json.load(open(sys.argv[1])).get("ek_certificate") or {})
raise SystemExit(0 if ek.get("chain_verified") is True and ek.get("spki_match") is True else 1)
PY
}

post_checks() { # tag
  local tag="$1" rc
  echo "--- post-check [$tag] arda-grade -> $LOGDIR/$tag.arda-grade.json"
  set +e; arda-grade > "$LOGDIR/$tag.arda-grade.json" 2>&1; rc=$?; set -e
  python3 - "$LOGDIR/$tag.arda-grade.json" "$rc" <<'PY'
import json, sys
raw = open(sys.argv[1]).read()
try:
    g = json.loads(raw[raw.index("{"):])
except Exception:
    print("arda-grade output not JSON; rc", sys.argv[2]); print(raw[-1500:]); raise SystemExit(0)
ek = g.get("ek_chain") or {}
print(json.dumps({"rc": int(sys.argv[2]), "ok": g.get("ok"), "failures": g.get("failures"),
                  "manufacturer_rooted_tpm": (g.get("hardware_checks") or {}).get("manufacturer_rooted_tpm"),
                  "ek_chain_policy": g.get("ek_chain_policy"), "ek_chain_verified": ek.get("verified"),
                  "ek_chain_reason": ek.get("reason"), "active_generation": g.get("active_generation"),
                  "verdict_age_seconds": g.get("verdict_age_seconds")}, indent=1))
PY
  echo "--- post-check [$tag] health report -> $LOGDIR/$tag.health.json"
  set +e; (cd /usr/lib/arda/src/arda_os && python3 "$HEALTH" --expected-kernel "$EXPECTED_KERNEL" --json) > "$LOGDIR/$tag.health.json" 2>&1; rc=$?; set -e
  if grep -q "PermissionError" "$LOGDIR/$tag.health.json"; then
    echo "health report: CRASHED (PermissionError) rc=$rc"
  else
    python3 - "$LOGDIR/$tag.health.json" "$rc" <<'PY'
import json, sys
raw = open(sys.argv[1]).read()
try:
    h = json.loads(raw[raw.index("{"):])
except Exception:
    print("health report rc", sys.argv[2], "(non-JSON output, see file)"); raise SystemExit(0)
flat = {k: v for k, v in h.items() if not isinstance(v, (dict, list))}
pbg = h.get("post_boot_gate")
flat["post_boot_gate_ok"] = pbg.get("ok") if isinstance(pbg, dict) else pbg
print("health report rc", sys.argv[2], json.dumps(flat, sort_keys=True)[:1200])
PY
  fi
  echo "--- post-check [$tag] os-grade receipt ($OSGRADE)"
  python3 - "$OSGRADE" <<'PY'
import json, sys
d = json.load(open(sys.argv[1])); g = d.get("grade") or {}
print(json.dumps({"status": d.get("status"), "evaluated_at": d.get("evaluated_at"), "error": d.get("error"),
                  "failures": g.get("failures"), "ek_chain_policy": g.get("ek_chain_policy"),
                  "ek_chain_verified": (g.get("ek_chain") or {}).get("verified")}, indent=1))
PY
}

parse_mode() { # sets MODE, ROLLBACK_DIR, NO_WAIT from "$@"
  MODE=""; ROLLBACK_DIR=""; NO_WAIT=0
  while (( $# )); do
    case "$1" in
      --verify-only) MODE=verify ;;
      --dry-run) MODE=dry ;;
      --apply) MODE=apply ;;
      --post-check) MODE=post ;;
      --rollback) MODE=rollback; if [[ $# -gt 1 && "$2" != --* ]]; then ROLLBACK_DIR="$2"; shift; fi ;;
      --no-wait) NO_WAIT=1 ;;
      --upgrade) MODE=upgrade ;;
      -h|--help) MODE=help ;;
      *) echo "unknown argument: $1"; MODE=help ;;
    esac
    shift
  done
  [[ -n "$MODE" ]] || MODE=help
}

# ---- gen16 additions -------------------------------------------------------------------------------
G16_DIR="$GF_DIR"
PATCHED="$G16_DIR/../patched"
POLICY_SRC="$G16_DIR/../policy/pcr-policy-gen16.json"
PCR_POLICY_DST=/etc/arda/attestation/pcr-policy.json

rollback_stamp() { # write the rollback stamp: which log dir holds the snapshots to restore
  {
    echo "script=$GF_NAME"
    echo "stamp=$GF_STAMP"
    echo "snapshot_dir=$LOGDIR"
    echo "applied_at=$(date -Is)"
    echo "boot_id=$(cat /proc/sys/kernel/random/boot_id)"
    echo "rollback: sudo $G16_DIR/$GF_NAME.sh --rollback $LOGDIR"
  } > "$LOGDIR/$GF_NAME.ROLLBACK-STAMP"
  cp -f "$LOGDIR/$GF_NAME.ROLLBACK-STAMP" "$OPHOME/gen16-attestation-ROLLBACK-STAMP-$GF_NAME" 2>/dev/null || true
  chown "$OPERATOR": "$OPHOME/gen16-attestation-ROLLBACK-STAMP-$GF_NAME" 2>/dev/null || true
  echo "rollback stamp: $LOGDIR/$GF_NAME.ROLLBACK-STAMP (copy: $OPHOME/gen16-attestation-ROLLBACK-STAMP-$GF_NAME)"
}

is_measured() { # path : true if listed in measured-paths.list or fs-verity enabled
  grep -qxF "$1" "$MEASURED_LIST" 2>/dev/null && return 0
  [[ -e "$1" ]] && fsverity measure "$1" >/dev/null 2>&1 && return 0
  return 1
}

report_measured() { # path : informational
  if is_measured "$1"; then echo "measured   $1"; else echo "unmeasured $1"; fi
}

# target path for a patched file name
target_for() {
  case "$1" in
    post_boot_valinor_gate.py) echo "$GATE" ;;
    *) echo "$SVC/$1" ;;
  esac
}

repo_checks() { # patched files rebuild from src and match the pinned post shas in POST
  local ok=0 n
  echo "--- repo: patched/ rebuilds from src/ (make_patched.py --check)"
  (cd "$G16_DIR/.." && python3 -B tools/make_patched.py --check) && echo "ok   make_patched --check" || { echo "FAIL make_patched --check"; ok=1; }
  echo "--- repo: unit tests"
  if (cd "$G16_DIR/../../.." && python3 -B -m unittest discover -s gen16/attestation/tests > "$LOGDIR/$GF_NAME.tests.txt" 2>&1); then
    grep -E "^(Ran|OK)" "$LOGDIR/$GF_NAME.tests.txt" | tr '\n' ' '; echo
  else echo "FAIL unit tests (see $LOGDIR/$GF_NAME.tests.txt)"; ok=1; fi
  for n in "${!POST[@]}"; do expect_sha "$PATCHED/$n" "${POST[$n]}" || ok=1; done
  return $ok
}

live_state() { # prints pre | post | mixed for the files in ORDER (PRE = gen15 live sha, empty = absent)
  local n cur all_pre=1 all_post=1
  for n in "${ORDER[@]}"; do
    local t; t="$(target_for "$n")"
    if [[ -e "$t" ]]; then cur="$(sha "$t")"; else cur="ABSENT"; fi
    [[ "$cur" == "${POST[$n]}" ]] || all_post=0
    if [[ -n "${PRE[$n]:-}" ]]; then [[ "$cur" == "${PRE[$n]}" ]] || all_pre=0; else [[ "$cur" == ABSENT ]] || all_pre=0; fi
  done
  if (( all_post )); then echo post; elif (( all_pre )); then echo pre; else echo mixed; fi
}

show_live() {
  local n t
  for n in "${ORDER[@]}"; do
    t="$(target_for "$n")"
    if [[ -e "$t" ]]; then echo "live $(sha "$t" | cut -c1-16)... $(stat -c '%a %U:%G' "$t") $t"; else echo "live ABSENT $t"; fi
    report_measured "$t"
  done
  echo "install state: $(live_state)  (pre = gen15 files, post = gen16 files installed)"
}

install_set() {
  local n t
  for n in "${ORDER[@]}"; do
    t="$(target_for "$n")"
    snapshot "$t"
  done
  state_set SNAPSHOT_DIR "$LOGDIR"
  for n in "${ORDER[@]}"; do
    t="$(target_for "$n")"
    atomic_install "$PATCHED/$n" "$t" "${MODE_FOR[$n]:-0644}"
  done
  rollback_stamp
}

verify_installed() {
  local n ok=0
  for n in "${ORDER[@]}"; do expect_sha "$(target_for "$n")" "${POST[$n]}" || ok=1; done
  return $ok
}

rollback_set() {
  need_root
  local dir="${ROLLBACK_DIR:-$(latest_state_dir "$GF_NAME")}" n
  [[ -n "$dir" && -f "$dir/$GF_NAME.state" ]] || { echo "REFUSE: no $GF_NAME state found (pass the log dir)"; exit 1; }
  echo "rolling back from snapshots in $dir"
  for n in "${ORDER[@]}"; do
    local t; t="$(target_for "$n")"
    snapshot "$t"   # keep what is being rolled back too
    restore_from "$dir" "$t"
  done
  for extra in "${ROLLBACK_EXTRA[@]:-}"; do
    [[ -n "$extra" ]] || continue
    if grep -qE " $extra\$" "$dir/snapshots/MANIFEST"; then restore_from "$dir" "$extra"; fi
  done
  echo "install state after rollback: $(live_state)"
}
