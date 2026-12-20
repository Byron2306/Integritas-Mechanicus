
#!/usr/bin/env bash
# q-35-install: install gen16/gen17 admission quorum policy v2 (Acer re-pinned to 0502d659) on Lenovo.
# Touches ONLY (Lenovo): /etc/arda/quorum/policy-admission.json and /etc/arda/quorum/policy-admission.sha256.
# The v2 content (policies/policy-admission-v2-acer0502.json) is installed AT policy-admission.json because the
# grader and collectors read /etc/arda/quorum/policy-<tier>.json. Routine policy, providers and measured files are
# never touched; nothing is spent (0 CF leaves, 0 Rekor entries).
# Usage:
#   bash gen16/quorum/q-35-install-admission-v2.sh --verify-only
#   bash gen16/quorum/q-35-install-admission-v2.sh --dry-run
#   sudo bash gen16/quorum/q-35-install-admission-v2.sh --apply
#   bash gen16/quorum/q-35-install-admission-v2.sh --post-check
#   sudo bash gen16/quorum/q-35-install-admission-v2.sh --rollback <LOGDIR|STAMP>
set -Eeuo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
QETC=/etc/arda/quorum
POL="$QETC/policy-admission.json"
PIN="$QETC/policy-admission.sha256"
NEW="$HERE/policies/policy-admission-v2-acer0502.json"
NEWPIN="$HERE/policies/policy-admission-v2-acer0502.sha256"
LIBDIR="$HERE"
OLD_SHA=7d8c499bfe5889123efd7babeb385dd7f8c7c1b69c303a073a6e3b46dd3af618
NEW_SHA="$(tr -d '[:space:]' < "$NEWPIN")"
MEASURED=/etc/arda/measured-paths.list

OPERATOR="${SUDO_USER:-$(id -un)}"
OPHOME="$(getent passwd "$OPERATOR" | cut -d: -f6)"
STAMP="$(date +%Y%m%dT%H%M%S)"
MODE=help; RB=""
while (($#)); do
  case "$1" in
    --verify-only) MODE=verify ;;
    --dry-run) MODE=dry-run ;;
    --apply) MODE=apply ;;
    --post-check) MODE=post-check ;;
    --rollback) MODE=rollback; RB="${2:-}"; [[ -n $RB ]] && shift ;;
    -h|--help) MODE=help ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
  shift
done
if [[ $MODE == help ]]; then sed -n '2,12p' "$0"; exit 0; fi

LOGDIR="$OPHOME/gen17-admission-q-35-install-$STAMP"
mkdir -p "$LOGDIR/snapshots"
exec > >(tee -a "$LOGDIR/q-35-install.log") 2>&1
echo "=== q-35-install ($MODE) | $(date -Is) | host=$(hostname) | boot=$(cat /proc/sys/kernel/random/boot_id) | uid=$EUID"
echo "logdir: $LOGDIR"
need_root() { (( EUID == 0 )) || { echo "REFUSE: --$MODE needs sudo" >&2; exit 1; }; }
psha() { python3 -c 'import sys,json; sys.path.insert(0, sys.argv[2]); import verdict_quorum as vq; print(vq.policy_sha256(json.load(open(sys.argv[1]))))' "$1" "$LIBDIR"; }

grade_summary() {
  command -v arda-grade >/dev/null || { echo "NOTE arda-grade not found"; return 0; }
  local out="$LOGDIR/arda-grade.$1.json" rc=0
  set +e; arda-grade > "$out" 2>&1; rc=$?; set -e
  python3 - "$out" "$rc" <<'PY'
import json, sys
raw = open(sys.argv[1]).read(); rc = int(sys.argv[2])
try:
    g = json.loads(raw[raw.index("{"):])
except Exception as e:
    print("arda-grade output not JSON:", e); raise SystemExit(1)
qs = g.get("quorum_shadow") or {}
print(json.dumps({"rc": rc, "ok": g.get("ok"), "failures": g.get("failures"), "quorum_mode": qs.get("mode"),
  "quorum_outcome": qs.get("outcome"), "routine_policy_sha256": qs.get("policy_sha256")}, sort_keys=True))
raise SystemExit(0 if rc == 0 and g.get("ok") is True and not g.get("failures") else 1)
PY
}

verify() {
  local rc=0
  for p in "$POL" "$PIN"; do
    if grep -qxF "$p" "$MEASURED" 2>/dev/null; then echo "REFUSE: measured $p"; rc=1; else echo "OK unmeasured $p"; fi
  done
  sha256sum "$NEW" "$NEWPIN" "$POL" "$PIN" || rc=1
  local n; n=$(psha "$NEW")
  [[ $n == "$NEW_SHA" ]] && echo "OK package v2 policy computes to $NEW_SHA" || { echo "FAIL package v2 sha $n != $NEW_SHA"; rc=1; }
  python3 - "$NEW" <<'PY' || rc=1
import json, sys
p = json.load(open(sys.argv[1]))
a = [w for w in p["witnesses"] if w["witness_id"] == "acer:debian-1"][0]
ok = (a["key_id"] == "0502d6595e9b17d69ef8c49f246f089c252f8634336a3696fd11721c1a5428a2" and a["required"] is True
      and p["k"] == 3 and p["tier"] == "admission" and len(p["witnesses"]) == 4 and p["min_distinct_domains"] == 3
      and p["reject_veto"] is True and p["require_rekor"] is True
      and p["policy_id"] == "arda-gen16-quorum-admission-v2-acer0502")
print("new policy:", p["policy_id"], "acer key", a["key_id"][:8], "k", p["k"], "n", len(p["witnesses"]), "OK" if ok else "MISMATCH")
raise SystemExit(0 if ok else 1)
PY
  local cur pin; cur=$(psha "$POL"); pin=$(tr -d '[:space:]' < "$PIN")
  echo "current installed admission policy sha $cur, pin $pin"
  if [[ $cur == "$NEW_SHA" && $pin == "$NEW_SHA" ]]; then echo "NOTE: admission policy v2 already installed"
  elif [[ $cur == "$OLD_SHA" && $pin == "$OLD_SHA" ]]; then echo "OK current admission policy is v1 7d8c499b (expected pre-state)"
  else echo "REFUSE: unexpected current admission policy/pin"; rc=1; fi
  return $rc
}

snapshot_all() {
  : > "$LOGDIR/rollback.stamp"
  for p in "$POL" "$PIN"; do
    if [[ -e $p ]]; then mkdir -p "$LOGDIR/snapshots$(dirname "$p")"; cp -a "$p" "$LOGDIR/snapshots$p"; cp -a "$p" "$p.bak-q35-$STAMP"; echo "PRESENT $p" >> "$LOGDIR/rollback.stamp"
    else echo "ABSENT $p" >> "$LOGDIR/rollback.stamp"; fi
    echo "snapshot: $p"
  done
  sha256sum "$POL" "$PIN" > "$LOGDIR/snapshots/MANIFEST.pre.sha256"
  echo "ROLLBACK=sudo bash $HERE/q-35-install-admission-v2.sh --rollback $LOGDIR" > "$LOGDIR/ROLLBACK.txt"
  cp "$LOGDIR/rollback.stamp" "$LOGDIR/q-35-install.ROLLBACK-STAMP"
  echo "rollback stamp: $LOGDIR/q-35-install.ROLLBACK-STAMP (beside-file backups *.bak-q35-$STAMP)"
}

restore_all() {
  local dir="$1"
  [[ -f $dir/rollback.stamp ]] || { echo "REFUSE: no rollback.stamp in $dir"; exit 1; }
  while read -r state p; do
    [[ -n $state ]] || continue
    if [[ $state == PRESENT ]]; then cp -a "$dir/snapshots$p" "$p"; echo "restored $p"; else rm -f "$p"; echo "removed $p"; fi
  done < "$dir/rollback.stamp"
}

post_check() {
  local rc=0
  local cur pin; cur=$(psha "$POL"); pin=$(tr -d '[:space:]' < "$PIN")
  [[ $cur == "$NEW_SHA" && $pin == "$NEW_SHA" ]] && echo "OK policy-admission.json + pin = v2 $NEW_SHA" || { echo "FAIL policy $cur pin $pin"; rc=1; }
  python3 "$HERE/q-35-admission-quorum-drill.py" --verify-only --out-dir "$LOGDIR/verify" || rc=1
  grade_summary post || rc=1
  return $rc
}

case "$MODE" in
  verify) verify && echo VERIFY_OK ;;
  dry-run)
    verify || true
    echo "DRY-RUN would: snapshot $POL $PIN (+ beside-file backups, rollback stamp); install $NEW as $POL;"
    echo "  write $NEW_SHA to $PIN; run post-check and arda-grade, auto-rollback if not green. No provider contact, 0 spend."
    ;;
  apply)
    need_root
    verify || { echo "REFUSE: verify failed"; exit 1; }
    snapshot_all
    install -o root -g root -m 0644 "$NEW" "$POL"
    printf '%s\n' "$NEW_SHA" > "$PIN.tmp"; chown root:root "$PIN.tmp"; chmod 0644 "$PIN.tmp"; mv -f "$PIN.tmp" "$PIN"
    sha256sum "$POL" "$PIN" | tee "$LOGDIR/installed.sha256"
    if ! post_check; then
      echo "POST-CHECK NOT GREEN after q-35 install -> auto-rollback"; restore_all "$LOGDIR"; grade_summary rollback || true; exit 1
    fi
    echo "Q35_INSTALL_APPLY_PASS rollback: sudo bash $HERE/q-35-install-admission-v2.sh --rollback $LOGDIR"
    ;;
  post-check) post_check && echo POST_CHECK_PASS || { echo POST_CHECK_FAIL; exit 1; } ;;
  rollback)
    need_root
    [[ -n $RB ]] || { echo "REFUSE: --rollback needs <LOGDIR|STAMP>"; exit 2; }
    dir="$RB"; [[ -d $dir ]] || dir="$OPHOME/gen17-admission-q-35-install-$RB"
    restore_all "$dir"; grade_summary rollback || true
    echo "Q35_INSTALL_ROLLBACK_PASS from=$dir"
    ;;
esac
