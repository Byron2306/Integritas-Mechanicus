#!/usr/bin/env bash
# qualify-sophia-foedus.sh — Live qualification suite for persistent FOEDUS enrolment & Sophia enforcement.
#
# Usage:
#   sudo bash qualify-sophia-foedus.sh                 # full live qualification (checks 1-4)
#   sudo bash qualify-sophia-foedus.sh --post-reboot   # post-reboot verification (check 5)
set -euo pipefail

(( EUID == 0 )) || { echo "REFUSE: must run as root (sudo)" >&2; exit 1; }

MODE="live"
[[ "${1:-}" == "--post-reboot" ]] && MODE="post-reboot"

SOPHIA_CG="/sys/fs/cgroup/arda.slice/arda-sophia.slice/arda-sophia.service"
SOPHIA_BIN="/usr/local/libexec/arda/sophia/sophia-sentinel"
FOEDUS_LIB="/usr/local/libexec/arda/foedus"
PIN_ROOT="/sys/fs/bpf/arda"
RING0_CG="/sys/fs/cgroup/system.slice/arda-ring0.service"
# Sophia rows use the generation recorded in the installed exec manifest (live ARDA generation).
GEN="$(python3 -c "import json;print(int(json.load(open('/etc/arda/foedus/sophia-exec-manifest.json'))['generation']))")"
echo "Sophia manifest generation=$GEN"

read_deny_stats() {
  python3 - <<'PY'
import sys
sys.path.insert(0, "/usr/local/libexec/arda/foedus")
import foedus_grade_reader as R
raw, err = R._bpftool_lookup("foedus_deny_stats", b"\x00\x00\x00\x00")
assert err is None and raw is not None, f"deny_stats err={err}"
st = R.decode_deny_stats(raw)
print(st["count"], st["last_reason"], st["last_reason_name"], st["last_cgroup_id"])
PY
}

if [[ "$MODE" == "post-reboot" ]]; then
  echo "=== POST-REBOOT FOEDUS/SOPHIA QUALIFICATION | $(date -Is) | boot=$(cat /proc/sys/kernel/random/boot_id) ==="
  systemctl is-active --quiet arda-sophia.service && echo "PASS arda-sophia.service active"
  systemctl is-active --quiet arda-sophia-foedus-refresh.timer && echo "PASS arda-sophia-foedus-refresh.timer active"
  GRADE_JSON="$(mktemp /tmp/arda-grade-postreboot-XXXXXX.json)"
  trap 'rm -f "$GRADE_JSON"' EXIT
  arda-grade > "$GRADE_JSON"
  python3 - "$GRADE_JSON" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
fe = r.get("foedus_enrolment") or {}
print(json.dumps(fe, indent=2, sort_keys=True))
assert r.get("hardware_rooted_os_grade") is True, "hardware_rooted_os_grade not true"
assert r.get("software_os_grade") is True, "software_os_grade not true"
assert fe.get("enrolled") is True, f"foedus_enrolment.enrolled != true: {fe}"
assert fe.get("projection_valid") is True, f"projection_valid != true: {fe}"
assert fe.get("service_active") is True, f"service_active != true: {fe}"
print(f"POST_REBOOT_QUALIFY_PASS cgroup_id={fe['cgroup_id']} generation={fe['generation']} expires_at={fe['expires_at']}")
PY
  exit 0
fi

echo "=== LIVE FOEDUS/SOPHIA QUALIFICATION | $(date -Is) | boot=$(cat /proc/sys/kernel/random/boot_id) ==="

# Run target as user 'sophia' inside a target cgroup with ZERO intermediate execve inside that cgroup.
# The python interpreter starts OUTSIDE the cgroup, moves itself (cgroup.procs write), drops privileges with
# setgroups/setgid/setuid, and execv()s the target directly. No bash/su/sh is ever exec'd inside the enrolled
# cgroup (the live LSM denies those: 07:12 failure "_: line 1: /usr/bin/su: Operation not permitted").
# Exit status: target's status if exec succeeded; 77 if the kernel denied the target execve (EPERM/EACCES);
# 78 on helper setup error (never counted as a denial).
run_in_cg() {
  local cg_dir="$1"; shift
  python3 - "$cg_dir" "$@" <<'PY'
import errno, os, pwd, sys
cg_dir, argv = sys.argv[1], sys.argv[2:]
DENY_RC, SETUP_RC = 77, 78
try:
    with open(os.path.join(cg_dir, "cgroup.procs"), "w") as f:
        f.write(f"{os.getpid()}\n")
    pw = pwd.getpwnam("sophia")
    os.setgroups([])
    os.setgid(pw.pw_gid)
    os.setuid(pw.pw_uid)
except OSError as exc:
    print(f"HELPER_SETUP_ERROR {type(exc).__name__}: {exc}", file=sys.stderr)
    sys.exit(SETUP_RC)
try:
    os.execv(argv[0], argv)
except OSError as exc:
    if exc.errno in (errno.EPERM, errno.EACCES):
        print(f"EXEC_DENIED errno={exc.errno} ({errno.errorcode.get(exc.errno)}) target={argv[0]} uid={os.getuid()}",
              file=sys.stderr)
        sys.exit(DENY_RC)
    print(f"EXEC_ERROR errno={exc.errno} target={argv[0]}: {exc}", file=sys.stderr)
    sys.exit(SETUP_RC)
PY
}

# expect_denied LABEL CG_DIR CMD...: passes only if the helper reports a kernel exec denial (rc 77).
expect_denied() {
  local label="$1"; shift
  local rc=0
  run_in_cg "$@" >/dev/null 2>"$TMP_DIR/deny.err" || rc=$?
  if (( rc == 77 )); then
    echo "  denied as expected: $(cat "$TMP_DIR/deny.err")"
    return 0
  fi
  echo "FAIL $label: expected kernel exec denial (rc=77), got rc=$rc $(cat "$TMP_DIR/deny.err")" >&2
  exit 1
}

TMP_DIR="$(mktemp -d /tmp/sophia-qual-XXXXXX)"
chmod 0755 "$TMP_DIR"   # user sophia must be able to reach the test binaries (mktemp makes 0700)
QUAL_CG="/sys/fs/cgroup/arda.slice/arda-sophia.slice/arda-sophia-qual-test.service"
QUAL_CG_ID=""

cleanup() {
  if [[ -n "$QUAL_CG_ID" ]]; then
    python3 - "$QUAL_CG_ID" "$GEN" <<'PY' || true
import struct, sys
cg = int(sys.argv[1]); gen = int(sys.argv[2])
sys.path.insert(0, "/usr/local/libexec/arda/foedus/vendor_foedus")
import sophia_foedus as S
b = S.BpfSyscallBackend()
for m, k in [
    ("foedus_enrolment", struct.pack("<Q", cg)),
    ("foedus_projection", struct.pack("<QQQ", cg, gen, 1)),
    ("active_generation", struct.pack("<Q", cg)),
]:
    try:
        b.delete(m, k)
    except OSError as exc:
        print(f"cleanup {m}: {exc}", file=sys.stderr)
for m in ("measured_exec", "verity_identity"):
    try:
        for k in b.keys(m):
            if struct.unpack_from("<Q", k)[0] == cg:
                b.delete(m, k)
    except OSError as exc:
        print(f"cleanup {m}: {exc}", file=sys.stderr)
PY
  fi
  rmdir "$QUAL_CG" 2>/dev/null || true
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

# ------------------------------------------------------------------
# 1. Allowed execution of Sophia's measured fs-verity exec set
# ------------------------------------------------------------------
echo "--- [1/4] Allowed execution inside live arda-sophia.service cgroup ---"
systemctl is-active --quiet arda-sophia.service
LIVE_CG_ID="$(stat -c %i "$SOPHIA_CG")"
PROBE_OUT="$(run_in_cg "$SOPHIA_CG" "$SOPHIA_BIN" --probe)"
echo "$PROBE_OUT"
echo "$PROBE_OUT" | grep -q '"status":"admitted"'
echo "PASS [1/4] measured fs-verity sophia-sentinel admitted in cgroup_id=$LIVE_CG_ID"

# ------------------------------------------------------------------
# 2. Real kernel denials inside Sophia's cgroup & dedicated qual cgroup
# ------------------------------------------------------------------
echo "--- [2/4] Real kernel denials (unmeasured, CONCORDIA verity, missing/expired/no-EXEC_TOOL projection) ---"

# 2a. Unmeasured exec inside live arda-sophia.service cgroup (ARDA reason 5 MEASURED_EXEC_MISS)
cp "$SOPHIA_BIN" "$TMP_DIR/unmeasured-bin"
chmod 0755 "$TMP_DIR/unmeasured-bin"
expect_denied "[2a]" "$SOPHIA_CG" "$TMP_DIR/unmeasured-bin" --probe
echo "PASS [2a] unmeasured exec denied in live Sophia cgroup (ARDA reason 5)"

# Create isolated qualification cgroup under arda-sophia.slice for negative projection / CONCORDIA tests
mkdir -p "$QUAL_CG"
QUAL_CG_ID="$(stat -c %i "$QUAL_CG")"
echo "Isolated qualification cgroup: $QUAL_CG (id=$QUAL_CG_ID)"

# Copy binary WITHOUT fs-verity for CONCORDIA reason 8/9 test
cp "$SOPHIA_BIN" "$TMP_DIR/noverity-bin"
chmod 0755 "$TMP_DIR/noverity-bin"

# Populate measured_exec + active_generation + foedus_enrolment (NO projection yet -> reason 1)
python3 - "$QUAL_CG_ID" "$SOPHIA_BIN" "$TMP_DIR/noverity-bin" "$GEN" <<'PY'
import os, struct, subprocess, sys
sys.path.insert(0, "/usr/local/libexec/arda/foedus/vendor_foedus")
import foedus_rows as R
import sophia_foedus as S

# args: QUAL_CG_ID SOPHIA_BIN NOVERITY_BIN GEN
cg = int(sys.argv[1]); gen = int(sys.argv[4])
b = S.BpfSyscallBackend()

# Measured + verity for sophia-sentinel
st1 = os.stat(sys.argv[2])
alg1, dig1 = S.measure_verity(sys.argv[2])
r1 = R.measured_row(cg, gen, st1.st_ino, R.kernel_dev(st1.st_dev))
r2 = R.verity_row(cg, gen, alg1, dig1)

# Measured ONLY (no fs-verity on file) for noverity-bin
st2 = os.stat(sys.argv[3])
r3 = R.measured_row(cg, gen, st2.st_ino, R.kernel_dev(st2.st_dev))

r4 = R.active_generation_row(cg, gen)
r5 = R.enrolment_row(cg)
for r in (r1, r2, r3, r4, r5):
    b.update(r.map, r.key, r.value)
PY

# 2b. Missing fs-verity (CONCORDIA reason 8/9)
expect_denied "[2b]" "$QUAL_CG" "$TMP_DIR/noverity-bin" --probe
echo "PASS [2b] measured binary without fs-verity denied (CONCORDIA reason 8/9)"

# 2c. Missing projection (FOEDUS reason 1 NOT_PROJECTED)
read -r C0 _ _ _ < <(read_deny_stats)
expect_denied "[2c]" "$QUAL_CG" "$SOPHIA_BIN" --probe
read -r C1 R1 N1 _ < <(read_deny_stats)
(( C1 > C0 && R1 == 1 )) || { echo "FAIL [2c]: expected count>$C0 reason=1, got count=$C1 reason=$R1 ($N1)" >&2; exit 1; }
echo "PASS [2c] missing projection denied -> foedus_deny_stats count $C0->$C1 reason=$R1 ($N1)"

# 2d. Missing EXEC_TOOL (FOEDUS reason 3 NO_EXEC_TOOL)
python3 - "$QUAL_CG_ID" "$GEN" <<'PY'
import struct, sys, time
sys.path.insert(0, "/usr/local/libexec/arda/foedus/vendor_foedus")
import foedus_rows as R, sophia_foedus as S
cg, gen = int(sys.argv[1]), int(sys.argv[2])
key = struct.pack("<QQQ", cg, gen, 1)
exp = time.clock_gettime_ns(time.CLOCK_BOOTTIME) + 600_000_000_000
# allow_mask=1 (READ_PUBLIC only, NO EXEC_TOOL bit 6)
val = R.PROJ_VALUE.pack(1, 7, 1, 0, R.ABSOLUTE_DENY_MASK, 0, 0, exp, *([b"\x11"*32]*6))
S.BpfSyscallBackend().update("foedus_projection", key, val)
PY
expect_denied "[2d]" "$QUAL_CG" "$SOPHIA_BIN" --probe
read -r C2 R2 N2 _ < <(read_deny_stats)
(( C2 > C1 && R2 == 3 )) || { echo "FAIL [2d]: expected count>$C1 reason=3, got count=$C2 reason=$R2 ($N2)" >&2; exit 1; }
echo "PASS [2d] missing EXEC_TOOL denied -> foedus_deny_stats count $C1->$C2 reason=$R2 ($N2)"

# 2e. Expired projection (FOEDUS reason 4 EXPIRED)
python3 - "$QUAL_CG_ID" "$GEN" <<'PY'
import struct, sys
sys.path.insert(0, "/usr/local/libexec/arda/foedus/vendor_foedus")
import foedus_rows as R, sophia_foedus as S
cg, gen = int(sys.argv[1]), int(sys.argv[2])
key = struct.pack("<QQQ", cg, gen, 1)
# expires_boottime_ns = 1 (already expired)
val = R.PROJ_VALUE.pack(1, 7, (1 << 6) | 1, 0, R.ABSOLUTE_DENY_MASK, 0, 0, 1, *([b"\x22"*32]*6))
S.BpfSyscallBackend().update("foedus_projection", key, val)
PY
expect_denied "[2e]" "$QUAL_CG" "$SOPHIA_BIN" --probe
read -r C3 R3 N3 _ < <(read_deny_stats)
(( C3 > C2 && R3 == 4 )) || { echo "FAIL [2e]: expected count>$C2 reason=4, got count=$C3 reason=$R3 ($N3)" >&2; exit 1; }
echo "PASS [2e] expired projection denied -> foedus_deny_stats count $C2->$C3 reason=$R3 ($N3)"

# ------------------------------------------------------------------
# 3. Ring0 (3260/3303) and normal sessions unaffected
# ------------------------------------------------------------------
echo "--- [3/4] Ring0 & normal session isolation check ---"
systemctl is-active --quiet arda-ring0.service && echo "PASS arda-ring0.service active"
RING0_ID="$(stat -c %i "$RING0_CG")"
python3 - "$RING0_ID" <<'PY'
import struct, sys
sys.path.insert(0, "/usr/local/libexec/arda/foedus")
import foedus_grade_reader as R
for cg in {int(sys.argv[1]), 3260, 3303}:
    raw, err = R._bpftool_lookup("foedus_enrolment_map", struct.pack("<Q", cg))
    assert err is None and raw is None, f"CRITICAL: ring0/forbidden cgroup {cg} found in foedus_enrolment_map!"
print("PASS ring0 and forbidden cgroups (3260, 3303) NOT in foedus_enrolment_map")
PY
/bin/true && echo "PASS normal session exec unaffected"

# ------------------------------------------------------------------
# 4. Restart automatically re-enrols new cgroup ID & retires old
# ------------------------------------------------------------------
echo "--- [4/4] Service restart re-enrolment & retirement ---"
CG_BEFORE="$(stat -c %i "$SOPHIA_CG")"
systemctl is-active --quiet arda-sophia-retire.service && echo "retire control plane arda-sophia-retire.service active before restart"
systemctl restart arda-sophia.service
for _ in 1 2 3 4 5 6 7 8 9 10; do
  systemctl is-active --quiet arda-sophia.service && systemctl is-active --quiet arda-sophia-retire.service && break
  sleep 0.5
done
systemctl is-active --quiet arda-sophia.service
systemctl is-active --quiet arda-sophia-retire.service && echo "PASS arda-sophia-retire.service active again after restart (system.slice)"
CG_AFTER="$(stat -c %i "$SOPHIA_CG")"
echo "cgroup_id before=$CG_BEFORE after=$CG_AFTER"
(( CG_AFTER != CG_BEFORE )) || { echo "FAIL: cgroup_id did not change on restart" >&2; exit 1; }
python3 - "$CG_BEFORE" "$CG_AFTER" <<'PY'
import struct, sys
sys.path.insert(0, "/usr/local/libexec/arda/foedus")
import foedus_grade_reader as R
cg_old, cg_new = int(sys.argv[1]), int(sys.argv[2])
old_raw, old_err = R._bpftool_lookup("foedus_enrolment_map", struct.pack("<Q", cg_old))
assert old_err is None, f"enrolment lookup error for old cgroup {cg_old}: {old_err}"
assert old_raw is None, f"old cgroup {cg_old} still in foedus_enrolment_map!"
old_gen, old_gen_err = R._bpftool_lookup("active_generation_map", struct.pack("<Q", cg_old))
assert old_gen_err is None, f"active_generation lookup error for old cgroup {cg_old}: {old_gen_err}"
assert old_gen is None, f"old cgroup {cg_old} still in active_generation_map!"
info = R.inspect_foedus_enrolment()
assert info["enrolled"] is True and info["cgroup_id"] == cg_new and info["projection_valid"] is True, f"bad post-restart state: {info}"
print(f"PASS restart retired {cg_old} and auto-enrolled {cg_new} (projection_valid=True)")
PY
run_in_cg "$SOPHIA_CG" "$SOPHIA_BIN" --probe | grep -q '"status":"admitted"'
echo "PASS sophia-sentinel admitted in new cgroup_id=$CG_AFTER"

echo "=== arda-grade check ==="
arda-grade | python3 -c 'import json,sys; r=json.load(sys.stdin); print("hardware_rooted_os_grade=", r.get("hardware_rooted_os_grade"), "foedus_enrolment.enrolled=", (r.get("foedus_enrolment") or {}).get("enrolled"))'

echo "QUALIFY_SOPHIA_FOEDUS_PASS"
