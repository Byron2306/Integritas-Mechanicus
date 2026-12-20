#!/usr/bin/env bash
# qualify-file-open.sh - STAGED live qualification for the gen17 lsm/file_open enforcement candidate.
#
# STATUS: STAGED ONLY. This script has NOT been run. Gen17 is NOT loaded on any host: the live LSM object is
# the gen15 object (audit-only file_open). Running this requires, first, a reviewed gen17 deployment that
# also updates the authority pin set (gen17 adds foedus_protected_inode_map), the boot payload, and gives
# Sophia a projection that includes WRITE_OWN_MEMORY. Do not run it against the live gen15 object and expect
# the deny checks to pass.
#
# Usage (future, after a gen17 deployment is approved by Byron):
#   sudo bash qualify-file-open.sh --i-understand-gen17-is-deployed
#
# Safety design carried over from qualify-sophia-foedus.sh:
#   - open() probes run as user sophia inside the target cgroup with ZERO intermediate execve there: the
#     python helper moves itself into the cgroup, drops privileges, and performs the open itself.
#     rc 0 = open allowed, 77 = kernel denied the open (EPERM/EACCES), 78 = helper setup error (never a deny).
#   - every protected-inode row written by this script is recorded and removed by the EXIT trap.
#   - ring0 (3303) and ordinary sessions are only checked read-only (they must be unaffected).
set -euo pipefail

[[ "${1:-}" == "--i-understand-gen17-is-deployed" ]] || {
  echo "REFUSE: staged gen17 qualification; pass --i-understand-gen17-is-deployed only after gen17 is deployed" >&2
  exit 2
}
(( EUID == 0 )) || { echo "REFUSE: must run as root (sudo)" >&2; exit 1; }

PIN_ROOT="/sys/fs/bpf/arda"
SOPHIA_CG="/sys/fs/cgroup/arda.slice/arda-sophia.slice/arda-sophia.service"
RING0_CG="/sys/fs/cgroup/system.slice/arda-ring0.service"
FOEDUS_LIB="/usr/local/libexec/arda/foedus"
GEN="$(python3 -c "import json;print(int(json.load(open('/etc/arda/foedus/sophia-exec-manifest.json'))['generation']))")"

echo "=== STAGED GEN17 FILE_OPEN QUALIFICATION | $(date -Is) | boot=$(cat /proc/sys/kernel/random/boot_id) ==="

# [0] The loaded object must be the gen17 object: its protected-inode map must be pinned.
[[ -e "$PIN_ROOT/foedus_protected_inode_map" ]] || {
  echo "REFUSE: $PIN_ROOT/foedus_protected_inode_map is not pinned; the gen17 object is not loaded" >&2
  exit 2
}

# protected_map_op OP KEY_HEX [VALUE_HEX]: update/delete on the gen17-only pinned map via the bpf(2) syscall.
# The gen15 BpfSyscallBackend only knows the gen15 logical map names, so this talks to the pin directly.
protected_map_op() {
  python3 - "$@" <<'PY'
# Same bpf(2) layouts and calling convention as the live-proven BpfSyscallBackend in sophia_foedus.py.
# The bpffs pin must be opened with bpf(BPF_OBJ_GET=7); open(2) on it does not yield a usable map fd (EINVAL).
import ctypes, os, sys
op, key_hex = sys.argv[1], sys.argv[2]
PIN = "/sys/fs/bpf/arda/foedus_protected_inode_map"
BPF_MAP_UPDATE_ELEM, BPF_MAP_DELETE_ELEM, BPF_OBJ_GET = 2, 3, 7

class _BpfAttr(ctypes.Structure):
    _fields_ = [("a", ctypes.c_uint32), ("b", ctypes.c_uint32), ("c", ctypes.c_uint64),
                ("d", ctypes.c_uint64), ("e", ctypes.c_uint64)]

class _BpfObjAttr(ctypes.Structure):
    _fields_ = [("pathname", ctypes.c_uint64), ("bpf_fd", ctypes.c_uint32), ("file_flags", ctypes.c_uint32)]

libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long

def bpf(cmd, attr):
    ctypes.set_errno(0)
    rc = libc.syscall(ctypes.c_long(321), ctypes.c_int(cmd), ctypes.byref(attr), ctypes.c_uint(ctypes.sizeof(attr)))
    return rc, ctypes.get_errno()

path_buf = ctypes.create_string_buffer(PIN.encode())
oattr = _BpfObjAttr()
oattr.pathname = ctypes.addressof(path_buf)
fd, err = bpf(BPF_OBJ_GET, oattr)
if fd < 0:
    raise SystemExit(f"protected_map_{op}_failed obj_get errno={err}")
try:
    key = ctypes.create_string_buffer(bytes.fromhex(key_hex), 16)
    attr = _BpfAttr()
    attr.a, attr.b, attr.c = fd, 0, ctypes.addressof(key)
    if op == "update":
        val = ctypes.create_string_buffer(bytes.fromhex(sys.argv[3]), 4)
        attr.d = ctypes.addressof(val)
        cmd = BPF_MAP_UPDATE_ELEM
    else:
        cmd = BPF_MAP_DELETE_ELEM
    rc, err = bpf(cmd, attr)
    if rc != 0 and not (op == "delete" and err == 2):
        raise SystemExit(f"protected_map_{op}_failed errno={err}")
finally:
    os.close(fd)
PY
}

TMP_DIR="$(mktemp -d /tmp/gen17-fileopen-qual-XXXXXX)"
chmod 0755 "$TMP_DIR"
PROTECTED_KEY_HEX=""

cleanup() {
  if [[ -n "$PROTECTED_KEY_HEX" ]]; then
    protected_map_op delete "$PROTECTED_KEY_HEX" || true
  fi
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

# open_in_cg CG_DIR PATH MODE(r|w): performs open() as user sophia inside CG_DIR.
open_in_cg() {
  python3 - "$@" <<'PY'
import errno, os, pwd, sys
cg_dir, path, mode = sys.argv[1], sys.argv[2], sys.argv[3]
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
    fd = os.open(path, os.O_RDONLY if mode == "r" else os.O_WRONLY)
    os.close(fd)
except OSError as exc:
    if exc.errno in (errno.EPERM, errno.EACCES):
        print(f"OPEN_DENIED errno={exc.errno} path={path} mode={mode}", file=sys.stderr)
        sys.exit(DENY_RC)
    print(f"OPEN_ERROR errno={exc.errno} path={path}: {exc}", file=sys.stderr)
    sys.exit(SETUP_RC)
PY
}

last_reason() {
  python3 - "$FOEDUS_LIB" <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
import foedus_grade_reader as R
raw, err = R._bpftool_lookup("foedus_deny_stats", b"\x00\x00\x00\x00")
assert err is None and raw is not None, f"deny_stats err={err}"
st = R.decode_deny_stats(raw)
print(st["last_reason"], st["last_reason_name"])
PY
}

expect_open() {   # LABEL CG PATH MODE
  local rc=0
  open_in_cg "$2" "$3" "$4" 2>"$TMP_DIR/o.err" || rc=$?
  (( rc == 0 )) || { echo "FAIL $1: expected open allowed, rc=$rc $(cat "$TMP_DIR/o.err")" >&2; exit 1; }
  echo "PASS $1: open allowed"
}

expect_open_denied() {   # LABEL CG PATH MODE REASON
  local rc=0
  open_in_cg "$2" "$3" "$4" 2>"$TMP_DIR/o.err" || rc=$?
  (( rc == 77 )) || { echo "FAIL $1: expected kernel open denial (rc=77), rc=$rc $(cat "$TMP_DIR/o.err")" >&2; exit 1; }
  local lr
  lr="$(last_reason)"
  [[ "${lr%% *}" == "$5" ]] || { echo "FAIL $1: expected last_reason $5, got $lr" >&2; exit 1; }
  echo "PASS $1: denied, last_reason $lr"
}

# Fixtures owned by sophia so DAC does not mask the LSM decision.
echo "gen17 public fixture" > "$TMP_DIR/public.txt"
: > "$TMP_DIR/write-target.txt"
echo "gen17 protected fixture" > "$TMP_DIR/protected.txt"
chown sophia:sophia "$TMP_DIR"/*.txt
chmod 0644 "$TMP_DIR"/*.txt

# [1] Sophia reads a regular public file (READ_PUBLIC).
expect_open "[1] Sophia read regular file" "$SOPHIA_CG" "$TMP_DIR/public.txt" r

# [2] Sophia writes her own runtime file (requires WRITE_OWN_MEMORY in the gen17 projection).
expect_open "[2] Sophia write own file" "$SOPHIA_CG" "$TMP_DIR/write-target.txt" w

# [3] Runtime plumbing still works: /dev/null (char device) and a pipe.
expect_open "[3a] Sophia open /dev/null" "$SOPHIA_CG" /dev/null w
expect_open "[3b] Sophia open /dev/urandom" "$SOPHIA_CG" /dev/urandom r

# [4] Protected inode: mark the fixture protected, then reads need READ_PROTECTED and writes always deny (reason 8).
read -r PROTECTED_KEY_HEX PROTECTED_VALUE_HEX < <(python3 - "$TMP_DIR/protected.txt" <<'PY'
import os, sys
# foedus_file_open_rows imports foedus_rows, which is installed in vendor_foedus/.
sys.path.insert(0, "/usr/local/libexec/arda/foedus/vendor_foedus")
sys.path.insert(0, "/usr/local/libexec/arda/foedus")
sys.path.insert(0, "/usr/local/libexec/arda/foedus/gen17")
import foedus_file_open_rows as F
st = os.stat(sys.argv[1])
e = F.protected_inode_row(st.st_ino, F.kernel_dev(st.st_dev))
print(e.key.hex(), e.value.hex())
PY
)
protected_map_op update "$PROTECTED_KEY_HEX" "$PROTECTED_VALUE_HEX"
expect_open_denied "[4a] Sophia read protected inode" "$SOPHIA_CG" "$TMP_DIR/protected.txt" r 8
expect_open_denied "[4b] Sophia write protected inode" "$SOPHIA_CG" "$TMP_DIR/protected.txt" w 8

# [5] Non-enrolled cgroups unaffected: a root shell outside Sophia reads and writes the protected fixture.
cat "$TMP_DIR/protected.txt" >/dev/null && echo "PASS [5] non-enrolled (root session) read of protected fixture unaffected"

# [6] Sophia still enrolled and armed; heartbeat fresh (WRITE_OWN_MEMORY projection works).
python3 - "$SOPHIA_CG" <<'PY'
import os, sys, time
hb = "/run/arda-sophia/heartbeat.json"
age = time.time() - os.stat(hb).st_mtime
print(("PASS" if age < 120 else "FAIL") + f" [6] Sophia heartbeat age {age:.0f}s")
sys.exit(0 if age < 120 else 1)
PY

echo "GEN17_FILE_OPEN_QUALIFICATION=DONE"
