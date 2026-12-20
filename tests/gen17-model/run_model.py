
#!/usr/bin/env python3
"""Gen17 decision model driver. Runs the REAL gen15 and gen17 BPF C sources compiled on the host against mocked
maps (tests/gen17-model/rows_harness.c). Checks:
  1. bprm_check_security: gen17 == gen15 for every case (gen15 behaviour preserved), and
  2. file_open: gen17 enforcement matrix for FOEDUS-enrolled cgroups, bypass for non-enrolled cgroups / ring0.
Pure userspace: no BPF syscalls, no root, no /sys/fs/bpf.
Usage: run_model.py GEN15_HARNESS GEN17_HARNESS
"""
import struct
import subprocess
import sys

G15, G17 = sys.argv[1], sys.argv[2]
GEN = 16
SOPHIA = 167554
RING0 = 3303
SESSION = 18787
OTHER = 424242
EXP = 10_000_000
NOW = 1000
INO, DEV = 7742006, 0x10300005
PROT_INO, PROT_DEV = 991, 0x10300005
S_IFREG, S_IFDIR, S_IFCHR, S_IFIFO, S_IFSOCK, S_IFBLK, S_IFLNK = 0o100000, 0o040000, 0o020000, 0o010000, 0o140000, 0o060000, 0o120000
READ_PUBLIC, READ_PROTECTED, WRITE_OWN, WRITE_SHARED, EXEC_TOOL = 1, 2, 4, 8, 64
ABS = 0x2f800
PROJ = struct.Struct('<IIQQQQQQ32s32s32s32s32s32s')


def hx(b):
    return b.hex()


def proj_value(allow, deny=0, exp=EXP, abi=1, flags=7, absolute=ABS):
    return PROJ.pack(abi, flags, allow, deny, absolute, 0, 0, exp, *([b'\x11' * 32] * 6))


def base_rows(cg=SOPHIA, enrol=True, enrol_flags=1, active=GEN, projection=proj_value(READ_PUBLIC | WRITE_OWN | EXEC_TOOL),
              protected=True):
    rows = []
    if enrol:
        rows.append(f"row foedus_enrolment_map {hx(struct.pack('<Q', cg))} {hx(struct.pack('<II', 1, enrol_flags))}")
    if active is not None:
        rows.append(f"row active_generation_map {hx(struct.pack('<Q', cg))} {hx(struct.pack('<Q', active))}")
    if projection is not None:
        rows.append(f"row foedus_projection_map {hx(struct.pack('<QQQ', cg, GEN, 1))} {hx(projection)}")
    if protected:
        rows.append(f"row foedus_protected_inode_map {hx(struct.pack('<QII', PROT_INO, PROT_DEV, 0))} {hx(struct.pack('<I', 1))}")
    return rows


def run(binary, lines):
    p = subprocess.run([binary], input='\n'.join(lines) + '\n', capture_output=True, text=True)
    if p.returncode != 0:
        raise SystemExit(f"harness failed rc={p.returncode}: {p.stderr}")
    return p.stdout


fails = 0
passed = 0


def check(name, cond, detail=''):
    global fails, passed
    if cond:
        passed += 1
        print(f"PASS {name}")
    else:
        fails += 1
        print(f"FAIL {name} {detail}")


# ---------- 1. bprm equivalence gen17 vs gen15 ----------
bprm_cases = []
for cg in (SOPHIA, RING0, SESSION, OTHER):
    for state in (0, 2, 3):
        for enrol in (False, True):
            for active in (None, GEN):
                for measured in (False, True):
                    for proj in (None, proj_value(READ_PUBLIC | EXEC_TOOL), proj_value(READ_PUBLIC)):
                        lines = ['reset', f'state {state}', f'cg {cg}', f'boot {NOW}',
                                 f'exec {INO} {DEV} 1 32 ' + ('ab' * 32)]
                        lines += base_rows(cg, enrol=enrol, active=active, projection=proj, protected=False)
                        if measured:
                            lines.append(f"row measured_exec_map {hx(struct.pack('<QQQI4x', cg, GEN, INO, DEV))} {hx(struct.pack('<I', 1))}")
                            lines.append(f"row verity_identity_map {hx(struct.pack('<QQHH64s4x', cg, GEN, 1, 32, bytes.fromhex('ab' * 32)))} {hx(struct.pack('<I', 1))}")
                        lines.append('run')
                        bprm_cases.append(lines)
out15 = [run(G15, c) for c in bprm_cases]
out17 = [run(G17, c) for c in bprm_cases]
diff = [i for i, (a, b) in enumerate(zip(out15, out17)) if a != b]
check(f"bprm_check_security: gen17 == gen15 on {len(bprm_cases)} cases (modes, enrolment, scope, measured/verity, projection)",
      not diff, f"first diff case {diff[:3]}")
denied = sum(1 for o in out15 if 'ret=-1' in o)
check(f"bprm matrix exercises both allow and deny ({denied} denies)", 0 < denied < len(out15))

# gen15 file_open audit is not comparable: gen17 intentionally changes it. Confirm gen15 harness has no 'open'.

# ---------- 2. file_open matrix ----------
def fopen(rows, ino=INO, dev=DEV, mode=S_IFREG, fmode=1, fflags=0, cg=SOPHIA, now=NOW, inherited=0):
    lines = ['reset', f'cg {cg}', f'boot {now}'] + rows + [f'open {ino} {dev} {mode:o} {fmode} {fflags} {inherited}']
    out = run(G17, lines).strip().splitlines()[-1]
    kv = dict(x.split('=') for x in out.split()[1:])
    return int(kv['ret']), int(kv['foedus_reason']), int(kv['foedus_count'])


sophia = base_rows()
W = dict(fmode=2, fflags=1)   # write open
RD = dict(fmode=1, fflags=0)

r = fopen(sophia, **RD)
check("[fo] Sophia allowed read of regular file (READ_PUBLIC)", r[0] == 0 and r[2] == 0, r)
r = fopen(sophia, **W)
check("[fo] Sophia heartbeat write allowed with WRITE_OWN_MEMORY", r[0] == 0 and r[2] == 0, r)
r = fopen(sophia, fmode=1, fflags=2)
check("[fo] write detected from O_RDWR in f_flags alone, allowed with WRITE_OWN_MEMORY", r[0] == 0, r)
r = fopen(sophia, mode=S_IFDIR, **RD)
check("[fo] directory read allowed with READ_PUBLIC", r[0] == 0, r)

# bypass
for cg, label in ((RING0, 'ring0 3303'), (SESSION, 'normal session'), (OTHER, 'non-enrolled cgroup')):
    rows = base_rows(cg, enrol=False, projection=None, active=GEN)
    r1 = fopen(rows, cg=cg, **RD)
    r2 = fopen(rows, cg=cg, ino=PROT_INO, dev=PROT_DEV, **W)
    check(f"[fo] {label}: not enrolled -> inherited result (read and protected write), no FOEDUS deny",
          r1[0] == 0 and r2[0] == 0 and r1[2] == 0 and r2[2] == 0, (r1, r2))
r = fopen(base_rows(RING0, enrol=False, projection=None), cg=RING0, inherited=-13)
check("[fo] inherited ret != 0 is returned unchanged", r[0] == -13, r)

# protected inode
r = fopen(sophia, ino=PROT_INO, dev=PROT_DEV, **RD)
check("[fo] protected inode read without READ_PROTECTED -> EPERM reason 8", r[0] == -1 and r[1] == 8, r)
r = fopen(sophia, ino=PROT_INO, dev=PROT_DEV, **W)
check("[fo] protected inode write -> EPERM reason 8 even with WRITE_OWN_MEMORY", r[0] == -1 and r[1] == 8, r)
r = fopen(base_rows(projection=proj_value(READ_PUBLIC | READ_PROTECTED | WRITE_OWN)), ino=PROT_INO, dev=PROT_DEV, **RD)
check("[fo] protected inode read with READ_PROTECTED -> allowed", r[0] == 0, r)
r = fopen(base_rows(projection=proj_value(READ_PUBLIC | READ_PROTECTED | WRITE_OWN)), ino=PROT_INO, dev=PROT_DEV, **W)
check("[fo] protected inode write with READ_PROTECTED -> still EPERM reason 8", r[0] == -1 and r[1] == 8, r)
r = fopen(sophia, ino=PROT_INO, dev=PROT_DEV + 1, **RD)
check("[fo] same inode on a different dev is not protected (dev is part of the key)", r[0] == 0, r)
r = fopen(sophia, ino=PROT_INO, dev=PROT_DEV, mode=S_IFCHR, **RD)
check("[fo] protected inode that is a char device is still denied (no type bypass)", r[0] == -1 and r[1] == 8, r)
r = fopen([x for x in sophia if 'foedus_protected_inode_map' not in x] +
          [f"row foedus_protected_inode_map {hx(struct.pack('<QII', PROT_INO, PROT_DEV, 0))} {hx(struct.pack('<I', 0))}"],
          ino=PROT_INO, dev=PROT_DEV, **RD)
check("[fo] protected map value 0 is not protected", r[0] == 0, r)

# read / write capability
r = fopen(base_rows(projection=proj_value(EXEC_TOOL | WRITE_OWN)), **RD)
check("[fo] read without READ_PUBLIC -> EPERM reason 9", r[0] == -1 and r[1] == 9, r)
r = fopen(base_rows(projection=proj_value(READ_PUBLIC | EXEC_TOOL | WRITE_OWN, deny=READ_PUBLIC)), **RD)
check("[fo] read with READ_PUBLIC denied by deny_mask -> EPERM reason 9", r[0] == -1 and r[1] == 9, r)
r = fopen(base_rows(projection=proj_value(READ_PUBLIC | EXEC_TOOL)), **W)
check("[fo] write without bit 2/3 -> EPERM reason 10", r[0] == -1 and r[1] == 10, r)
r = fopen(base_rows(projection=proj_value(READ_PUBLIC | EXEC_TOOL | WRITE_SHARED)), **W)
check("[fo] write with WRITE_SHARED_DATA -> allowed", r[0] == 0, r)
r = fopen(base_rows(projection=proj_value(READ_PUBLIC | EXEC_TOOL | WRITE_OWN, deny=WRITE_OWN)), **W)
check("[fo] write with WRITE_OWN_MEMORY in deny_mask -> EPERM reason 10", r[0] == -1 and r[1] == 10, r)
r = fopen(base_rows(projection=proj_value(READ_PUBLIC | EXEC_TOOL)), mode=S_IFDIR, **W)
check("[fo] directory write without bit 2/3 -> EPERM reason 10", r[0] == -1 and r[1] == 10, r)

# projection / enrolment / scope / TTL
r = fopen(base_rows(projection=None), **RD)
check("[fo] missing projection -> EPERM reason 1", r[0] == -1 and r[1] == 1, r)
r = fopen(base_rows(projection=proj_value(READ_PUBLIC, flags=3)), **RD)
check("[fo] malformed projection (flags) -> EPERM reason 2", r[0] == -1 and r[1] == 2, r)
r = fopen(base_rows(projection=proj_value(READ_PUBLIC, absolute=0)), **RD)
check("[fo] malformed projection (absolute_deny_mask) -> EPERM reason 2", r[0] == -1 and r[1] == 2, r)
r = fopen(base_rows(projection=proj_value(READ_PUBLIC, exp=NOW)), **RD)
check("[fo] expired projection (expires == now) -> EPERM reason 4", r[0] == -1 and r[1] == 4, r)
r = fopen(base_rows(projection=proj_value(READ_PUBLIC, exp=NOW)), ino=PROT_INO, dev=PROT_DEV, **RD)
check("[fo] expired projection wins over protected-inode reason -> reason 4", r[0] == -1 and r[1] == 4, r)
r = fopen(base_rows(enrol_flags=2), **RD)
check("[fo] malformed enrolment -> EPERM reason 6", r[0] == -1 and r[1] == 6, r)
r = fopen(base_rows(active=None), **RD)
check("[fo] enrolled but no active_generation -> EPERM reason 7", r[0] == -1 and r[1] == 7, r)
r = fopen(base_rows(active=0), **RD)
check("[fo] enrolled but active_generation 0 -> EPERM reason 7", r[0] == -1 and r[1] == 7, r)

# non-regular files
for mode, label in ((S_IFCHR, 'char device (/dev/null, /dev/urandom)'), (S_IFIFO, 'FIFO/pipe'), (S_IFSOCK, 'socket'),
                    (S_IFBLK, 'block device'), (S_IFLNK, 'symlink inode')):
    r = fopen(base_rows(projection=proj_value(EXEC_TOOL)), mode=mode, **W)
    check(f"[fo] non-regular {label}: allowed after projection/TTL checks (runtime plumbing)", r[0] == 0, r)
r = fopen(base_rows(projection=None), mode=S_IFCHR, **RD)
check("[fo] non-regular file still needs a projection -> EPERM reason 1", r[0] == -1 and r[1] == 1, r)
r = fopen(base_rows(projection=proj_value(READ_PUBLIC, exp=NOW)), mode=S_IFIFO, **RD)
check("[fo] non-regular file still enforces TTL -> EPERM reason 4", r[0] == -1 and r[1] == 4, r)

print(f"GEN17_MODEL passed={passed} failed={fails}")
print("GEN17_DECISION_MODEL=PASS" if fails == 0 else "GEN17_DECISION_MODEL=FAIL")
sys.exit(1 if fails else 0)
