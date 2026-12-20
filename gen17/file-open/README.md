# Gen17 lsm/file_open enforcement candidate (offline only, NOT deployed)

Branch `foedus-gen17-file-open` (cut from `foedus-gen16-sophia-enrolment`). Built and verified offline only:
nothing was loaded, nothing under /sys/fs/bpf, /etc/arda, /var/lib/arda or /usr was touched.

## Files
- `bpf/arda_physical_lsm.foedus-gen17.c`: gen15 source with `lsm/bprm_check_security` unchanged and
  `lsm/file_open` upgraded from audit-only to enforcement for FOEDUS-enrolled cgroups only. Adds the map
  `foedus_protected_inode_map` (HASH, key 16 B `{u64 inode; u32 dev; u32 pad}`, value u32, max 256).
  `bpf/arda_physical_lsm.foedus-gen15.c` is untouched.
- `tools/gen17_offline_check.sh`: clang BPF compile, reproducibility, skeleton, CO-RE relocations against
  /sys/kernel/btf/vmlinux (read-only), program/map topology, gen15 map ABI and bprm equivalence.
- `tests/gen17-model/`: host-compiled decision model (`run.sh`) covering bprm equivalence (288 cases) and the
  file_open matrix.
- `gen17/file-open/foedus_file_open_rows.py`: `protected_inode_row()`, reusing `foedus_rows.kernel_dev`.
  gen15 `foedus_rows.MAPS` is not changed.
- `gen17/file-open/tests/test_foedus_file_open.py`: offline unit tests.
- `gen17/file-open/qualify-file-open.sh`: STAGED live qualification, never run; refuses unless gen17 is loaded
  and an explicit flag is passed.

## file_open decision order (enrolled cgroups only)
1. `ret != 0` or no file: return `ret`.
2. Enrolment lookup: no row -> return `ret` (ring0 3303, normal sessions, every non-enrolled cgroup).
   Malformed row -> reason 6.
3. No / zero `active_generation` -> reason 7.
4. Projection: missing -> 1; bad abi/flags/absolute mask -> 2; expired -> 4.
5. Missing inode -> 2 (fail closed).
6. Protected inode (checked for every file type): write -> 8; read without READ_PROTECTED -> 8.
7. Non-regular, non-directory files (FIFO, socket, char/block device such as /dev/null and /dev/urandom,
   symlink/anon inodes): allowed. They are runtime plumbing. This is not a bypass for regular files or
   directories, and protected inodes are already handled in step 6 regardless of type.
8. Regular files and directories: write (`FMODE_WRITE` or O_WRONLY/O_RDWR) needs WRITE_OWN_MEMORY (bit 2)
   or WRITE_SHARED_DATA (bit 3), else 10; read needs READ_PUBLIC (bit 0), else 9.

Limitation: if an inode has no superblock (`i_sb == NULL`, some anonymous inodes) the protected lookup is
skipped; such inodes are non-regular, and control-plane files always have a superblock.

## Sophia and WRITE_OWN_MEMORY
The gen16 Sophia projection allows only READ_PUBLIC + EXEC_TOOL. Under gen17 that still allows reads, but the
sentinel's heartbeat write (`fopen(tmp, "w")` for /run/arda-sophia/heartbeat.json) would be denied with
reason 10. Gen17 therefore needs Sophia projected with READ_PUBLIC + WRITE_OWN_MEMORY + EXEC_TOOL
(`foedus_file_open_rows.sophia_gen17_allow_effects()`). The gen16 default is deliberately left unchanged so
gen16 behaviour and tests stay as qualified.

## Before any future load (not part of this offline work)
- Authority pin-set check and boot payload must include `foedus_protected_inode_map` (15 maps).
- Populate protected inodes (authority key, FOEDUS state, pins) before enrolling with gen17 enforcement.
- Re-project Sophia with WRITE_OWN_MEMORY.
- Static verifier acceptance is NOT_RUN here because loading is forbidden.
