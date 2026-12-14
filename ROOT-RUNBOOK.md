# FOEDUS P3.1E3 exec-enforce on gen14 Valinor — root runbook (Byron only)

Built and checked offline on 2026-12-12 by Grok Bot. Nothing in this repo has loaded BPF or touched /sys/fs/bpf.
All commands below are for Byron to run by hand. Run them in order; stop at the first unexpected output.

Pinned hashes (sha256), from `build-art/SHA256SUMS` (reproducible: `make clean all` gives identical bytes):
- object  `build-art/arda_physical_lsm.foedus-exec-enforce.o` c7e527e7d730d55781dc5689a89cf2d9e1c74a1cc4b0e46c6dac0503e77925e0
- loader  `build-art/e3b_exec_enforce_loader_gen14`          6106675f6ba0234dc92a878e4b0007ff28ab73869ec4e047c3fb935806f7b192
- source  `bpf/arda_physical_lsm.foedus-exec-enforce.c`       5daf5ee156c0b8d330b24ec3cf041dfab84d5c3cdf9b48891a60178148254ce4 (unchanged from GEN14-CONCORDIA staging)
- vmlinux.h from running BTF                                bc9614644e8c6246… (== P3.1 artifacts)
- test binary `qual/true` fsverity sha256:1131a32188c13f85a1bc1acca20611443ab4ed95fbf257bf556ac1f2ee8beee8

## What this run does / does not do
- Loads the qualification object with **private** maps (no `--pin-root`), attaches `lsm/bprm_check_security` and `lsm/file_open`
  as *additional* BPF-LSM links. The live gen14 program (prog 32, tag cdbb44aae863a8f0, link 3) stays attached and runs first.
- Both hooks return the inherited result unless the current cgroup == the dedicated test cgroup, so every other exec on the box
  is unaffected. Inside the test cgroup it requires measured exec + fsverity identity + a Sophia FOEDUS projection with EXEC_TOOL.
- Does **not** write /sys/fs/bpf/arda/*, the gen14 ledger, /etc/arda or /var/lib/arda. No CF leaf / Rekor entry is spent.
- It is NOT a gen14 admission. Production replacement of the live object needs a new generation (see bottom).

## 0. Read-only snapshot (before)
```bash
cd ~/arda-foedus-gen14-work
make check && make test                         # must end GEN14_OFFLINE_CHECK=PASS and SELFTESTS=PASS
sha256sum -c build-art/SHA256SUMS
sudo grep -E '^CONFIG_(BPF_LSM|DEBUG_INFO_BTF|FS_VERITY|BPF_JIT_ALWAYS_ON|LSM)=' /boot/config-$(uname -r)
sudo /usr/sbin/bpftool prog show id 32           # expect name arda_sovereign_ignition tag cdbb44aae863a8f0
sudo /usr/sbin/bpftool link show  | tee /tmp/foedus-links-before.txt
sudo /usr/sbin/bpftool map show   | tee /tmp/foedus-maps-before.txt
sudo /usr/sbin/bpftool map dump pinned /sys/fs/bpf/arda/state_map             | tee /tmp/foedus-state-before.txt   # expect 3 (scoped_strict)
sudo /usr/sbin/bpftool map dump pinned /sys/fs/bpf/arda/active_generation_map | tee /tmp/foedus-gen-before.txt
```

## 1. Dedicated test cgroup
```bash
sudo mkdir /sys/fs/cgroup/foedus-qual
CGID=$(stat -c %i /sys/fs/cgroup/foedus-qual); echo "$CGID"   # must NOT be 3260 (ring0) or 1
```

## 2. Qualification run (the only BPF load; ~1 s; self-cleaning)
```bash
cd ~/arda-foedus-gen14-work
fsverity measure qual/true                       # expect sha256:1131a321…
sudo timeout 60 ./build-art/e3b_exec_enforce_loader_gen14 \
  ./build-art/arda_physical_lsm.foedus-exec-enforce.o ./qual/true /sys/fs/cgroup/foedus-qual "$CGID" \
  2>&1 | tee build-art/e3b-run-$(date +%Y%m%dT%H%M%S).log
```
Expected, in order:
```
GATE_CGROUP=/sys/fs/cgroup/foedus-qual id=<CGID> generation=14
BINARY_FSVERITY_MEASURED=PASS alg=1 size=32
ENFORCE_OBJECT_LOAD=PASS
LSM_HOOKS_ATTACHED=YES
CONTROL1_NON_TARGET_RC=0              NON_TARGET_EXEC=PASS
CONTROL2_NO_PROJECTION_RC=101         KERNEL_SAYS_NO_UNPROJECTED_EPERM=PASS
CONTROL3_NO_EXEC_TOOL_RC=101          KERNEL_SAYS_NO_MISSING_EXEC_TOOL_EPERM=PASS
CONTROL4_WITH_EXEC_TOOL_RC=0          KERNEL_SAYS_YES_LAWFUL_PROJECTION_ADMITTED=PASS
FOEDUS_P31E3B_PHYSICAL_ENFORCEMENT=PASS
```
If `ENFORCE_OBJECT_LOAD` fails, libbpf prints the kernel verifier log to stderr — it's in the log file; send it to Grok Bot.

## 3. Verify (after)
```bash
sudo /usr/sbin/bpftool link show | diff /tmp/foedus-links-before.txt -   # expect no diff (links auto-detached)
sudo /usr/sbin/bpftool prog show id 32                                   # same tag cdbb44aae863a8f0
sudo /usr/sbin/bpftool map dump pinned /sys/fs/bpf/arda/state_map | diff /tmp/foedus-state-before.txt -
sudo /usr/sbin/bpftool map dump pinned /sys/fs/bpf/arda/active_generation_map | diff /tmp/foedus-gen-before.txt -
sudo /usr/sbin/bpftool prog show | grep -E 'foedus|arda_sovereign'      # only prog 32 should remain
systemctl is-active arda-ring0.service
sudo rmdir /sys/fs/cgroup/foedus-qual
```

## Rollback (if anything hangs or looks wrong)
The loader never pins programs, links or maps; every FOEDUS link/map is owned by the loader's file descriptors, so killing it detaches everything.
```bash
sudo pkill -TERM -f e3b_exec_enforce_loader_gen14; sleep 1; sudo pkill -KILL -f e3b_exec_enforce_loader_gen14
sudo /usr/sbin/bpftool link show | diff /tmp/foedus-links-before.txt -   # must be empty
# only if a foreign lsm link is still listed (should be impossible):  sudo /usr/sbin/bpftool link detach id <ID>
for p in $(cat /sys/fs/cgroup/foedus-qual/cgroup.procs 2>/dev/null); do sudo kill -9 "$p"; done; sudo rmdir /sys/fs/cgroup/foedus-qual
sudo /usr/sbin/bpftool prog show id 32                                   # live gen14 untouched
```

## NOT for this phase: production (gen15) path, prepare-only
This object is the *qualification sibling*: ARDA's own measured/fsverity checks sit **behind** the FOEDUS cgroup gate.
Pointing the gen14 coordinated loader (or `arda_lsm_loader` multiplex, `--pin-root /sys/fs/bpf/arda`) at it would make the
live scoped_strict enforcement a no-op (gate map is private and 0). A production variant needs:
1. remove the qualification gate (ARDA path unconditional; FOEDUS check only for cgroups with a projection),
2. pin foedus_projection_map / foedus_task_identity_map under /sys/fs/bpf/arda (ARDA's 9 maps already match gen14 ABI byte-for-byte),
3. loader with 2-hook topology (CONCORDIA-MULTIPLEX candidate) + new reviewed request pinning the new object/loader hashes,
4. a new measured generation through the normal admission (CF leaf + Rekor) — Byron's call.
