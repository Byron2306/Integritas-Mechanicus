# FOEDUS P3.1E3 "Sophia article covenant": GEN15 production build — root runbook (Byron only)

Prepared offline on 2026-12-14 by Grok Bot on branch feature/foedus-gen15 (off f9b2eed). Nothing in this repo has loaded BPF,
touched /sys/fs/bpf, used sudo, written /etc/arda, /var/lib/arda or /usr/lib/arda, or spent a CF leaf / Rekor entry.
**R** = Byron as root, **B** = Byron as byron. Run sections in order; stop at the first unexpected line.

## Pinned artifacts (sha256; reproducible: `make clean all` twice gives identical bytes — REPRODUCIBLE_GEN15=PASS)
| artifact | sha256 |
|---|---|
| object `build-art/arda_physical_lsm.foedus-gen15.o` | `ca9aac7a64092d7555a4ca40d09df798b2c1824d463af14c8290fe4490e035fe` |
| loader `build-art/foedus_gen15_loader` | `797af04879e61e46b9bebd40d741377c44ae246a9bd7ec928485a1d73e9cd2e3` |
| skeleton `build-art/foedus_gen15.skel.h` | `7a9522d808c99e0b3fae1e2a71c32babe96a3d6172bc1733672956a5c913346d` |
| source `bpf/arda_physical_lsm.foedus-gen15.c` | `fa0fb46480c0618812625436c708da195f955fa2ebec218d443a29e8e415e342` |
| source `loader/foedus_gen15_loader.c` | `441fd6b7574d2130e05d02381df74bb74260cdf686179402ff1bbb9560012a3a` |
| overlay `gen15/release-overlay/arda_os/backend/services/arda_bpf_authority.py` | `c3bad77aaac3ec3cef9279b82dea6c791d025c7a1e5e4b8c8cf9ce36794549d9` |
| base: live gen14 object / source | `d8026b59…` / `61613c07…` (campaign-d-6e3159ece165402e) |
| qualified P3.1E3 object (gen14 qualification, 14 Dec PASS) | `c7e527e7…` |

Draft admission request: `gen15/admission/gen15-request.DRAFT.json` (regenerate with `python3 gen15/admission/make_gen15_request_draft.py`).

## What gen15 is
* **The base is the live gen14 source, verbatim**, not the CONCORDIA r1 source. Live gen14 (d8026b59) admits an enrolled cgroup on
  a measured-exec hit alone and has **no fs-verity check**. CONCORDIA r1 (gen14-concordia-r1, 7c7862e9, staged 10 Dec, not live)
  adds fs-verity. Putting fs-verity on every ARDA cgroup would change ring0 (3303) decisions, so gen15 does not do that.
* **The selector is `foedus_enrolment_map[u64 cgroup_id] = {u32 abi_version=1, u32 flags=1}`** (HASH, 1024 rows, pinned at
  `/sys/fs/bpf/arda/foedus_enrolment_map`). Only a cgroup with a row gets, after the gen14 measured hit:
  the CONCORDIA fs-verity identity and selector re-check (ARDA reasons 8/9/10), then the qualified FOEDUS EXEC_TOOL check.
  * No row ⇒ every gen14 line runs and returns exactly as gen14. The model checks 864 000 cases and they are byte-identical,
    deny_count and last_deny_event included.
  * Why a separate map and not "has a projection": a projection is keyed by (cgroup, generation, principal) and expires. If its
    absence meant "not enrolled", deleting, expiring or re-keying a projection would silently fail OPEN. With a separate
    enrolment row, an enrolled cgroup without a lawful projection fails CLOSED (Q5).
  * A malformed row (abi≠1 or flags≠1) ⇒ deny; it never un-enrols. Enrolled but outside ARDA scope under scoped_strict ⇒ deny
    (FOEDUS reason 7) instead of gen14's allow. In audit and legacy_inode modes FOEDUS is not consulted (gen14 decision).
  * FOEDUS denials are counted in the new `foedus_deny_stats` pin. ARDA `deny_count` and `last_deny_event_map` keep their gen14 meaning.
* Lockdown, triggered redline, mode, missing/zero generation and measured-exec checks are unchanged and run first for every cgroup.
* `lsm/file_open` `foedus_file_open_audit` is AUDIT ONLY: all 9 returns are `return ret;` and the bytecode references only
  foedus_task_identity_map. The gate is removed, so it runs host-wide, but it only reads task storage that FOEDUS created.
* Every BPF-side key (arda_identity, measured_exec, verity_identity, projection) and the deny_event is memset to 0, padding included.

### Generation (14 → 15)
The object has **no generation constant**. It reads `active_generation_map[cgroup]` and requires the measured/verity rows and the
FOEDUS projection for exactly that generation. So it accepts the gen14 rows while 3303 is at 14, and the gen15 rows once ARDA's
normal projection publishes 15 (prepare → publish → finalize in projection_bpf.py). In production the loader writes no
generation. Only `qualify` writes private rows, for generation 15 by default (`--generation N`).
For a FOEDUS-enrolled cgroup, write its gen15 projection **before** its generation flips, or it fails closed at the flip.

## 0. Read-only snapshot and offline gates (R)
```bash
cd ~/arda-foedus-gen14-work && git switch feature/foedus-gen15
make clean all && make check15 && make model && make test && make check   # each ends ...=PASS
sha256sum -c build-art/SHA256SUMS.gen15
sudo /usr/sbin/bpftool prog show id 32              # arda_sovereign_ignition tag cdbb44aae863a8f0
sudo /usr/sbin/bpftool link show  | tee /tmp/g15-links-before.txt
sudo /usr/sbin/bpftool map dump pinned /sys/fs/bpf/arda/state_map             | tee /tmp/g15-state-before.txt   # 3
sudo /usr/sbin/bpftool map dump pinned /sys/fs/bpf/arda/active_generation_map | tee /tmp/g15-gen-before.txt
sudo /usr/sbin/bpftool map dump pinned /sys/fs/bpf/arda/deny_count            | tee /tmp/g15-deny-before.txt
sudo ls /sys/fs/bpf/arda | tee /tmp/g15-pins-before.txt
```

## (a) Gen15 qualification run: safe, private maps, about 1 s, self-cleaning (R)
This loads the **production** object (no gate) with private maps and attaches both hooks as extra links next to prog 32. It arms
private scoped_strict, runs 13 controls in a dedicated test cgroup, then disarms and detaches. It never pins and never writes
`/sys/fs/bpf/arda`. It reads the live `active_generation_map` once, to refuse a test cgroup that ARDA already enrols. A 45 s
watchdog `_exit`s, which detaches. While it is attached, every exec on the host also passes the gen15 object. Its private maps
enrol only the test cgroup, and Q1 checks that non-enrolled cgroups are unaffected.
```bash
cd ~/arda-foedus-gen14-work
fsverity measure qual/true                          # sha256:1131a321…
sudo mkdir /sys/fs/cgroup/foedus-gen15-qual
CGID=$(stat -c %i /sys/fs/cgroup/foedus-gen15-qual); echo "$CGID"    # not 3303 / 3260 / 1
sudo timeout 60 ./build-art/foedus_gen15_loader qualify ./build-art/arda_physical_lsm.foedus-gen15.o \
  ./qual/true /usr/bin/true /sys/fs/cgroup/foedus-gen15-qual "$CGID" 2>&1 | tee ~/foedus-gen15-qual-$(date +%Y%m%dT%H%M%S).log
```
Expected (rc 101 = EPERM):
```
GEN15_OBJECT_LOAD=PASS (private maps)    LSM_HOOKS_ATTACHED=YES ...    PRIVATE_MODE=scoped_strict
Q1_NON_ENROLLED_CGROUP_RC=0                  DIAG arda_veto=no  foedus_veto=no
Q2_ARDA_ONLY_MEASURED_RC=0                   DIAG arda_veto=no  foedus_veto=no
Q3_ARDA_ONLY_MEASURED_NO_VERITY_ROW_RC=0     (gen14 semantics: no fs-verity needed without FOEDUS)
Q4_ARDA_ONLY_UNMEASURED_RC=101               DIAG arda_veto=YES arda_reason=5
Q5_FOEDUS_NO_PROJECTION_RC=101               DIAG arda_veto=no  foedus_veto=YES foedus_reason=1
Q6_FOEDUS_NO_EXEC_TOOL_RC=101                foedus_veto=YES foedus_reason=3
Q7_FOEDUS_LAWFUL_EXEC_TOOL_RC=0              arda_veto=no foedus_veto=no
Q8_FOEDUS_UNMEASURED_RC=101                  arda_veto=YES arda_reason=5
Q9_FOEDUS_NO_VERITY_ROW_RC=101               arda_veto=YES arda_reason=9
Q10_FOEDUS_EXPIRED_RC=101                    foedus_veto=YES foedus_reason=4
Q11_FOEDUS_WITHOUT_ARDA_SCOPE_RC=101         foedus_veto=YES foedus_reason=7
Q12_FOEDUS_MALFORMED_ENROLMENT_RC=101        foedus_veto=YES foedus_reason=6
Q13_UNENROLLED_AGAIN_GEN14_RC=0
FOEDUS_GEN15_QUALIFICATION=PASS
```
After:
```bash
sudo /usr/sbin/bpftool link show | diff /tmp/g15-links-before.txt -     # empty
sudo /usr/sbin/bpftool prog show | grep -E 'foedus|arda_sovereign'      # only prog 32
sudo /usr/sbin/bpftool map dump pinned /sys/fs/bpf/arda/state_map             | diff /tmp/g15-state-before.txt -
sudo /usr/sbin/bpftool map dump pinned /sys/fs/bpf/arda/active_generation_map | diff /tmp/g15-gen-before.txt -
sudo ls /sys/fs/bpf/arda | diff /tmp/g15-pins-before.txt -              # empty
sudo rmdir /sys/fs/cgroup/foedus-gen15-qual
```
To abort: `sudo pkill -KILL -f foedus_gen15_loader` (everything is fd-owned). If verifier output appears, send the log to Grok Bot.
The 14 Dec gen14 test cgroup can go too: `sudo rmdir /sys/fs/cgroup/foedus-qual`.

## (b) Admission: NEEDS BYRON'S EXPLICIT GO, and spends CF HSS leaf 7 and one Rekor entry
This is not ready to run. The gen14 admission tooling is generation-specific: `gen14-host-bootstrap.py` uses schema
`arda.gen14.host_runtime.v1`, `/etc/arda/gen14-admission` and GEN14_* statuses, and g14-22/23/40 assert generation 14. A gen15
run needs gen15 versions of those and witness code that accepts generation 15. If it runs **after 2026-12-16 14:52 SAST** it
also needs a renewed enrollment policy, and renewal is blocked today because the CF worker has no existing-key renewal route.
The steps, mirroring gen14:
1. R: install the release dir `/usr/lib/arda/releases/gen15-foedus-r1` (the campaign-d tree + `gen15/release-overlay` + the
   object, loader and sources above). Verify the hashes against the table.
2. R: G4. Run the released measured-manifest builder with `--generation 15`, bound to the live ring0 cgroup, and stage it (journaled).
3. B: finalize the request from `gen15/admission/gen15-request.DRAFT.json`. Fill every `PENDING_*` (manifest, boot_id, scope,
   deployment id and window) and re-hash the release-dir artifacts. Then the operator and witness review.
4. B: witness rebind and the GitHub/HF/CF quorum (**burns CF leaf 7**), R13 capture, Rekor (**spends an entry**), permit, and
   activation inside the 120 s window. Then the root checkpoint. Set any permit flag back to false afterwards.
5. R: switch the deployment profile's `bpf_object_path`/`loader_path` to the gen15 release (part of the signed deployment).

## (c) Cutover, verification, rollback (R; only after (b) has committed)
Prog 32 cannot be replaced live in one atomic step. BPF-LSM links cannot be swapped (there is no link update), and prog 32's
link is pinned at `/sys/fs/bpf/arda/authority_link` **and** held by the running `arda_lsm_loader` under arda-ring0.service.
So the cutover **stacks** gen15 on top of gen14: the new links attach before anything old is touched, and a deny from either
program wins. For non-FOEDUS cgroups both programs decide the same, and gen15 never admits what gen14 denies (checked on every
model case), so the stacked result is gen15. Prog 32 is retired at the first boot that runs the gen15 deployment. There,
coordinated_loader starts `foedus_gen15_loader` in boot mode, which has the same CLI and stdout lines as arda_lsm_loader and
refuses to run if any ARDA pin already exists.
```bash
L=/usr/lib/arda/releases/gen15-foedus-r1/arda_os/backend/services/bpf      # or ./build-art for the same bytes
sha256sum $L/foedus_gen15_loader $L/arda_physical_lsm.foedus-gen15.o        # must match the table
sudo $L/foedus_gen15_loader cutover $L/arda_physical_lsm.foedus-gen15.o --pin-root /sys/fs/bpf/arda --expect-mode scoped_strict
```
Expected: `LIVE_STATE_MAP=3`, 14× `PIN_VERIFIED` (the 9 ARDA ids equal the pre-load ids), `GEN15_OBJECT_LOAD=PASS`,
`GEN15_LINKS_ATTACHED ...`, `FOEDUS_GEN15_CUTOVER=STACKED_OVER_GEN14`. On any failure it unpins and destroys its own links and prints
`FOEDUS_GEN15_CUTOVER=FAILED_GEN14_ONLY`. It never writes the state, lockdown, policy or deny maps.

Verify:
```bash
sudo /usr/sbin/bpftool prog show name arda_sovereign_ignition     # prog 32 + the new gen15 prog
sudo /usr/sbin/bpftool link show | diff /tmp/g15-links-before.txt -  # +2 lsm links
sudo /usr/sbin/bpftool map dump pinned /sys/fs/bpf/arda/state_map | diff /tmp/g15-state-before.txt -     # empty
sudo /usr/sbin/bpftool map dump pinned /sys/fs/bpf/arda/foedus_enrolment_map     # empty: gen15 == gen14 everywhere
systemctl is-active arda-ring0.service arda-ring0-verify.service
sudo /usr/sbin/bpftool map dump pinned /sys/fs/bpf/arda/deny_count | diff /tmp/g15-deny-before.txt -     # no new denials
```
Enrolling a cgroup in FOEDUS is a separate, later decision (see the open questions). The cgroup must already be ARDA-enrolled
(active generation + measured + verity rows) and must have a lawful Sophia projection for its active generation.
**Never enrol 3303 (ring0)**: every ring0 exec would then need fs-verity rows and an EXEC_TOOL projection.

Rollback to gen14 prog 32 alone. It is one immediate step, because prog 32 was never touched:
```bash
sudo rm /sys/fs/bpf/arda/foedus_gen15_bprm_link /sys/fs/bpf/arda/foedus_gen15_file_open_link
sudo /usr/sbin/bpftool prog show | grep -E 'foedus|arda_sovereign'      # only prog 32
# optional, once the links are gone:
sudo rm /sys/fs/bpf/arda/concordia_dig_work /sys/fs/bpf/arda/foedus_projection_map /sys/fs/bpf/arda/foedus_enrolment_map \
        /sys/fs/bpf/arda/foedus_task_identity_map /sys/fs/bpf/arda/foedus_deny_stats
```
A reboot also returns to gen14, as long as the deployment profile still names the gen14 object (stacking does not survive a
reboot). After a gen15 boot, rolling back means booting the gen14 deployment again. That is a profile change, which is its own
admission decision.

## (d) Risks
1. **The kernel verifier has not run.** Only a load runs it. The object compiles with -Werror, CO-RE resolves (9 relocations) and
   the kfuncs exist. The qualification run (a) is the first verifier pass. The same goes for libbpf's pin-reuse compatibility
   check (cutover).
2. **Stacking doubles the BPF work per exec**: two programs, plus a hash lookup in the enrolment map for non-enrolled execs under
   scoped_strict. ARDA counters are not double-counted, because the second program returns the inherited denial without counting.
3. **While stacked, ARDA tooling sees two `arda_sovereign_ignition` programs.** The installed gen14 `verify_attachment` still
   verifies prog 32. The gen15 overlay prefers the gen15 identity and still accepts gen14. How the gen10 guardian and watchdog
   react to an extra LSM program was not checked.
4. **verify_attachment must be updated before a gen15 boot.** The gen15 program references 14 maps (verity + 5 new pins). The
   installed checker requires exactly the gen14 set of 8 and would refuse it. The overlay is tested offline, but the release
   test `test_arda_bpf_authority.py` was not run against it.
5. **Enrolment is powerful.** A row turns on fs-verity + FOEDUS for that cgroup. A malformed row, or an expired or missing
   projection, denies every exec there. Rows should only go in through a reviewed projector.
6. **Admission window.** The witness enrollment policy expires 2026-12-16 14:52 SAST. The gen14 measured manifest
   measured-0d7eb35c… has `expires_at` 2026-12-13 23:12 UTC (14 Dec 01:12 SAST), so it has already expired.
7. `file_open` runs on every open on the host. It is a cheap task-storage lookup and audit only.
8. `qualify` attaches without a gate. A bug in the non-enrolled path would deny host execs for up to about 1 s, until the
   watchdog, timeout or exit detaches it. The model and Q1 are what guard against this.
