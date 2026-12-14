# FOEDUS P3.1E3 "Sophia article covenant": GEN15 production build — root runbook (Byron only)

Prepared offline on 14 Dec 2026 by Grok Bot on branch feature/foedus-gen15. Nothing in this repo has loaded BPF, touched
/sys/fs/bpf, used sudo, written /etc/arda, /var/lib/arda or /usr/lib/arda, called Cloudflare, or spent a CF leaf / Rekor entry.
**R** = Byron as root, **B** = Byron as byron. Run the sections **in order**; stop at the first unexpected line.
Steps marked **NEEDS GO** spend something irreversible (CF HSS leaf, Rekor entry) or change provider state.
Findings behind this order: gen15/FINDINGS-20261214.md. Tooling: gen15/admission/README.md.

**Corrections vs the first version of this runbook (97681f2):** ring0 is at **generation 12 on scope 3260** on the current boot
(09a9bf12, since 10 Dec 07:12 SAST) — the gen14 activation on scope 3303 did not survive the reboot. The plan is **12 → 15**.
The qualification run (a) **PASSED** 13/13 (03113d3). CF leaf plan: **leaf 7 = enrollment renewal, leaf 8 = gen15 admission vote**.
Cutover now comes **before** admission: the gen15 preflight requires the cutover receipt.

## Pinned artifacts (sha256; reproducible: `make clean all` twice gives identical bytes — REPRODUCIBLE_GEN15=PASS)
| artifact | sha256 |
|---|---|
| object `build-art/arda_physical_lsm.foedus-gen15.o` | `ca9aac7a64092d7555a4ca40d09df798b2c1824d463af14c8290fe4490e035fe` |
| loader `build-art/foedus_gen15_loader` | `797af04879e61e46b9bebd40d741377c44ae246a9bd7ec928485a1d73e9cd2e3` |
| skeleton `build-art/foedus_gen15.skel.h` | `7a9522d808c99e0b3fae1e2a71c32babe96a3d6172bc1733672956a5c913346d` |
| source `bpf/arda_physical_lsm.foedus-gen15.c` | `fa0fb46480c0618812625436c708da195f955fa2ebec218d443a29e8e415e342` |
| source `loader/foedus_gen15_loader.c` | `441fd6b7574d2130e05d02381df74bb74260cdf686179402ff1bbb9560012a3a` |
| overlay `gen15/release-overlay/arda_os/backend/services/arda_bpf_authority.py` | `c3bad77aaac3ec3cef9279b82dea6c791d025c7a1e5e4b8c8cf9ce36794549d9` |
| base: live object / source (prog 32) | `d8026b59…` / `61613c07…` (campaign-d-6e3159ece165402e) |
| qualified P3.1E3 object (gen14 qualification, 14 Dec PASS) | `c7e527e7…` |

## What gen15 is
* **The base is the live gen14 source, verbatim** (prog 32's object), not CONCORDIA r1. It admits an ARDA-enrolled cgroup on a
  measured-exec hit alone and has **no fs-verity check**; gen15 keeps that for non-FOEDUS cgroups (Byron's default).
* **Selector `foedus_enrolment_map[u64 cgroup_id] = {u32 abi_version=1, u32 flags=1}`** (HASH, 1024, pin
  `/sys/fs/bpf/arda/foedus_enrolment_map`). Only an enrolled cgroup gets, after the gen14 measured hit, the CONCORDIA fs-verity
  identity + selector re-check (ARDA reasons 8/9/10), then the FOEDUS EXEC_TOOL check. No row ⇒ every gen14 line, byte-identical
  (864 000 model cases, deny_count/last_deny_event included). Malformed row ⇒ deny (reason 6); enrolled outside ARDA scope under
  scoped_strict ⇒ deny (reason 7). FOEDUS denials count in `foedus_deny_stats`.
* `lsm/file_open` `foedus_file_open_audit` is AUDIT ONLY (all returns `return ret;`).
* **No generation constant in the object.** It reads `active_generation_map[cgroup]`. Ring0's selector moves 12 → 15 at
  admission; measured rows for 15 come from the G4 stage. For a FOEDUS-enrolled cgroup, write its projection for the new
  generation **before** its generation flips, or it fails closed.

## 0. Read-only snapshot and offline gates (R) — no writes
```bash
cd ~/arda-foedus-gen14-work && git switch feature/foedus-gen15
make clean all && make check15 && make model && make test && make check   # each ends ...=PASS
sha256sum -c build-art/SHA256SUMS.gen15
python3 gen15/admission/gen15_admission.py verify-artifacts                # all PASS
python3 gen15/admission/gen15_admission.py derive                          # boot_id, ring0_scope (3260 today), prior 12, restore_matches_live true
python3 gen15/admission/gen15_admission.py selftest                        # GEN15_ADMISSION_SELFTEST=PASS (11/11), ~10 min
python3 -m unittest discover -s tests/gen15-admission -v                   # OK (skipped=1)
python3 tests/gen15-authority/run_release_authority_tests.py               # RELEASE_AUTHORITY_TESTS=PASS
sudo /usr/sbin/bpftool prog show id 32                                     # arda_sovereign_ignition tag cdbb44aae863a8f0
sudo /usr/sbin/bpftool link show  | tee /tmp/g15-links-before.txt
sudo /usr/sbin/bpftool map dump pinned /sys/fs/bpf/arda/state_map  | tee /tmp/g15-state-before.txt   # 3
sudo /usr/sbin/bpftool map dump pinned /sys/fs/bpf/arda/deny_count | tee /tmp/g15-deny-before.txt
sudo ls /sys/fs/bpf/arda | tee /tmp/g15-pins-before.txt
# READ-ONLY row counts (active_generation_map max 1024; measured_exec/verity max 8192):
sudo /usr/sbin/bpftool map show pinned /sys/fs/bpf/arda/active_generation_map            # max_entries 1024
sudo /usr/sbin/bpftool -j map dump pinned /sys/fs/bpf/arda/active_generation_map | python3 -c 'import json,sys;print("active_generation rows:",len(json.load(sys.stdin)))'
sudo python3 gen15/admission/g15-10-clean-stale-generation-rows.py --count   # rows / max / live / stale per map; ring0_row_present true
```
Expected today: active_generation rows ≈ 1024 (FULL), almost all stale (dead postboot cgroups).

## (a) Gen15 qualification run — DONE 14 Dec 2026, FOEDUS_GEN15_QUALIFICATION=PASS 13/13 (gen15/QUALIFICATION-RUN-20261214.log, 03113d3)
Re-run only if the object changes (commands in 97681f2's runbook: `foedus_gen15_loader qualify` in a dedicated test cgroup,
private maps, self-cleaning). Leftover test cgroups: `sudo rmdir /sys/fs/cgroup/foedus-gen15-qual /sys/fs/cgroup/foedus-qual`.

## (M) Clear stale map rows — R, BEFORE any enrolment, staging or activation (no spend)
The postboot gate leaks one active_generation row (plus its measured rows) per 5-minute run; the map has been full since
Sun 13 Dec 20:38 SAST, so any NEW key (Sophia, gen15 headroom) fails with E2BIG. Only rows of cgroups that no longer exist are
deleted (unreachable by the kernel; ids are never reused within a boot); 3260 and every live cgroup are kept.
```bash
cd ~/arda-foedus-gen14-work/gen15/admission
sudo systemctl stop arda-valinor-postboot.timer        # OPTIONAL, recommended for the gen15 window: stops the refill
sudo python3 g15-10-clean-stale-generation-rows.py                                   # dry run: lists stale ids
sudo python3 g15-10-clean-stale-generation-rows.py --apply --include-measured | tee ~/g15-10-$(date +%Y%m%dT%H%M%S).log
sudo python3 g15-10-clean-stale-generation-rows.py --count                           # stale 0; ring0_row_present true
sudo /usr/sbin/bpftool map dump pinned /sys/fs/bpf/arda/active_generation_map | tee /tmp/g15-gen-before.txt
```
The permanent fix is a release change to post_boot_valinor_gate.py (delete its mirrored rows in a finally block; FINDINGS F2).
Restart the timer after the window: `sudo systemctl start arda-valinor-postboot.timer`. A reboot also clears the maps, but then
re-derive boot/scope; the leak refills in ~3.5 days.

## (W) Witness enrollment renewal, epoch 1 → 2 — B/R, **NEEDS GO** (spends CF leaf 7; changes GitHub/HF/CF provider state)
Epoch 1 expires **Wed 16 Dec 14:52 SAST**. Renewal does not need epoch 1 to be valid, so that is a deadline only for anything
that must be signed under epoch 1. Plan + route: gen15/witness-renewal/WITNESS-RENEWAL-PLAN.md. **The CF route is new code:
review cf-gen15.patch first.** All three registrations and the finalize must fall inside ONE ceremony's 24 h window.
1. B: review `gen15/witness-renewal/cf-gen15.patch` (route + release-config generation 15) and `cloudflare/hss-renewal.mjs`.
2. B: new epoch-2 ceremony exactly as for epoch 1 (`tools/prepare_enrollment.py` in the reviewed witness tree; same image digest
   and identities, fresh nonce, 24 h). `CEREMONY_SHA256=$(sha256sum ceremony.json | cut -d' ' -f1)`.
3. B (**provider state change**): scratch copy of the deployed CF bundle (~/arda-cf-hss-v5.XXzqCEWF/arda-cf-hss-v5), then
   `python3 ~/arda-foedus-gen14-work/gen15/witness-renewal/make_cf_gen15.py <copy>`; set the worker's enrollment ceremony to the new
   one and `ARDA_CF_ALLOW_EXISTING_KEY_RENEWAL=$CEREMONY_SHA256`; deploy with wrangler (vars/secrets kept as in g14-65); check
   `curl -fsS https://arda-pq-release-witness.dio-workflows.workers.dev/healthz`.
4. B (**provider state change**): GitHub — `gh variable set --repo Byron2306/arda-pq-witnesses` ARDA_ENROLLMENT_ENABLED=false,
   ARDA_EXISTING_KEY_RENEWAL_ENABLED=true, ARDA_APPROVED_RENEWAL_COMMIT=<reviewed candidate commit>,
   ARDA_APPROVED_RENEWAL_REF=refs/heads/candidate/cloudflare-hss-v5-20261115; dispatch `arda-pq-enroll.yml` on that branch with
   ceremony_b64 / ceremony_sha256; download the public registration (key d6aaed60…).
5. B (**provider state change**): HF — Space commit with renew_existing.py + Dockerfile.renewal; public variables
   ARDA_RENEWAL_CEREMONY_JSON, ARDA_ALLOW_EXISTING_KEY_RENEWAL=$CEREMONY_SHA256, ARDA_RENEWAL_EXPECTED_KEY_SHA256=41750e29…; then
   `python3 tools/renew_existing.py hf-client --ceremony … --ceremony-sha256 $CEREMONY_SHA256 --expected-key-sha256 41750e29… --out-dir …`
   (tokens by environment variable name only, never on a command line).
6. B (**NEEDS GO — spends CF HSS leaf 7**): POST `/v1/renew-existing-cf` with the setup client token (by path/env, as for
   /v1/enroll-cf), body {action: renew_existing_cloudflare_key, ceremony_sha256, config_sha256, expected_key_sha256,
   expected_next_leaf: 7, old_ceremony: <epoch-1 ceremony object>, old_registration_sha256: <sha of the reviewed cached
   registration>}. Expect a leaf-7 registration and receipt schema arda.cf.hss.renewal_receipt.v1. Replaying the same body
   returns the same result without signing.
7. B: verify the three registrations, then inside the window:
   `python3 tools/finalize_enrollment.py --ceremony ceremony.json --ceremony-sha256 $CEREMONY_SHA256 --github-record … --github-pin … --hf-record … --hf-pin … --cf-record … --cf-pin … --github-commit <commit> --epoch 2 --out-dir ~/arda-gen15-prep/out/epoch2`
   `ENROLL_SHA=$(sha256sum ~/arda-gen15-prep/out/epoch2/enrollment.json | cut -d' ' -f1)`.
8. B: unset the enables (CF ARDA_CF_ALLOW_EXISTING_KEY_RENEWAL, GitHub ARDA_EXISTING_KEY_RENEWAL_ENABLED=false, HF
   ARDA_ALLOW_EXISTING_KEY_RENEWAL) and restore the HF Space's review image.

## (I) Install the gen15 release files — R (no spend; not referenced by any running service)
The request's artifact map = the 569 gen14 artifacts in their existing dirs (unchanged) + these 5 files.
```bash
REL=/usr/lib/arda/releases/gen15-foedus-r1; B=~byron/arda-foedus-gen14-work
sudo install -d -m 755 -o root -g root $REL/arda_os/backend/services/bpf
sudo install -m 644 -o root -g root $B/build-art/arda_physical_lsm.foedus-gen15.o $REL/arda_os/backend/services/bpf/
sudo install -m 644 -o root -g root $B/bpf/arda_physical_lsm.foedus-gen15.c       $REL/arda_os/backend/services/bpf/
sudo install -m 755 -o root -g root $B/build-art/foedus_gen15_loader              $REL/arda_os/backend/services/bpf/
sudo install -m 644 -o root -g root $B/loader/foedus_gen15_loader.c               $REL/arda_os/backend/services/bpf/
sudo install -m 644 -o root -g root $B/gen15/release-overlay/arda_os/backend/services/arda_bpf_authority.py $REL/arda_os/backend/services/
sha256sum $REL/arda_os/backend/services/bpf/* $REL/arda_os/backend/services/arda_bpf_authority.py   # must match the table
```
The checker overlay lives only in the gen15 release dir; the running (gen14) checker is not modified. It takes effect when the
deployment profile switches to gen15 (K5). Offline release test against it: RELEASE_AUTHORITY_TESTS=PASS (section 0).

## (C) Cutover (stack gen15 over prog 32) + receipt — R (no spend; enrolment map stays EMPTY ⇒ decisions == gen14)
Prog 32's link cannot be swapped in place (pinned authority_link, held by arda_lsm_loader). The cutover attaches the gen15 links
next to it; a deny from either wins; with no enrolment rows both decide identically. Prog 32 retires at the first gen15 boot.
```bash
L=/usr/lib/arda/releases/gen15-foedus-r1/arda_os/backend/services/bpf
sha256sum $L/foedus_gen15_loader $L/arda_physical_lsm.foedus-gen15.o        # must match the table
sudo $L/foedus_gen15_loader cutover $L/arda_physical_lsm.foedus-gen15.o --pin-root /sys/fs/bpf/arda --expect-mode scoped_strict \
  | tee /tmp/g15-cutover.txt
sudo /usr/bin/python3 -I ~byron/arda-foedus-gen14-work/gen15/admission/g15-30-cutover-receipt.py /tmp/g15-cutover.txt $L/arda_physical_lsm.foedus-gen15.o
cat /run/arda/foedus-gen15-cutover.json                                       # schema arda.foedus.gen15_cutover.v1, this boot_id
```
Expected: `LIVE_STATE_MAP=3`, 14× `PIN_VERIFIED`, `GEN15_OBJECT_LOAD=PASS`, `GEN15_LINKS_ATTACHED ...`,
`FOEDUS_GEN15_CUTOVER=STACKED_OVER_GEN14`. On failure it destroys its own links: `FOEDUS_GEN15_CUTOVER=FAILED_GEN14_ONLY`.
```bash
sudo /usr/sbin/bpftool prog show name arda_sovereign_ignition                       # prog 32 + the gen15 prog
sudo /usr/sbin/bpftool link show | diff /tmp/g15-links-before.txt -                  # +2 lsm links
sudo /usr/sbin/bpftool map dump pinned /sys/fs/bpf/arda/state_map | diff /tmp/g15-state-before.txt -   # empty
sudo /usr/sbin/bpftool map dump pinned /sys/fs/bpf/arda/foedus_enrolment_map         # empty
systemctl is-active arda-ring0.service arda-ring0-verify.service
sudo /usr/sbin/bpftool map dump pinned /sys/fs/bpf/arda/deny_count | diff /tmp/g15-deny-before.txt -   # no new denials
```
**Never enrol 3260 (ring0).** Rollback at any point: section K.

## (G4) Build and stage the gen15 ring0 manifest — R (no spend; journaled ledger + projection journal writes)
Same boot as the admission; build + stage back to back (300 s max age). 7-day expiry, printed.
```bash
sudo bash ~byron/arda-foedus-gen14-work/gen15/admission/g15-22-build-and-stage.sh | tee ~/g15-22-$(date +%Y%m%dT%H%M%S).log
```

## (Q) Request, witness rebind, context, runtime, approval — B then R (no leaf / Rekor spend)
```bash
cd ~/arda-foedus-gen14-work/gen15/admission
python3 g15-40-make-request.py --manifest /var/lib/arda/projection/measured-<id>.json      # B: seals ~/arda-gen15-prep/out/g15-request.json
SEALED=$(sha256sum ~/arda-gen15-prep/out/g15-request.json | cut -d' ' -f1)
```
Witness rebind to generation 15 (**provider state change; scripts NOT WRITTEN yet**): port g14-60/61/62/65 with these
substitutions — witness tree = make_witness_gen15.py output (witness-gen15.patch); `inputs/generation15-staging-request.json` =
the sealed request; `arda_quorum/generation.py` REVIEWED_REQUEST_SHA256=$SEALED; REVIEWED_SOURCE_FILES.json regenerated; HF review
Space rebuilt from that commit; CF worker = cf-gen15.patch build with ARDA_CF_ENROLLMENT_JSON = the epoch-2 policy and the gen15
stage pin. Check `load_runtime` in a ready run before going on.
```bash
python3 g15-41-make-context.py --request ~/arda-gen15-prep/out/g15-request.json \
  --permit-public-key ~/arda-gen15-prep/out/gen15-permit-public.pem --enrollment-sha256 $ENROLL_SHA       # B
bash g15-55-build-runtime.sh $SEALED <sigstore venv python used by gen14 G3>                                # B: prints GEN15_RUNTIME_*
# R: install exactly what g15-55 printed (the gen14 runtime is not touched)
sudo install -d -m 755 /usr/lib/arda/gen15-admission/releases
sudo cp -a <GEN15_RUNTIME_STAGE> /usr/lib/arda/gen15-admission/releases/<pin>
sudo install -m 755 -o root -g root <stage>/gen15-host-bootstrap.py /usr/local/libexec/arda/gen15-host-bootstrap.py
sudo bash g15-50-install-approval.sh <permit-pem-sha> $SEALED <context-sha> $ENROLL_SHA    # R: creates /etc/arda/gen15-admission
sudo -n /usr/bin/python3 -I -S -B /usr/local/libexec/arda/gen15-host-bootstrap.py checkpoint   # R: read-only, must pass
```

## (X) Admission attempt — **NEEDS BYRON'S EXPLICIT GO: spends CF HSS leaf 8 + one Rekor entry**
Offline first (free): `python3 g15_collect.py collect --rehearse --request ~/arda-gen15-prep/out/g15-request.json`.
```bash
cd ~/arda-foedus-gen14-work/gen15/admission
python3 g15_collect.py collect --stop-before votes                  # one R13 capture probe only (no leaf)
python3 g15_collect.py predispatch --review-ref <gen15 rebind branch>   # dispatches 3 workflows (approve the deployments)
python3 g15_collect.py ready                                        # 3 READY + HF/CF healthz
# NEEDS GO (leaf 8 + one Rekor entry): fresh predispatch + ready first (runs are single-use), then
sudo -v && python3 g15_collect.py collect --activate                # type ACTIVATE; expect "status": "ACTIVATED"
```
A gen14-style live rehearsal (`collect --stop-before activate`) also spends a leaf and a Rekor entry; skip it or count it (the
attempt would then use leaf 9). Any permit flag set for the attempt goes back to false afterwards.

## (K) After admission: checkpoint, verify, profile switch, rollback — R
```bash
sudo -n /usr/bin/python3 -I -S -B /usr/local/libexec/arda/gen15-host-bootstrap.py checkpoint
sudo /usr/sbin/bpftool map lookup pinned /sys/fs/bpf/arda/active_generation_map key hex $(printf '%016x' 3260 | sed 's/../& /g' | awk '{for(i=NF;i>0;i--)printf $i" "}')   # value 15
systemctl is-active arda-ring0.service arda-ring0-verify.service
sudo /usr/sbin/bpftool map dump pinned /sys/fs/bpf/arda/deny_count | diff /tmp/g15-deny-before.txt -
```
K5. Profile switch (its own signed-deployment decision): `bpf_object_path`/`loader_path` → the gen15 release; the gen15 boot
starts `foedus_gen15_loader` in boot mode and prog 32 is gone.

**Rollback (to prog 32 alone)** — immediate, prog 32 was never touched:
```bash
sudo rm /sys/fs/bpf/arda/foedus_gen15_bprm_link /sys/fs/bpf/arda/foedus_gen15_file_open_link
sudo /usr/sbin/bpftool prog show | grep -E 'foedus|arda_sovereign'      # only prog 32
sudo rm -f /run/arda/foedus-gen15-cutover.json
# optional, once the links are gone:
sudo rm /sys/fs/bpf/arda/concordia_dig_work /sys/fs/bpf/arda/foedus_projection_map /sys/fs/bpf/arda/foedus_enrolment_map \
        /sys/fs/bpf/arda/foedus_task_identity_map /sys/fs/bpf/arda/foedus_deny_stats
```
If admission already moved ring0 to 15, prog 32 alone still decides on the gen15 rows (same measured semantics). A reboot
returns to the signed gen12 deployment (restore) as long as the profile was not switched.

## Sophia (later, separate decision): gen15/SOPHIA-CGROUP-PLAN.md
Dedicated cgroup arda-sophia.service; rows in order measured → verity → active_generation → projection → enrolment (the flip);
needs (M) first and a production FOEDUS projector (none exists yet).

## Risks
1. Kernel verifier passed in the qualification run (a); libbpf pin-reuse compatibility is first exercised by `cutover`.
2. Stacking doubles BPF work per exec while both programs are attached.
3. While stacked, tooling sees two `arda_sovereign_ignition` programs; the installed gen14 verify_attachment still verifies prog 32
   (the overlay accepts both). Guardian/watchdog reaction to an extra LSM program: NOT CHECKED.
4. The release `test_arda_bpf_authority.py` is stale against its own module (EXPECTED_TAG); results use a test-only shim.
5. Enrolment is powerful: a malformed row or a missing/expired projection denies every exec in that cgroup.
6. The postboot leak refills active_generation_map until the gate is fixed; keep the timer stopped during the window or re-run (M).
7. arda-valinor-os-grade fails on a PCR11 baseline mismatch (cause NOT VERIFIED); unrelated to gen15 but keeps the verdict red.
8. The gen15 witness rebind scripts are not written; the CF renewal route is new, unreviewed code that spends a leaf.
