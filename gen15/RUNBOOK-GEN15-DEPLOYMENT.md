# RUNBOOK: GEN15 boot deployment (gen15 enforcement that survives a reboot)

Branch feature/foedus-gen15, folder gen15/deployment/. Prepared 14 Dec 2026 (SAST). **Nothing here has been run as root, signed,
pushed or provider-changed.** Step tags: [offline] = byron user, no side effects; [go: provider] = GitHub change, needs Byron's go;
[go: signing] = Ed25519 signature with the release key, needs Byron's go; [Byron root] = Byron runs it with sudo.

## A. Findings (read-only, 14 Dec 2026 ~23:00 SAST)

1. **What the kernel enforces right now is gen12, not gen15.** /run/arda/ring0-restore.json (world-readable, written at 22:34 SAST
   on boot f0de4eb7 = the current boot) says generation 12, manifest measured-67a5074e…, deployment_sha256 0bd6731a… (the r12b envelope,
   which was the profile entry at boot time), active_generation {cgroup_kernel_id 3303: 12}, 133 measured + 133 verity rows.
   /run/arda/ring0-ready.authority.json: program_id 32, tag cdbb44aae863a8f0 (the gen12 object). Note the ring0 scope on this
   boot is **3303** (source 3260). cgroup ids are per boot; do not hard-code 3260.
2. **os-grade's active_generation 15 comes from the ledger, not the map.** valinor_os_grade.py (src) l.213-218 and l.247-252:
   active_generation = max(generation) over status.phase3_measured_identity.required_maps.active_records, which is
   os_enforcement_service l.697 _measured_generation_store.list_records(states=["active"]). The ledger
   (/var/lib/arda/projection/arda_measured_generation.sqlite3, read from a copy) has **two** active ring-relevant rows: gen12
   measured-67a5074e (cgroup_id = a user session path, re-activated at the 22:34 boot) and gen15 measured-8cd67a5b (cgroup_id
   /system.slice/arda-ring0.service, activated 21:33:57 SAST). measured_identity.activate_boot_manifest (reviewed-runtime l.290-320)
   only deactivates active rows with the **same cgroup_id**, so the gen15 row survived the gen12 boot restore. The verdict's
   software_state_binding (generation 15) and the PCR 11 extension use the same max-generation rule
   (phase4_live_attestation.py l.163-177). So os-grade, the verdict and PCR 11 all say "15" while the BPF map says 12. The software
   checks (bpf_authoritative, authoritative_maps_present, active_measured_identity) pass because prog 32 is attached and an active
   strict row exists; none of them compares the map with the row.
3. **How the boot sets the generation.** arda-ring0.service drop-in 99-gen12-coordinated.conf runs
   python3 -m backend.services.coordinated_loader --config /etc/arda/production-profile.json with WorkingDirectory
   /usr/lib/arda/releases/campaign-d-6e3159ece165402e-gen12-link-r1/arda_os (root-only; its reviewed source is
   ~/arda-gen14-work/arda-pq-witnesses/reviewed-runtime, hashes match the signed artifacts: coordinated_loader bd78a765,
   restore_ring0_boot_state 77e8c2bd, deployment_profile b74a9877). coordinated_loader.py l.76-88: load_profile, then the plan's
   generation/manifest come from the signed payload and must match a ledger row in state staged/active/deactivated; l.104 runs
   payload.loader_path payload.bpf_object_path. restore_ring0_boot_state l.406-440: check_plan, restore that manifest's rows, project
   active_generation_map[current ring0 cgroup] = payload.generation, activate_boot_manifest. **The payload's generation and
   manifest_id are what the map gets at boot.**
4. **What the loader validates.** deployment_profile.py l.42-79: exactly the 23 FIELDS, schema arda.boot.deployment.v1,
   0 < generation < 2^63 (**no generation pin**), lifetime ≤ 30 days, ≥4 artifacts all under /usr/lib/arda, /usr/local/libexec/arda,
   /boot or /etc/arda, loader/object/kernel/initrd in artifacts, Ed25519 over "ARDA/BOOT-DEPLOYMENT/v1\0"+canonical(payload) with the
   profile-pinned key (sha 49a41a66…); load_profile l.82-89 then hashes every artifact (verify_artifacts) and the machine id.
   production_admission_authorized only has to be a bool. **So the gen12 release key can sign a generation-15 payload and the loader
   accepts it.** The generation-12 restriction is only in the signer: tools/gen12_release_authority.py l.77-89 pins generation 12,
   GEN12_MANIFEST_ID, 569 artifacts and TEMPLATE_PIN. A gen15 signer is needed (new tool + workflow + template secret), not a new key.
5. **Blocker found: the live verify_attachment cannot recognise a gen15-only boot.** arda_bpf_authority.py in gen12-link-r1 and in
   /usr/lib/arda/src (both 466c3835…) accepts only an LSM program whose map set is exactly the 8 gen12 pins. The gen15 bprm program
   references 14 maps (readelf -r of arda_physical_lsm.foedus-gen15.o: the 9 ARDA maps + concordia_dig_work, foedus_projection_map,
   foedus_enrolment_map, foedus_task_identity_map, foedus_deny_stats). With a gen15 deployment alone, coordinated_loader l.122-123
   would refuse (native_attachment_identity_not_verified), and ring0-verify, postboot/r13_observer and os-grade (src tree) would fail.
   The fix already exists: the gen15 overlay (gen15/release-overlay, c3bad77a; = 466c3835 + arda_bpf_authority.gen15.patch, checked by
   reverse-patching) accepts gen15 **and** still the gen12/14 program. It must be in the ring0 runtime tree and in src.
6. **Gen15 loader boot mode matches the coordinated_loader protocol** (foedus_gen15_loader.c l.209-240: same argv, refuses existing
   pins, prints "waiting for attachment gate <ready>" and "attached <obj>"). It attaches two links (bprm + file_open audit);
   coordinated_loader pins only the bprm link as authority_link, so the file_open audit link lives as long as the loader process.
   **Boot mode of foedus_gen15_loader has never run at boot on this machine** (tonight's activation used cutover mode, stacked).
7. The K+ draft gen15-boot-deployment-fields.DRAFT.json listed the **base** campaign-d tree (557 files) instead of the gen12-link-r1
   tree that ring0 actually runs (coordinated_loader differs: 2df8d663 vs bd78a765) and no gen15 authority in the runtime. It is
   superseded by gen15/deployment/out/gen15-boot-template.json.
8. R13: the enrollment (583dda73…) binds only node, AK and PCRs, not the deployment sha, and r13_policy_sha256 (073b99a8…) is carried
   unchanged. No wrangler change is needed.

## B. Design

* New root-only tree **/usr/lib/arda/releases/gen15-boot-r1/arda_os** = byte copy of the 564 signed gen12-link-r1 files, except
  backend/services/arda_bpf_authority.py = the gen15 overlay (copied from the root-owned gen15-foedus-r1 copy). Built only from the
  signed payload by g15_boot_tree.py (hash-checked, temp dir + rename, exact-set reuse). gen12-link-r1 is not touched, so the r12c
  envelope remains a valid rollback.
* New drop-in arda-ring0.service.d/**99z-gen15-boot.conf** sets WorkingDirectory to that tree (sorts after 99-gen12-coordinated.conf).
* /usr/lib/arda/src/arda_os/backend/services/arda_bpf_authority.py → the overlay (it is not a signed artifact of r12c or gen15).
* Gen15 template (gen15/deployment/out/gen15-boot-template.json, canonical sha
  **53bf17d5ae5029c4f28396065cee2195c3ad5265bb6ace1cb0532f9dd3bc5950**, 573 artifacts, zlib+b64 33 612 bytes ≤ 48 000) = r12c template
  a7f2b415 with only artifacts, generation (15), manifest_id/manifest_digest (measured-8cd67a5b…/sha256:9db1fea5…), loader_path and
  bpf_object_path (gen15-foedus-r1) changed. Same kernel/initrd/policy bundle/projection plan/R13 pins/machine/scope/capacities.
* Signer: tools/gen15_release_authority.py (pq-witnesses) = gen12 tool with generation 15, GEN15 manifest/digest/loader/object
  pins, 573 artifacts, TEMPLATE_PIN 53bf17d5…, receipt schema arda.gen15.detached-boot-signature.v1, sign/encode-template/assemble only
  (no enroll). Same key secret ARDA_GEN12_RELEASE_ED25519_PKCS8_B64 and pin var (so the profile key pin stays 49a41a66…), new template
  secret ARDA_GEN15_RELEASE_TEMPLATE_ZLIB_B64, workflow .github/workflows/arda-release-gen15-boot.yml (same environment gate and
  concurrency group as gen12).

## C. PCR impact: none forecast

PCR 0/1/4/7/8/9: no firmware, bootloader, kernel, initrd or cmdline change (same Valinor TPM log-budget test entry, kernel/initrd
hashes carried in the payload). PCR 11: phase4 extends H(H(0^32‖row.manifest_digest)‖H(policy_generation)) for the max-generation
active row. After a gen15 boot, activate_boot_manifest re-activates the gen15 row (it is already the max), so the forecast stays
**dce0368a731a95b811bca89db48318a0557098cd756f31068dd77d54f908a7f3** and no re-baseline or R13 change is needed. Not verifiable until
the boot; step 9 checks it.

## D. Steps

| # | Tag | Step |
|---|-----|------|
| 1 | [offline] | Rebuild and test: see D1. |
| 2 | [go: provider] | Push a pq-witnesses branch with the gen15 signer + workflow and open a PR; **Byron merges**. |
| 3 | [go: provider] | Set the template secret, approved commit (= merge commit) and ARDA_RELEASE_ENABLED=true. |
| 4 | [go: signing] | Dispatch arda-release-gen15-boot.yml, Byron approves the environment gate; then [go: provider] ARDA_RELEASE_ENABLED=false. |
| 5 | [offline] | Download the receipt, assemble and verify the envelope; note the payload sha. |
| 6 | [Byron root] | g15-71 --verify-only (stages envelope, builds tree, full verify). Touches no existing file. |
| 7 | [Byron root] | g15-71 install, **right before the reboot**. |
| 8 | [Byron root] | Reboot, pick "Valinor TPM log-budget test" by hand (no grub-reboot). |
| 9 | [offline] + [Byron root] | Post-boot checks. |

### D1 [offline]
    cd ~/arda-foedus-gen14-work/gen15/deployment
    cp /var/lib/arda/projection/arda_measured_generation.sqlite3 /tmp/g15deploy/ledger-copy.sqlite3
    python3 make_gen15_boot_template.py --r12c-template ~/arda-gen15-prep/out/pcr11-rebaseline-gen15-20261214T214604/r12c-boot-template.json \
      --ledger /tmp/g15deploy/ledger-copy.sqlite3 --out out
    # expect: GEN15_BOOT_TEMPLATE 53bf17d5ae5029c4… artifacts 573 zlib_b64 33612 ledger active
    cd ~/arda-foedus-gen14-work && python3 -m unittest discover -s gen15/deployment/tests -v          # 14 OK
    cd gen15/deployment/pq-witnesses && python3 -m unittest -v tests.test_gen15_release_authority     # 9 OK
If the ledger check fails (the gen15 row is no longer staged/active/deactivated, or its digest changed) stop: the template is wrong.

### D2 [go: provider] PR (Byron merges)
    cd ~/arda-gen14-work && git -C arda-pq-witnesses fetch origin
    git -C arda-pq-witnesses worktree add -b gen15/boot-release-authority ../gen15-boot-release origin/main
    S=~/arda-foedus-gen14-work/gen15/deployment/pq-witnesses; W=~/arda-gen14-work/gen15-boot-release
    cp $S/tools/gen15_release_authority.py $W/tools/; cp $S/tests/test_gen15_release_authority.py $W/tests/
    cp $S/.github/workflows/arda-release-gen15-boot.yml $W/.github/workflows/
    cd $W && python3 -m unittest tests.test_gen15_release_authority tests.test_gen12_release_authority
    git add tools/gen15_release_authority.py tests/test_gen15_release_authority.py .github/workflows/arda-release-gen15-boot.yml
    git commit -m "gen15 boot deployment signer (gen12 release key, template 53bf17d5)" && git push -u origin gen15/boot-release-authority
    gh pr create --base main --head gen15/boot-release-authority --title "Gen15 boot deployment signer" --body "Template 53bf17d5…; see arda-foedus-gen14-work gen15/RUNBOOK-GEN15-DEPLOYMENT.md"
Rollback: close the PR / delete the branch (with Byron's confirmation).

### D3 [go: provider]
    cd ~/arda-gen14-work/gen15-boot-release
    python3 tools/gen15_release_authority.py encode-template --request ~/arda-foedus-gen14-work/gen15/deployment/out/gen15-request.json \
      | gh secret set ARDA_GEN15_RELEASE_TEMPLATE_ZLIB_B64 --env arda-release-authority --repo Byron2306/arda-pq-witnesses
    gh variable set ARDA_RELEASE_APPROVED_COMMIT --env arda-release-authority --body <MERGE_SHA_ON_MAIN>
    gh variable set ARDA_RELEASE_ENABLED --env arda-release-authority --body true
Existing values kept: ARDA_GEN12_RELEASE_PUBLIC_PEM_SHA256 49a41a66…, ARDA_GEN12_RELEASE_VALID_HOURS 720.
Rollback: gh variable set ARDA_RELEASE_ENABLED --env arda-release-authority --body false (the template secret is inert alone).

### D4 [go: signing]
    gh workflow run arda-release-gen15-boot.yml --repo Byron2306/arda-pq-witnesses --ref main
    # Byron: run page -> Review deployments -> arda-release-authority -> Approve and deploy
    # log: GEN15_BOOT_SIGNATURE=ISSUED PRODUCTION_ADMISSION_AUTHORIZED=false
    gh variable set ARDA_RELEASE_ENABLED --env arda-release-authority --body false      # [go: provider], right after
No CF leaf, no Rekor entry, no permit/checkpoint/admission. One Ed25519 signature with the gen12 release key.

### D5 [offline]
    O=~/arda-foedus-gen14-work/gen15/deployment/out; cd ~/arda-gen14-work/gen15-boot-release
    gh run download <RUN_ID> --repo Byron2306/arda-pq-witnesses -n arda-gen15-boot-signature -D $O/receipt
    python3 tools/gen15_release_authority.py assemble --request $O/gen15-request.json --receipt $O/receipt/gen15-boot.detached.json \
      --public-key ~/arda-gen13-prep/out/release-public.pem --public-key-sha256 49a41a66b8c45e9d52fca4f65095a0fa7048ae3916c600cff65d6caaf68f60fb \
      --output $O/gen15-deployment.signed.json
    # expect: GEN15_BOOT_ENVELOPE=VERIFIED PRODUCTION_ADMISSION_AUTHORIZED=false
    python3 -c 'import json,hashlib,sys;p=json.load(open(sys.argv[1]))["payload"];print(hashlib.sha256(json.dumps(p,sort_keys=True,separators=(",",":")).encode()).hexdigest(),p["generation"],p["expires_at"])' $O/gen15-deployment.signed.json
    # -> <G15SHA> 15 <expiry ≤ 30 days>

### D6 [Byron root] verify-only (no existing file touched)
    D=/home/byron/arda-foedus-gen14-work/gen15/deployment; O=$D/out
    sudo bash $D/g15-71-install-gen15-boot.sh $O/gen15-deployment.signed.json <G15SHA> --verify-only
Expect, in order: "current profile envelope … gen12-r13-073b99a8-b8346235bac9a2a9/…"; "OK signature <G15SHA> gen 15";
"OK tree BUILT 564 files /usr/lib/arda/releases/gen15-boot-r1"; "OK candidate deployment … gen 15 ledger-row-state active expires … sha <G15SHA>";
"VERIFY-ONLY: …". **If it prints "UNLISTED files in gen12-link-r1" and refuses, stop and send me the list**: gen12-link-r1 is
root-only, so I could not check whether it holds files outside the 564 signed ones; a needed unlisted module would break ring0.
Rollback: sudo rm -rf /var/lib/arda/deployment-staging/gen15-r13-073b99a8-<did16> /usr/lib/arda/releases/gen15-boot-r1

### D7 [Byron root] install (immediately before D8)
    sudo bash $D/g15-71-install-gen15-boot.sh $O/gen15-deployment.signed.json <G15SHA>
Expect: "reusing identical staged envelope"; "OK tree REUSED 564"; "OK candidate …"; "OK src authority accepts gen15 + gen14";
"deployment_envelope: …gen12-r13-073b99a8-… -> …gen15-r13-073b99a8-…"; "OK /etc/arda/production-profile.json deployment … gen 15";
"installed …"; "rollback: sudo bash … --rollback <STAMP>". Keep the STAMP. Any failure restores profile + src authority and removes the
drop-in by itself. Nothing is reloaded or restarted. Between D7 and the reboot the R13 observer will refuse
(observer_loaded_artifact_deployment_binding: this boot's journal has the gen12 loader, the profile now names the gen15 one) and
os-grade/R13 may go red. That is expected and why D7 goes right before D8.
Rollback (before or after the reboot): sudo bash $D/g15-71-install-gen15-boot.sh --rollback <STAMP>, then reboot into the same entry.

### D8 [Byron root]
Reboot, pick "Valinor TPM log-budget test" manually in the first GRUB menu. No grub-reboot.

### D9 checks (~3 min after login)
    cat /run/arda/ring0-restore.json         # [offline] generation 15, manifest_id measured-8cd67a5b…, deployment_sha256 <G15SHA>, ok true
    cat /run/arda/ring0-ready.authority.json # [offline] verified true, map_ids include the 5 gen15 pins, program_generation "gen15"
    systemctl is-active arda-ring0 arda-ring0-verify          # active active
    sudo tpm2_pcrread sha256:0,1,4,7,8,9,11                   # 8=6290ED37…, 9=D222C07A…, 11=DCE0368A… (unchanged)
    sudo journalctl -b -u arda-ring0 -n 40 --no-pager         # no REFUSE
    sudo cat /var/lib/arda/os-grade/current.json | jq '{status, failures}'   # PASS, []
If ring0 shows {"status":"REFUSE",…,"interlock":"KEEP_CLOSED"}: the box boots without the ARDA LSM. Run the --rollback from D7 and
reboot into the same entry. If you cannot log in at all, boot once with arda.recovery=1 added at the GRUB prompt (skips ring0; that
boot's PCR 8 will differ and attestation will be red), run --rollback, reboot normally.

### D10 Post-boot checks for arda-ring0-verify (added after the 14 Dec 2026 gen15 boot)
On the first gen15 boot (23:36 SAST) arda-ring0-verify failed: its drop-in 99-gen12-coordinated.conf runs the verifier from
gen12-link-r1, whose authority only accepts the 8-map gen12 program. arda-valinor-postboot requires arda-ring0-verify, so it did
not run and PCR 11 stayed zero. Byron fixed it by hand at 23:42 SAST by writing
/etc/systemd/system/arda-ring0-verify.service.d/99z-gen15-boot.conf with exactly:
    [Service]
    WorkingDirectory=/usr/lib/arda/releases/gen15-boot-r1/arda_os
After that, verify was active, postboot exited 0, PCR 11 was DCE0368A… and os-grade was PASS. g15-71 now writes this drop-in
itself (idempotently), snapshots the verify drop-in dir, and --rollback removes it.

After the boot (~3 min after login), together with D9:
    systemctl is-active arda-ring0-verify                     # active
    sudo cat /sys/class/tpm/tpm0/pcr-sha256/11                # DCE0368A731A95B811BCA89DB48318A0557098CD756F31068DD77D54F908A7F3
    sudo cat /var/lib/arda/os-grade/current.json | jq '{status, failures}'   # PASS, []
If arda-ring0-verify failed after a gen15 install, check that the verify drop-in above exists
(systemctl cat arda-ring0-verify). If it is missing, write the two lines above as root (g15-71 install refuses to re-run while
the ring0 drop-in exists), then: sudo systemctl daemon-reload && sudo systemctl restart arda-ring0-verify &&
sudo systemctl start arda-valinor-postboot.service. Never restart arda-ring0 itself.

### D11 Results of the 14 Dec 2026 gen15 boot
Recorded in gen15/evidence/POSTBOOT-RESULTS-20261214.md, with sanitized evidence copies in gen15/evidence/postboot-20261214/.
Install stamp 20261214T233037, boot e2553048, gen15 scoped_strict with 137 measured execs. arda-ring0-verify failed until the
hand-written verify drop-in (D10). After that: postboot exit 0, PCR 11 DCE0368A…, os-grade PASS, active_generation 15.

## E. Renewal
The envelope lives at most 30 days (720 h). Expired = ring0 refuses at boot (deployment_profile_expired_or_future), exactly like the gen12
envelope (r12c expires 13 Jan 2027 22:44 SAST). Renew with D3 (approved commit + enable), D4, D5, D7 before expiry.

## F. Risks and open questions
* foedus_gen15_loader boot mode is unexercised on this machine; the only proof is source reading and the offline tests.
* gen12-link-r1 may contain unlisted files (D6 detects them; not checkable without root).
* The measured gen15 manifest lists 7 python files at gen12-link-r1 paths; ring0 will run byte-identical copies from gen15-boot-r1. I
  found no check that ties executed python paths to manifest paths, but I could not prove there is none in root-only code.
* The src authority change (D7) alters code that live timers (ring0-verify, postboot, os-grade) load on their next run. Tests show it
  accepts the current gen12 program; its evidence gains one key (program_generation). Nothing in src reads authority.json.
* One key now signs both gen12 and gen15 envelopes. A still-valid r12c envelope can be re-pointed by root (the rollback path).
* The ring0 drop-in is not a signed artifact (same as today's 99-gen12-coordinated.conf).
* Attestation honesty gap (gen16): os-grade active_generation, software_state_binding and PCR 11 follow the max active ledger row, not
  active_generation_map. After a gen12 boot they still report 15. Gen16 should bind them to the restore receipt / map, and
  activate_boot_manifest should supersede across cgroup_ids (two active rows today).
