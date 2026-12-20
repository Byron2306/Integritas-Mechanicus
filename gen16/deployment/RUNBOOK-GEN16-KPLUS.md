# RUNBOOK K+ gen16 — Phase 4: PCR 11 re-baseline + gen16-boot-r1 boot deployment

Package: /home/byron/arda-gen16-prep/out/pcr11-rebaseline-gen16-20261220T031336 (built 20 Dec 2026 03:13 SAST on the gen16
activation boot 50e1b035 by gen16/admission/g16-04b-pcr11-rebaseline-gen16-forecast.py).
Status: PREPARED OFFLINE. Nothing signed, dispatched, deployed, installed or rebooted. No provider touched. 0 spend so far.

## Why the boot template pins the NEW R13 policy
Gen16 activated 03:03 SAST. phase4 then re-extended PCR 11 on the same boot: live = 3b8ac2f2… (os-grade: ok false,
local_evidence_pcr_mismatch). The next boot gives the fresh chain PCR11' = H(H(0^32||bb449535…))||H(pg) =
**7c4919b6e8951898640fd7ec46fb2726fbeed3d0ef0b341a4cb8603fe3f15863**. The approved set with PCR 11 = 7c4919b6 hashes to a new
R13 NodePolicy **85c6378cebc23241dab51a6ab204b086435d5444e542ca5b27b7b911c361f914** (old 073b99a8…).
r13_observer requires NodePolicy(approved_pcrs file).sha256 == the live boot deployment's r13_policy_sha256, and the gen15
precedent (K+ r12c) re-signed the boot deployment with the new policy. So the gen16 boot template must pin 85c6378c, not
073b99a8. The earlier draft gen16-boot-template.json 1b271e36… pinned 073b99a8 and is superseded (kept as
~/arda-gen16-prep/out/gen16-boot-template.json.pre-pcr11-1b271e36).

Forecast validity: holds only while the max-generation active ledger row is measured-6524e9b6 (gen16). If any row is
activated/deactivated before the reboot, rebuild the package and re-pin the signer.

## Expected hashes
| Item | Old | New |
|---|---|---|
| PCR 11 | dce0368a… (prior) / 3b8ac2f2… (live now) | 7c4919b6e8951898640fd7ec46fb2726fbeed3d0ef0b341a4cb8603fe3f15863 |
| approved-pcrs.json | 420aa9d1716078125103f50834bd35bc36603a1e59168fb4f020c4b98501ef5c | 9b779c62393de838b483f87ed934b2f045aaf91975e3eb0f79da699385ef8ade |
| R13 NodePolicy | 073b99a8c8752bafb09985303efa87c4142a4df3124b77525334ce5f3d19f390 | 85c6378cebc23241dab51a6ab204b086435d5444e542ca5b27b7b911c361f914 |
| R13 enrollment | 583dda73fc76728ca6fbe7198fa303355ede6b97d9fab9553347a25127a40726 | 8325bd6dd20d712c25741b378128b6169a7a60d841382460c5ff3b6249afe674 |
| gen16 boot template | 1b271e36… (policy 073b99a8) | 2213da404bbd5bafc30a3dd6996d8757646063b7c1cf92ae608625998b6d69ec (policy 85c6378c) |
| gen16-boot-request.json (encode-template/assemble input) | — | a2d76814331e9bfa5cb1ee93c1524a982aa8623923c9f24af7fb7bf31c879478 |

Acer: /etc/arda/gen16-verifier/pcr-policy.json (21236507…) only selects PCRs and holds no values, so it is unchanged. The Acer
update is its pinned baseline PCR 11 (acer/approved-pcr-baseline.FORECAST.json), via g16-06.

## Steps after Byron merges the boot-signer PR (arda-pq-witnesses PR #42)
P=/home/byron/arda-gen16-prep/out/pcr11-rebaseline-gen16-20261220T031336
| # | Who | Action | Expect |
|---|---|---|---|
| 1 | [go: provider] | W=~/arda-gen14-work/gen16-boot-release-authority; git -C $W fetch origin; cd $W; git checkout -q --detach origin/main; python3 tools/gen16_release_authority.py encode-template --request $P/gen16-boot-request.json \| gh secret set ARDA_GEN16_RELEASE_TEMPLATE_ZLIB_B64 --env arda-release-authority --repo Byron2306/arda-pq-witnesses ; gh variable set ARDA_RELEASE_APPROVED_COMMIT --env arda-release-authority --body <merge sha on main> ; gh variable set ARDA_RELEASE_ENABLED --env arda-release-authority --body true | encoded size 33684; decode sha 2213da40 |
| 2 | [go: signing] | gh workflow run arda-release-gen16-boot.yml --repo Byron2306/arda-pq-witnesses --ref main ; Byron approves environment arda-release-authority ; then [go: provider] gh variable set ARDA_RELEASE_ENABLED --env arda-release-authority --body false | GEN16_BOOT_SIGNATURE=ISSUED. One Ed25519 signature by the gen12 release key; no CF leaf, no Rekor |
| 3 | offline | gh run download <RUN_ID> -R Byron2306/arda-pq-witnesses -n arda-gen16-boot-signature -D $P/receipt ; python3 tools/gen16_release_authority.py assemble --request $P/gen16-boot-request.json --receipt $P/receipt/gen16-boot.detached.json --public-key <release-public.pem copy> --public-key-sha256 49a41a66b8c45e9d52fca4f65095a0fa7048ae3916c600cff65d6caaf68f60fb --output ~/arda-gen16-prep/out/gen16-deployment.signed.json ; check payload r13_policy_sha256 == 85c6378c, generation 16 | GEN16_BOOT_ENVELOPE=VERIFIED |
| 4 | [go: provider] | R13 verifier worker enrollment: set R13_ENROLLMENT on arda-r13-verifier from $P/r13-enrollment.json (8325bd6d…). Without it, R13 challenges after the reboot carry policy 073b99a8 and the quote under 85c6378c fails. Rollback: $P/r13-enrollment.OLD.json | next challenge policy_sha256 85c6378c |
| 5 | [Byron root] Lenovo | D=/home/byron/arda-foedus-gen14-work/gen16/deployment ; sudo bash $D/g16-71-install-gen16-boot.sh --verify-only ~/arda-gen16-prep/out/gen16-deployment.signed.json ; --dry-run ; --apply (right before the reboot) | envelope gen 16, ledger active |
| 6 | [Byron root] Lenovo | sudo python3 $P/g16-05-kplus-install-pcr-baselines.py observer --pkg $P (dry run), then --apply | diff PCRs ['11'] or OBSERVER SKIPPED; OBSERVER_DONE |
| 7 | [Byron root] Lenovo | sudo reboot ; pick **"Valinor TPM log-budget test"** by hand in GRUB. NEVER grub-reboot (changes PCR 8) | new boot_id |
| 8 | verify | cat /run/arda/ring0-restore.json (generation 16, ok true, scoped_strict); cat /sys/class/tpm/tpm0/pcr-sha256/11 = 7C4919B6… after the first phase4 tick; binding state pcr_after 7c4919b6 on the new boot | all match; if PCR 11 differs, stop before step 9 |
| 9 | [Byron root] Lenovo | sudo python3 $P/g16-05-kplus-install-pcr-baselines.py baseline --pkg $P (dry run), then --apply | BASELINE_DONE |
| 10 | [Byron root] Acer | copy $P (with acer/) to the Acer; sudo bash g16-06-acer-pcr11-rebaseline.sh --verify-only --pkg <dir> ; --dry-run ; --apply ; --post-check | VERIFY_OK, ACER_BASELINE_DONE, POST_CHECK PASS |
| 11 | [Byron root] | sudo arda-grade (full detailed report incl. remote verifier votes and hardware readings) | ok true, failures [], pcr_selection sha256:0,1,4,7,8,9,11 |

Rollback: g16-71 --rollback <STAMP>; g16-05 observer|baseline --rollback <STAMP>; g16-06 --rollback <STAMP>; each stamp file
names the exact restore command.
