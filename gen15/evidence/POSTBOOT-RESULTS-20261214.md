# GEN15 boot deployment: post-boot results (14 Dec 2026)

Result: **gen15 is enforcing from boot, and os-grade is PASS** (hardware-rooted OS-grade, active generation 15).
One post-boot unit, `arda-ring0-verify`, failed at boot because it still ran from the gen12 tree. It was fixed by hand at
23:42 SAST, and the fix has since been folded into g15-71 (commit d463bb0).

All times are SAST (UTC+2) unless marked Z. Evidence copies are in `postboot-20261214/`. They come from Byron's captured
logs in `~/gen15-install-20261214T233037/` and `~/gen15-verifyfix-20261214T234148/`, plus the world-readable
`/run/arda/*.json` of this boot. `/var/lib/arda` and the journal are root-only, so os-grade was taken from the
terminal capture in `run.log`. The copies contain only boot IDs, hashes, PCR values, unit states and check results.

| Evidence file | Source |
|---|---|
| `g15-71-install.log` | `~/gen15-install-20261214T233037/install.log` (verbatim) |
| `pcrs-at-install-2330.txt` | `~/gen15-install-20261214T233037/pcrs-before.txt` (verbatim, read at install time before the reboot) |
| `ring0-restore.json` | `/run/arda/ring0-restore.json`, boot e2553048 (verbatim) |
| `ring0-ready.authority.json` | `/run/arda/ring0-ready.authority.json`, boot e2553048 (verbatim) |
| `ring0-verify-failed.json` | `~/gen15-verifyfix-20261214T234148/verify-failed-full.log`, the three failed runs, journal prefix stripped |
| `ring0-verify-gen15-precheck.json` | `~/gen15-verifyfix-20261214T234148/verify-gen15-dryrun.json` (verbatim) |
| `pcr11.txt` | `pcr11-before.txt` and `pcr11-after.txt` from the verify-fix folder |
| `os-grade-current.json` | os-grade `current.json` as printed by Byron at ~23:44 SAST (from `run.log`), re-indented |

Note: `ring0-restore.json` and `ring0-ready.authority.json` in the install folder are copies from the earlier boot
f0de4eb7 (gen12, 22:34 SAST). They are **not** evidence for this boot and are not included.

## 1. Install

- 2026-12-14 23:30 SAST, `g15-71-install-gen15-boot.sh`, rollback stamp **20261214T233037**.
- Signed envelope sha256 `22403d6a4dd3e812672dda4f4d4f132d9548bcdad2825e79ce87da3a68b4264a`,
  deployment `da51fbba0aa578ab9e1d1545a4e9469b`, ledger row active, **expires 2027-01-13 23:26 SAST**.
- Signing: GitHub Actions run 49396635942, `GEN15_BOOT_SIGNATURE=ISSUED`; arda-pq-witnesses PR #39 merged as `c0d1ce15`.
- Install log: "reusing identical staged envelope", "OK signature 22403d6a… gen 15", "OK tree REUSED 564 files
  /usr/lib/arda/releases/gen15-boot-r1", "OK src authority accepts gen15 + gen14", profile switched
  gen12-r13-… -> gen15-r13-073b99a8-da51fbba0aa578ab, "installed (effective at next boot; nothing reloaded or restarted)".
- The live src authority `/usr/lib/arda/src/arda_os/backend/services/arda_bpf_authority.py` is now the gen15 overlay
  `c3bad77aaac3ec3cef9279b82dea6c791d025c7a1e5e4b8c8cf9ce36794549d9`. Its pre-install backup
  `….bak-g15deploy-20261214T233037` is the gen12 authority `466c3835…`.
- Rollback: `sudo bash gen15/deployment/g15-71-install-gen15-boot.sh --rollback 20261214T233037`, then reboot into the
  same GRUB entry.

## 2. Boot

- Boot ID `e2553048-5ea6-4429-8ece-65e7460f7c48`, kernel `6.12.111-valinor`, GRUB entry "Valinor TPM log-budget test"
  (picked manually).
- `ring0-restore.json` (written 23:34:22): generation 15, active_generation 15, `scoped_strict`, 137 measured execs
  (verity_identity_count 137), manifest `measured-8cd67a5bd32a47cc9cfe98f2e705c399`, policy `ARDA-POLICY-V1@1.1.0`,
  deployment_sha256 `22403d6a…`, scope cgroup kernel id 3260, ok true.
- `ring0-ready.authority.json`: program_generation "gen15", program 32 (tag 99e8357d76c201ef), link 3, **14 maps**
  (the 9 ARDA maps plus concordia_dig_work and the 4 FOEDUS maps), verified true.

## 3. Issue: arda-ring0-verify failed, and the fix

- `arda-ring0-verify` failed (exit 1) three times on this boot: 23:34:28, 23:36:42 and 23:41:46.
- Cause: its drop-in `99-gen12-coordinated.conf` runs the verifier from
  `/usr/lib/arda/releases/campaign-d-6e3159ece165402e-gen12-link-r1/arda_os`. That verifier reported
  `attachment.reason = "no_matching_live_arda_attachment"` (link_id and program_id null). It only recognises the gen12
  program, and listed the 9 ARDA maps. The restored-state part of the same output was fine: active_generation 15, all six
  restored-state checks true. `arda-valinor-postboot` depends on verify, so it did not run, and PCR 11 stayed zero.
- Fix at 23:42 SAST, by Byron as root:
  1. The first attempt (23:41) did not run the precheck, because the `cd` into the root-only gen15 tree ran as byron.
     Nothing was written.
  2. The precheck was rerun with the `cd` inside `sudo bash -c`. The gen15 tree's verifier
     (`verify_ring0_attachment --require-restored-state`) returned ok true: program_generation "gen15", 14 maps,
     verified, restored_state ok (`ring0-verify-gen15-precheck.json`).
  3. `/etc/systemd/system/arda-ring0-verify.service.d/99z-gen15-boot.conf` was written with
     `WorkingDirectory=/usr/lib/arda/releases/gen15-boot-r1/arda_os`, followed by daemon-reload and a restart of
     `arda-ring0-verify`, which came back **active**.
  4. `arda-valinor-postboot.service` was started and **exited 0/SUCCESS** at 23:42:47.
- Rollback of the hand fix: `sudo rm /etc/systemd/system/arda-ring0-verify.service.d/99z-gen15-boot.conf && sudo systemctl daemon-reload`.
- This drop-in is now written by g15-71 itself, with a snapshot and removal on rollback (commit d463bb0).

## 4. PCRs

- PCR 11 before the fix (23:41): `0000…0000`. After the fix and postboot (23:43):
  `DCE0368A731A95B811BCA89DB48318A0557098CD756F31068DD77D54F908A7F3`, which is the expected gen15 value. Match.
- PCRs 8 = `6290ED37…` and 9 = `D222C07A…` match the baseline (checked after boot). The approved set is 0, 1, 4, 7, 8, 9, 11.
- `pcrs-at-install-2330.txt` shows the same approved-set values, read at install time before the reboot.

## 5. os-grade

`current.json`, evaluated_at 2026-12-14T21:42:47Z (23:42:47 SAST), boot e2553048:

- **status PASS**, active_generation 15, active_manifest_id `measured-8cd67a5bd32a47cc9cfe98f2e705c399`, failures `[]`.
- Hardware checks, all 12 true: efi_lockdown, manufacturer_rooted_tpm, remote_verifier_signed_fresh, required_pcrs_present,
  secure_boot_enabled, setup_mode_disabled, signed_verdict_green, signed_verdict_present, software_os_grade,
  software_state_bound, tpm_quote_verified, valinor_kernel.
- Software checks, all 7 true: active_measured_identity, authoritative_maps_present, bpf_authoritative,
  constitutional_redlines_present, fsverity_strict, live_scoped_strict, policy_projection_non_empty.
- verifier_signature_verified true, verdict_age_seconds 0.27, verdict sha256
  `de65f70da04d5eed66280e4867ad0fa9e60ddc6172b56f678ecf84a024420a4f`, verifier key id `arda-lenovo-r13-20261015`,
  pinned key sha256 `f962e15b9bb71b1d578d3828bbd9185c8434912c95897b8bd45857db5e5312f0`.
- Later check (15 Dec ~01:57 SAST, same boot): `arda-ring0` and `arda-ring0-verify` active, system state "running".

## 6. Known items and follow-ups

- **Extra reboot:** the machine rebooted twice, at about 23:33 and 23:34. The cause is unexplained, and no package
  updates were installed that day. Enforcement and all measurements are correct, so it is treated as harmless for now.
- **Reported generation source:** os-grade, the verdict and PCR 11 take active_generation from the highest active
  fsverity_strict ledger row, not from `active_generation_map`. Gen16 should bind them to the enforced map or the
  restore receipt.
- **Deployment tests:** two tests in `gen15/deployment/tests/test_gen15_deployment.py` assumed the live src authority
  was still the pre-install gen12 one (`466c3835`). They now handle both states (see the commit): the gen12 authority
  is rebuilt from the pinned gen15 release authority by reversing the overlay patch and must hash to `466c3835`. The
  live src authority must be exactly the gen12 authority or exactly the gen15 overlay `c3bad77a`. The behavioural checks
  are unchanged or stricter: the gen12 authority must reject a gen15-only boot, and whatever is live must still
  recognise the gen12 program.
- **Shared signing key:** one key signs both the gen12 and gen15 envelopes.
- **Renewal:** the envelope expires 2027-01-13 23:26 SAST. Re-sign before then, or ring0 refuses at boot.
- **Reboot persistence of the verify fix:** not yet proven across a reboot with g15-71's drop-in. A test restart into
  "Valinor TPM log-budget test" should bring verify up active, PCR 11 to DCE0368A… and os-grade to PASS with nothing done
  by hand.

