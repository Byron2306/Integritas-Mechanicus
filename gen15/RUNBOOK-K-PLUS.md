# RUNBOOK K+ — gen15 PCR 11 re-baseline (post-X), forecast PCR11' = dce0368a…

Package: /home/byron/arda-gen15-prep/out/pcr11-rebaseline-gen15-20261214T214604  (built 14 Dec 2026 21:46 SAST on X boot 56ce4a7c by gen15/admission/g15-04-pcr11-rebaseline-gen15-forecast.py)
Status: PREPARED OFFLINE. Nothing signed, deployed, installed or pushed.

Tags: [offline-done] done by Grok Bot, no root · [Byron root] sudo on the Lenovo · [needs go: signing] · [needs go: provider change]

## Why
Gen15 activated 21:33 SAST. At 21:34 phase4_live_attestation saw the active row change (binding-state manifest != active
row) and extended PCR 11 again on the same boot: live = H(H(bc686839||md15)||H(pg)) = 57c99f0a… — never reproducible.
os-grade REFUSEs (local_evidence_pcr_mismatch, baseline expects bc686839). After the next boot phase4 extends once from
zero with the gen15 row: PCR11' = H(H(0^32||9db1fea5…)||H("ARDA-POLICY-V1@1.1.0")) = **dce0368a731a95b811bca89db48318a0557098cd756f31068dd77d54f908a7f3**.

**Forecast validity:** holds only while the max-generation *active* row in /var/lib/arda/projection/arda_measured_generation.sqlite3
is measured-8cd67a5b (gen15, 9db1fea5…). Checked at build: exactly one active row at generation ≥15; the gen12 boot manifest
67a5074e has a different cgroup_id, so the boot restore's activate_boot_manifest (supersedes only same-cgroup active rows)
will NOT deactivate the gen15 row. If anything activates/deactivates a row before the reboot (another activation, g15-10
row cleanup, activating the staged gen15 row d17df871), the forecast is void: re-run g15-04.

## Expected hashes
| Item | Old | New |
|---|---|---|
| PCR 11 | bc686839… | dce0368a731a95b811bca89db48318a0557098cd756f31068dd77d54f908a7f3 |
| approved-pcrs.json sha256 | 143d881812812b15c3ad39d0c067c2eeebcf6a7f65961cdf307407ca96b040b8 | 420aa9d1716078125103f50834bd35bc36603a1e59168fb4f020c4b98501ef5c |
| R13 NodePolicy (arda.r13.pcr_policy.v2, AK 56080ee4…) | a032e84c… | 073b99a8c8752bafb09985303efa87c4142a4df3124b77525334ce5f3d19f390 |
| R13_ENROLLMENT canonical sha256 | 3a53c7de… | 583dda73fc76728ca6fbe7198fa303355ede6b97d9fab9553347a25127a40726 |
| gen12 TEMPLATE_PIN | 1b21d24b… (main 67eb38f) | a7f2b415a4a23e94ab05e82820548d29e25704ce0a2a417d11898b41d2c2cf93 |
| r12c-request.json sha256 | (r12b) | 12f6653ec8f0fd8c331fa2d7aaec6160f2688c8ca821ca05d75568203d81e627 |
| gen15 boot deployment fields DRAFT (canonical) | — | fb853db2afed59c385870feb1c4833703c9d6da9134e4d390453c0046af7b208 (no signer exists; see §Gen15 boot deployment) |
| pcr-baseline.FORECAST.json | — | 2f2565dc… (informational; g15-05 patches the live file post-reboot) |

## Important: what the next boot restores
production-profile.json still points to the gen12 boot deployment 0bd6731a (b0d4ba5c…, generation 12, manifest 67a5074e,
expires ~13 Jan 2027). coordinated_loader + restore_ring0_boot_state restore **that deployment**, so after the reboot
active_generation_map[3260] = **12**, not 15 (exactly as gen14 never persisted past a reboot). The gen15 row stays "active"
in the ledger, which is why PCR 11 moves to dce0368a. The gen15 links 4/5 (progs 113/114) were attached by hand and also
vanish on reboot. Gen15 *enforcement* persisting across reboots needs a signed **gen15 boot deployment** (the request's
deployment 9af818f5…, generation 15, foedus_gen15_loader, gen15-foedus-r1 object) installed in the profile.
tools/gen12_release_authority.py hard-pins GEN12_MANIFEST_ID, so no current tool can sign it: that is new reviewed work
(decision for Byron). This runbook therefore takes the minimal path: re-sign the gen12 deployment with r13 policy 073b99a8
(r12c), like r12b. (Source for this: the reviewed-runtime copies in ~/arda-gen15-work/arda-pq-witnesses/reviewed-runtime;
the installed campaign-d-…-gen12-link-r1 release is root-only, so confirm with root before relying on it.)

## Steps
Shell vars used below (run on the Lenovo as byron / under sudo env):
```
G=~/arda-foedus-gen14-work/gen15/admission
P=~/arda-gen15-prep/out/pcr11-rebaseline-gen15-20261214T214604
```
G and P are expanded by your shell before sudo runs, so they are absolute /home/byron/... paths.

| # | Tag | Action / command | Expect | Rollback |
|---|---|---|---|---|
| 0 | [offline-done] | python3 -B gen15/admission/g15-04-pcr11-rebaseline-gen15-forecast.py → this package | summary.json as above | rm -r the package |
| 1 | [offline-done] | G15_KPLUS_OUT=/home/byron/arda-gen15-prep/out/pcr11-rebaseline-gen15-20261214T214604 python3 -B tests/gen15-admission/test_gen15_pcr11_kplus_forecast.py | 7 OK | — |
| 2 | [Byron root] read-only | `sudo jq '{deployment_envelope, r13, release_public_key, release_public_key_file_sha256}' /etc/arda/production-profile.json` (pin #13: r13.approved_pcrs path; if there is no r13 key, step 9 skips) | path known | — |
| 3 | [needs go: provider change] P2 | branch arda/gen12-r13-kplus-pin off origin/main: tools/gen12_release_authority.py TEMPLATE_PIN 1b21d24b… → a7f2b415a4a23e94ab05e82820548d29e25704ce0a2a417d11898b41d2c2cf93 (keep a "Previous:" comment); run tests/test_gen12_release_authority*; push that branch only; open PR; **Byron merges** | PR URL | close/revert PR |
| 4 | [needs go: provider change] P3 | python3 -I -B tools/gen12_release_authority.py encode-template --request /home/byron/arda-gen15-prep/out/pcr11-rebaseline-gen15-20261214T214604/r12c-request.json \| gh secret set ARDA_GEN12_RELEASE_TEMPLATE_ZLIB_B64 --repo Byron2306/arda-pq-witnesses --env arda-release-authority ; gh variable set ARDA_RELEASE_APPROVED_COMMIT --body <merge sha> ; gh variable set ARDA_RELEASE_ENABLED --body true | set | re-encode from ~/arda-gen15-prep/out/pcr11-rebaseline-20261214-v3/r12b-request.json |
| 5 | [needs go: signing] S1 | gh workflow run arda-release-gen12-continuity.yml --ref main -R Byron2306/arda-pq-witnesses ; approve env arda-release-authority ; then gh variable set ARDA_RELEASE_ENABLED --body false | artifact arda-gen12-boot-continuity-signature. Cost: one Ed25519 signature (gen12 release key). No CF leaf, no HSS, no Rekor | unused signature is inert; 0bd6731a stays valid until ~13 Jan 2027 |
| 6 | offline after S1 | `gh run download <run> -n arda-gen12-boot-continuity-signature -D $P/r12c` ; `python3 -I -B tools/gen12_release_authority.py assemble --request $P/r12c-request.json --receipt … --public-key <copy of installed release-public.pem> --public-key-sha256 <pin> > $P/r12c/r12c-deployment.signed.json` ; payload sha for step 8: `python3 -c "import json,hashlib,sys;p=json.load(open(sys.argv[1]))['payload'];print(hashlib.sha256(json.dumps(p,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()).hexdigest())" $P/r12c/r12c-deployment.signed.json` = NEW_DEPLOYMENT_SHA ; check payload == 0bd6731a's except r13_policy_sha256=073b99a8, deployment_id, issued_at, expires_at | NEW_DEPLOYMENT_SHA printed | — |
| 7 | [needs go: provider change] P1 | cd ~/arda-r13-cloudflare && npx --yes wrangler@4.162.0 whoami ; npx --yes wrangler@4.162.0 secret put R13_ENROLLMENT --name arda-r13-verifier < /home/byron/arda-gen15-prep/out/pcr11-rebaseline-gen15-20261214T214604/r13-enrollment.json | next challenge carries policy_sha256 073b99a8… (check with a challenge-only probe; verifier_spki stays 3fc3be4f…) | same command with /home/byron/arda-gen15-prep/out/pcr11-rebaseline-gen15-20261214T214604/r13-enrollment.OLD.json (3a53c7de) |
| 8 | [Byron root] R1 | verify only first: `sudo env G15_R13_POLICY=073b99a8c8752bafb09985303efa87c4142a4df3124b77525334ce5f3d19f390 bash $G/g15-01-install-gen12-envelope.sh $P/r12c/r12c-deployment.signed.json <NEW_DEPLOYMENT_SHA> --verify-only` then install: same command without `--verify-only` (backs up the profile to production-profile.json.bak-pcr11-<stamp>, repoints it, re-verifies, auto-restores on failure) | `OK candidate deployment … sha <NEW_DEPLOYMENT_SHA>` then `OK <profile> …` and `installed. rollback: cp -a …` | `sudo cp -a /etc/arda/production-profile.json.bak-pcr11-<stamp> /etc/arda/production-profile.json` |
| 9 | [Byron root] R2a (#13) | `sudo python3 $G/g15-05-kplus-install-pcr-baselines.py observer --pkg $P` (dry run), then add `--apply` | `diff PCRs ['11']` (or `OBSERVER SKIPPED`), then `OBSERVER_DONE` | `sudo cp -a <printed .bak-kplus-*> <path>` |
| 10 | optional [Byron root] | gen15 admission copy (/etc/arda/gen15-admission/approved-pcrs.json) can stay 143d8818: it only gates admission. Replace it before any gen16 admission with /home/byron/arda-gen15-prep/out/pcr11-rebaseline-gen15-20261214T214604/approved-pcrs.json (sha 420aa9d1…) | — | keep backup |
| 11 | [Byron root] R3 **reboot** | sudo reboot ; in GRUB choose **"Valinor TPM log-budget test"** | new boot_id | boot, restore profile backup (step 8) and observer backup (step 9), reboot |
| 12 | verify (byron) | cat /sys/class/tpm/tpm0/pcr-sha256/11 → DCE0368A731A95B8… after the first phase4 tick (≤5 min); jq . /var/lib/arda/attestation/state/pcr11_binding_state.json (pcr_after dce0368a, new boot_id); python3 gen15/admission/g15-00-pcr-gate.py --approved /home/byron/arda-gen15-prep/out/pcr11-rebaseline-gen15-20261214T214604/approved-pcrs.json --wait 150 → PCR_GATE_PASS 7/7; sudo jq .deployment_sha256 /run/arda/ring0-restore.json == NEW_DEPLOYMENT_SHA | all match | if PCR 11 ≠ dce0368a: stop, do not install the baseline; capture binding state + sqlite active rows |
| 13 | [Byron root] R2b (#14) | `sudo python3 $G/g15-05-kplus-install-pcr-baselines.py baseline --pkg $P` (dry run: refuses unless boot != 56ce4a7c, live PCR 11 == dce0368a, binding state = gen15 on this boot, PCRs 0/1/7 == baseline), then add `--apply` | `BASELINE_DONE`; history copy printed; next os-grade tick passes | `sudo cp -a <printed .bak-kplus-*> /var/lib/arda/attestation/baselines/approved-pcr-baseline.json` |
| 14 | verify | next 5-min tick: sudo jq '.signed_verdict \| {ok,production_ready,failures}' /var/lib/arda/verifier/latest-verdict.json → ok true, failures []; systemctl is-active arda-valinor-os-grade (no failed) ; R13 challenge+quote passes under 073b99a8 | green | — |

Note: arda_generate_pcr_baseline.py cannot regenerate the baseline on this host: it REFUSEs because
tpm_identity.ek_certificate.spki_match/chain_verified are false (Pluton EK). g15-05 patches PCR 11 in place (as g15-03 did).

## Not in scope / open
* Gen15 selector persistence across reboot (map returns to 12) — needs a gen15 boot-deployment signer; decision for Byron.
* The launcher `checkpoint` will keep REFUSING (host_live_boot_scope_or_policy) while selector == 15; after the reboot
  (selector 12) it may PASS again — that is a pre-admission check, not a health check.
* gen16: every activation moves PCR 11 twice (same-boot re-extend + fresh chain next boot). Option C (derive PCR 11 from the signed row) recommended.

## Appendix: display issue (separate from K+)
Display: amdgpu flip_done freezes; PSR and Replay unsupported; sg_display=0 candidate deferred to a separate PCR 8/9 change after K+ (amdgpu is in the initramfs, 628 entries).
Any initramfs/kernel-cmdline change for that fix moves PCR 8/9 (and invalidates the approved set), so do it as its own re-baseline cycle after K+; do not mix it into the K+ reboot.

## Note on g15-01
g15-01-install-gen12-envelope.sh gained an optional env override G15_R13_POLICY (default a032e84c… = the r12b policy) so the same script installs r12c (073b99a8…). The staging dir name uses the first 8 hex of that policy.
