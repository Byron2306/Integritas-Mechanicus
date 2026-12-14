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

## REDO after reboot 14 Dec 2026 — new boot d0f52269-9db0-480e-b0ea-d093f8865262 (log-budget entry); written 14 Dec ~19:55 SAST

> **PCR 11 decision D1(a) (14 Dec ~20:05 SAST):** re-baseline R13 PCR 11 to bc686839… (policy b3e9b811… → a032e84c…).
> Design, pinned locations, ordered steps and tests: **gen15/PCR11-REBASELINE-DESIGN.md**. It must run **before** this REDO:
> verifier enrollment (P), gen12 boot deployment re-sign (S, gen12 release key, no CF leaf/Rekor), host install (R) and **one more
> reboot**, after which step 0 uses ~/arda-gen15-prep/out/pcr11-rebaseline-20261214-v3/approved-pcrs.json (143d8818…). The
> reseal then binds r13_policy a032e84c… and the new boot deployment sha (design §4). Nothing in it has been executed.

> **D1(a) P1 / B2 / P2 executed 14 Dec 2026 20:11–20:20 SAST (Byron's explicit go for those three steps only):**
> - **P1 done.** Backup: ~/arda-gen15-prep/out/pcr11-rebaseline-20261214-v3/backup-r13-enrollment-20261214T201137/r13-enrollment.OLD.json
>   (sha 3272fcd1…, chmod 600; equals the value in deploy-secrets.json, checked). `wrangler secret put R13_ENROLLMENT --name arda-r13-verifier`
>   piped from r13-enrollment.json (sha 3a53c7de…). Worker version 79969fbe (14 Nov) → 23505b0e-854e-4510-a7ac-bb366a907cfd (20:11:39 SAST). Only R13_ENROLLMENT changed.
>   Rollback: the same command with the OLD file.
> - **B2 done, spend-free, ACCEPTED.** Challenge: policy_sha256 a032e84c…, verifier SPKI pin 3fc3be4f…, verifier_id cloudflare-r13-v2.
>   Quote probe (attest_cloud.capture without the collector, AK 0x81000130 = pin 56080ee4…): PASS on all 7 PCRs (PCR11 bc686839…),
>   evidence sha 9a48580e…, capture file b2-quote-probe-20261214T201259.json in the out dir. No CF leaf, no Rekor, no signing.
> - **Boot changed:** the host had rebooted at 20:06:46 SAST, so the probe ran on boot **a49974ea-43fc-4f62-86a5-08d525b53a63**, not d0f52269 (the old boot-bound
>   artifacts are gone either way). g15-00-pcr-gate against the new approved-pcrs.json (143d8818…) gave PCR_GATE_PASS, 7/7 on this boot.
> - **FINDING (action needed before X):** the Cloudflare edge answers **HTTP 403 (text/plain) to urllib's default "Python-urllib" User-Agent** on the verifier URL (curl UA gets a normal 401, a custom UA works).
>   The unmodified attest_cloud.py, which g15_collect.py:420 runs, therefore fails at its first POST. My probe set a UA; the reviewed client was not changed.
>   Needs a decision before X (see the report).
> - **P2 done.** Branch arda/gen12-r13-rebaseline-pin off main dc91da4, one commit **899eaaee** (TEMPLATE_PIN ae01a888… → 1b21d24b…, nothing else), pushed (no force);
>   **PR #37** https://github.com/Byron2306/arda-pq-witnesses/pull/37. Tests: test_gen12_release_authority 10 OK; test_prepare_gen12_link_retry has 1 failure that is identical on main.
>   Worktree ~/arda-gen14-work/gen12-r13-rebaseline-20261214T2015. Offline: encode-template of r12b-request.json decodes to sha 1b21d24b… and passes template().
> - **P3 (NOT run; needs Byron's go, after he merges PR #37).** The release variables live in the *environment* arda-release-authority (current: APPROVED_COMMIT c9d1339b…, ENABLED false, VALID_HOURS 720):
>   `cd <checkout of merged main>`;
>   `python3 -I -B tools/gen12_release_authority.py encode-template --request ~/arda-gen15-prep/out/pcr11-rebaseline-20261214-v3/r12b-request.json | gh secret set ARDA_GEN12_RELEASE_TEMPLATE_ZLIB_B64 --repo Byron2306/arda-pq-witnesses --env arda-release-authority`;
>   `gh variable set ARDA_RELEASE_APPROVED_COMMIT --body <merge commit sha of PR #37> --repo Byron2306/arda-pq-witnesses --env arda-release-authority`;
>   `gh variable set ARDA_RELEASE_ENABLED --body true --repo Byron2306/arda-pq-witnesses --env arda-release-authority`.
>   Then S1 (workflow run + environment approval), then ARDA_RELEASE_ENABLED=false again.

### D1(a) B3 done, R1/R2/R3/B4 prepared (14 Dec 2026 ~20:45 SAST) — NOTHING BELOW IS RUN YET

**B3 (done, offline).** Run 49358518505 (head 67eb38f9 = PR #37 merge) artifact arda-gen12-boot-continuity-signature downloaded and assembled with
tools/gen12_release_authority.py assemble on a detached worktree of 67eb38f9 (the 6 Dec method). Output ~/arda-gen15-prep/out/pcr11-rebaseline-20261214-v3/b3/r12b-deployment.signed.json
(envelope file sha 61951eca…, 101007 bytes). Independent checks all PASS: Ed25519 signature valid under the gen12 release key (pem sha 49a41a66…) with openssl, tampered payload rejected,
template sha 1b21d24b…, r13_policy a032e84c…, manifest measured-67a5074e…, 569 artifacts identical, window 720 h (issued 14 Dec 20:19:04, expires 13 Jan 2027 20:19:04 SAST), generation 12,
production_admission_authorized false; only r13_policy_sha256, deployment_id (b0d4ba5c2aa97979411fb920b124a585), issued_at and expires_at differ from 8af1964a.
**NEW deployment sha256 (canonical payload, what the host and g15-41 use): 0bd6731aff002d490a800099d713f895026dcd8fdb654c6a0e43b5b7cbd13456** (old 8af1964a2c86…).

**Order matters: R2 → R1 → R3 → B4.** The observer pins approved-pcrs policy == the profile deployment's r13_policy, so the approved-pcrs file must change before (or together with) the profile repoint, and both before the reboot.
Scripts (reviewed, committed, bash -n / py_compile / offline tests OK, not run as root): gen15/admission/g15-03-r2-install-pcr-baselines.py and g15-01-install-gen12-envelope.sh.
The older ~/arda-gen13-prep/40-verify-and-install-envelope.sh must NOT be used as is: it exits after installing the envelope because /etc/arda/production-profile.json.bak-20261206 already exists, it sources byron-owned common.sh as root,
and it does not check the payload sha or r13 policy.

```
cd ~/arda-foedus-gen14-work/gen15/admission
# R2 dry run (root read only). Expect: R2a profile r13.approved_pcrs -> <path> | current sha 56ce399a…; diff vs current: PCRs ['11'];
#   R2b baseline … PCR11 now b51e5ade | approved_boot 11/12 …; new baseline: PCR11 bc686839 | approved_boot 14 measured-0d7eb35c…; DRY RUN: nothing written.
sudo python3 g15-03-r2-install-pcr-baselines.py
# R2 apply. Writes: the file named by r13.approved_pcrs (backup <file>.bak-pcr11-<stamp>), history/approved-pcr-baseline-pre-pcr11-rebaseline-<stamp>.json, the baseline (backup .bak-pcr11-<stamp>). Prints R2_DONE.
sudo python3 g15-03-r2-install-pcr-baselines.py --apply
# R1 verify-only (new staging dir only; no existing file touched). Expect: current profile envelope path, then
#   OK candidate deployment b0d4ba5c2aa97979411fb920b124a585 gen 12 staging-row-state <state> expires 2027-01-13 20:19 SAST sha 0bd6731a…  and  VERIFY-ONLY …
# If it fails on the staging-row assertion, stop and tell me the state shown; nothing was changed.
sudo bash g15-01-install-gen12-envelope.sh ~/arda-gen15-prep/out/pcr11-rebaseline-20261214-v3/b3/r12b-deployment.signed.json 0bd6731aff002d490a800099d713f895026dcd8fdb654c6a0e43b5b7cbd13456 --verify-only
sudo rm -rf /var/lib/arda/deployment-staging/gen12-r13-a032e84c-b0d4ba5c2aa97979   # the verify-only dir, so the install below can recreate it
# R1 install. Expect: OK candidate …; "deployment_envelope: <old path> -> /var/lib/arda/deployment-staging/gen12-r13-a032e84c-b0d4ba5c2aa97979/deployment.signed.json"; OK /etc/arda/production-profile.json … sha 0bd6731a…; "installed. rollback: …"
sudo bash g15-01-install-gen12-envelope.sh ~/arda-gen15-prep/out/pcr11-rebaseline-20261214-v3/b3/r12b-deployment.signed.json 0bd6731aff002d490a800099d713f895026dcd8fdb654c6a0e43b5b7cbd13456
```
Rollback: R1 — cp -a /etc/arda/production-profile.json.bak-pcr11-<stamp> /etc/arda/production-profile.json (the script does this itself if load_profile fails; the old envelope file is never touched).
R2 — cp -a each printed *.bak-pcr11-<stamp> back over its file. Restore both before any reboot, or the old deployment and the old policy file disagree. No CF leaf, HSS signature or Rekor entry is spent by any of these.

**R3 (Byron):** sudo systemctl reboot, choose GRUB "Valinor TPM log-budget test" (the 20:06 boot already shows PCR 8/9 matching, so that entry should be the default; the PCR gate below confirms).
**B4 after the reboot (no root unless noted), allow ~150 s for postboot to extend PCR 11:**
```
python3 ~/arda-foedus-gen14-work/gen15/admission/g15-00-pcr-gate.py --approved ~/arda-gen15-prep/out/pcr11-rebaseline-20261214-v3/approved-pcrs.json --wait 150     # PCR_GATE_PASS, 7/7, PCR11 bc686839
python3 -c "import json;d=json.load(open('/run/arda/ring0-restore.json'));print(d['ok'],d['deployment_sha256'],d['manifest_id'],d['boot_id'])"   # True 0bd6731a… measured-67a5074e… <new boot id>
systemctl is-active arda-ring0.service                                                                                                          # active
python3 -c "import json;d=json.load(open('/var/lib/arda/verifier/latest-verdict.json'));print(d['gate']['ok'],d['gate'].get('failures'))"           # after the next postboot run (<=5 min): True, no local_evidence_pcr_mismatch
```
If the verdict still shows local_evidence_pcr_mismatch after R2b, the remote verifier (ARDA_VERIFIER_URL in attested-host.env, tailnet 100.100.171.61:8766) reads its own baseline: that is outside this box and not an X blocker (X uses the R13 worker).
Then continue the REDO from step 0; the draft generator now refuses unless ring0 restored 0bd6731a… (gen15/admission/make_gen15_request_draft.py).

**REDO inputs updated (local):** gen15_common.G12_DEPLOYMENT_SHA256 = 0bd6731a… (previous kept as G12_DEPLOYMENT_SHA256_PREVIOUS, plus R13_POLICY_SHA256 a032e84c… / _PREVIOUS b3e9b811…) — used by g15-41 as its default --deployment-sha256 and by build_context;
make_gen15_request_draft.py re-pins deployment.r13_policy_sha256 to a032e84c… (asserting the gen14 request carried b3e9b811…) and asserts live_prior.deployment_sha256 == 0bd6731a…;
g15-50 installs approved-pcrs.json from out/pcr11-rebaseline-20261214-v3/ with the expected sha 143d8818… (no longer copied from the gen14 dir). gen15-request.DRAFT.json is regenerated after R3 (not before; it derives from the live restore receipt).
Still open for Q1: g15-60 must copy the new approved-pcrs.json into providers/public-r13 of the rebind tree before SHA256SUMS / REVIEWED_SOURCE_FILES are regenerated (design §4.3).
**Why:** X on boot 09a9bf12 aborted at capture (HTTP_400_PCR_POLICY_MISMATCH; no vote, no leaf, no Rekor). Byron rebooted into "Valinor TPM log-budget test"
(rule: **every gen15 boot uses that entry** — PCR 8/9 depend on it). PCR 8/9 now match; **PCR 11 does not and a reboot cannot fix it** (see FINDINGS
"PCR gate failure and PCR 11"): it is the chain of the single row of arda_measured_generation (now gen14 measured-0d7eb35c, digest 3ba2eecd…) + policy digest,
extended by the FIRST postboot run; approved b51e5ade… = the old gen12 row (measured-b28567e9). Observed on this boot: bc686839… at 19:47:17 SAST.
### REDO run log — boot 56ce4a7c-9a5d-45de-8968-eb59ef4375fd (Byron's 20:36 SAST reboot into log-budget; go: "full REDO incl. provider steps 8, 10, 14; stop before X")
- 20:40 B: Byron's g15-03 no-r13 patch committed (d6f98cc). gen15-request.DRAFT.json regenerated: r13_policy a032e84c..., live_prior.deployment_sha256 0bd6731a...,
  boot 56ce4a7c, scope 3260 (backup gen15-request.DRAFT.json.bak-redo-a49-20261214). g15-request.REHEARSAL.json regenerated the same way (old copy *.pre-pcr11-*).
- step 0 B: PCR_GATE_PASS 7/7 against out/pcr11-rebaseline-20261214-v3/approved-pcrs.json (143d8818); against the default /etc copy: FAIL (old 56ce399a, until step 12).
- 0c B: R13 probe with the UNMODIFIED reviewed attest_cloud (ARDA-R13-Attest UA), policy a032e84c, verifier pin 3fc3be4f: R13_V2_EVIDENCE=PASS, boot 56ce4a7c,
  PCRs 0 a1686da8 / 1 218d0a95 / 4 57e9c414 / 7 c7ef23e2 / 8 6290ed37 / 9 d222c07a / 11 bc686839 (out/probe-0c-20261214T204123). No leaf, no Rekor, no GitHub run.
  (The collector form g15_collect.py collect --stop-before votes still needs the step-12 context; re-run it at step 13.)
- Q1 open item fixed: g15-60 copies out/pcr11-rebaseline-20261214-v3/approved-pcrs.json (sha-checked 143d8818) into providers/public-r13, updates SHA256SUMS.json, and
  asserts NodePolicy(public-r13) == request deployment.r13_policy_sha256 before committing (backup g15-60...bak-pcr11-20261214). Rebind chain tests 9/9 OK.
- step 1 (I) verified read-only by the agent (no root needed): all 5 files in /usr/lib/arda/releases/gen15-foedus-r1 match the pinned table.
- Provider state (read-only): PROVIDER_DEPLOYMENT_ENABLED=false, PERMIT_ENABLED=false, RELEASE_ENABLED=false; 0 waiting/queued/in-progress runs. No provider change yet.
- Old-boot out/ artifacts moved aside before G4 (so G4's new g15-staged.json is not moved by step 6).
- NEXT: R steps 2-5 (baselines, C cutover, stale count, G4) - Byron.
- 20:46 R (Byron) steps 2-5: cutover STACKED_OVER_GEN14 (bprm_link 4 -> prog 113, file_open_link 5 -> prog 114; prog 32 kept; receipt object ca9aac7a,
  boot 56ce4a7c; state_map/deny_count diffs empty; enrolment map []); step 4 skipped (needs root); G4 STAGED measured-8cd67a5bd32a47cc9cfe98f2e705c399,
  digest 9db1fea5..., 137 entries, scope 3260, expires 21 Dec 2026 20:46:06 SAST (18:46:06Z).
- 20:47 B step 6: g15-40 sealed request cd727e979787b87e729c58b640f9b3145b4f8463c972b3c3d3a6f6cfba60a124 (SEALED_UNSIGNED, r13 a032e84c, live_prior deployment 0bd6731a),
  plan d5faf03705487e9b1485e3029380fcee673bd44ed969b559cc783d56ce40b212, deployment_sha256 dc08e65a..., log out/g15-40-20261214T204706.log.
- 20:47 B step 7: g15-60 -> branch arda/gen15-quorum-rebind-20261214T204718, commit 3685f6a489d5b0cd9edac70d8c17da8b002694e1, RO out/rebind-20261214T204718;
  public-r13/approved-pcrs 143d8818, POLICY 607934f2, source manifest 1ccc4a73..., github.json dd7068e7..., hf.json 26bff852...; tests OK.
- 20:48 P step 8 (Q2): backups out/q-provider-backup/before-20261214T204706-*.json. Pushed the new branch (no force); env arda-pq-review branch policy id 70958466;
  ARDA_ENROLLMENT_JSON 607934f2 -> 607934f2 (unchanged value); ARDA_GITHUB_CONFIG_JSON/SHA256 fd357226 -> dd7068e7; ARDA_APPROVED_COMMIT_SHA 3ac87b4d -> 3685f6a4.
  ARDA_PROVIDER_DEPLOYMENT_ENABLED false (untouched).
- 20:49 B step 9: g15-61 HF space ready (22 overlay files, approved-pcrs 143d8818); g15-64 --check PASS; g15-62 CF config 20f2d8da... (dir cf-review-config.dtop6df9,
  release config carries r13 a032e84c and request cd727e97); release-disabled copy made; g15-65 --plan OK.
- 20:49-20:50 P step 10: Q7 HF: backup out/hf-space-backup-20261214T204936, overlay uploaded, variables set (config 26bff852), healthz configured_for_review_only.
  Q8 CF: secret bulk (4) + deploy, version 14e53d56-6ae4-444a-98ee-23c9a6491588, ARDA_CF_RELEASE_ENABLED=false, healthz enrollment_only / KEEP_CLOSED.
  cf_operator status (read-only): ACTIVE, next_leaf 8, key 0718f17f. Q8 landed well before the 15 Dec 17:29:59 SAST ceremony expiry.
- 20:49-20:52 B step 11: g15-41 context c18b1bc38546d4bed79803464049b4e25e84249d280fcdfc783eb0cc76a0d29c (deployment 0bd6731a, rekor policy bc9f7bea);
  g15-55 stage out/arda-gen15-runtime-awgx9v49, runtime manifest 1279a9503904a8c4186675a8846d9b24279e29136562dc4e879c40d222dd026c,
  bootstrap 468a2220fb2e62b6e22c8925f46cec5063daabef28ce1cc5f648680b8aec639e (tests: 11 known, 0 unexpected); g15-66 collector repo for cd727e97.
- NEXT: R step 12 (install runtime + g15-50 + pins + checkpoint) - Byron. Then B 13 (probe 0c via collector, PCR gate), P 14 (permit variables).
- 20:56 R (Byron) step 12: bootstrap 468a2220; g15-50 backup /etc/arda/gen15-admission.bak-20261214T205626; installed 3918ded7 / cd727e97 / c18b1bc3 / 607934f2 /
  approved-pcrs 143d8818; pins written; GEN15_HOST_CHECKPOINT_PASS (runtime 1279a950, boot_deployment 0bd6731a, boot 56ce4a7c, scope 3260, live_selector 12).
- 20:57 B step 13: PCR gate (default /etc file) PCR_GATE_PASS; collector capture-only probe OK_STOPPED_BEFORE_VOTES (capture 6ccec32b, run out/collect-live-20261214T205731;
  no runs, no tokens, no leaf, no Rekor); runs queued/waiting/in_progress/requested = 0.
- 20:58 P step 14: backup out/q-provider-backup/permit-env-before-20261214T205753.json. main moved dc91da4f -> 67eb38f9 (PR 37 merge; only tools/gen12_release_authority.py
  +1/-1; permit authority byte-identical to the collector tree), so APPROVED_COMMIT dc91da4f -> 67eb38f9ef2af0fe726c832acbb8abba85255737;
  PLAN e28f8fe4 -> d5faf037...; CONTEXT 9ccb3e92 -> c18b1bc3...; BOOT_ID 09a9bf12 -> 56ce4a7c-9a5d-45de-8968-eb59ef4375fd; PEM 3918ded7 unchanged; PERMIT_ENABLED false.
- READY FOR X (needs Byron's go). Deadline: 21 Dec 2026 20:46:06 SAST (G4 manifest = CF stage window); request deployment 21 Dec 20:47:07 SAST; epoch-2 policy
  13 Jan 2027 17:55:32 SAST; CF ceremony config 15 Dec 17:29:59 SAST does not bind the vote path (only cf_operator status / a CF redeploy via g15-62 need it).
  X MUST run on boot 56ce4a7c (request, context, plan, permit BOOT_ID, G4 manifest and cutover are boot-bound). Values for section X: review ref
  arda/gen15-quorum-rebind-20261214T204718, V=out/rebind-20261214T204718/cf-live/cf-review-config.dtop6df9.

**Legend:** R = Byron, root; B = agent, no root, no provider; P = agent, provider change (needs Byron's go); G = needs the X go.
**Stays valid:** epoch-2 enrollment 607934f2… (to 13 Jan 2027 17:55 SAST), permit key 3918ded7…, PR 36 (main dc91da4, permit authority gen15), CF HSS leaf 8
(unspent; next_leaf 8), the witness image, gen15 release files under /usr/lib/arda/releases/gen15-foedus-r1 (verify only).
**Void (bound to boot 09a9bf12):** request f4dcc831…, context 9ccb3e92…, plan e28f8fe4…, G4 manifest measured-d17df871…, cutover receipt, gen15 links/progs/pins in
/sys/fs/bpf (gone), rebind branch arda/gen15-quorum-rebind-20261214T181037 + its GitHub variables, HF Space overlay, CF release config (generation 15, old request),
runtime pin 3c065ffc… (pins the old request), /etc/arda/gen15-admission contents, collector repo ~/arda-gen15-work/arda-pq-witnesses.
**Clock:** the CF ceremony config cc05b933… (w-renewal/run-20261214/cf-fresh-ceremony.8tojyn11/cf-config.json) expires **15 Dec 2026 17:29:59 SAST**; g15-62
and cf_operator status need it, so everything through Q8 must be done before then. G4 manifest and CF stage window: 7 days from the NEW stage.
**Hard-coded values:** the scripts take request/manifest/stamp from arguments or out/; the only literals left are comments and the generation constants (checked 14 Dec).
Old out/ files are moved aside by step 6, never deleted.

```bash
cd ~/arda-foedus-gen14-work/gen15/admission; OUT=~/arda-gen15-prep/out; EP=$OUT/epoch2/enrollment.json
ENROLL_SHA=607934f23fc0e031bfe4dffff9b4a0c6ad209164e1f16631d7604e9e8c31db84
# 0  B  PCR gate (read-only). Waits up to 150 s for the first postboot run to extend PCR 11.
python3 g15-00-pcr-gate.py --approved $OUT/pcr11-rebaseline-20261214-v3/approved-pcrs.json --wait 150   # until step 12 (default path is the OLD /etc copy 56ce399a => FAIL). expect PCR_GATE_PASS. STOP on PCR_GATE_FAIL. NOW: FAIL on PCR 11 (bc686839 vs b51e5ade)
# 0b DECISION D1 (Byron) — only if PCR 11 fails: the approved baseline b51e5ade is the OLD gen12 table row and cannot recur. Either
#    (a) re-baseline PCR 11 to the explained value (needs: new approved-pcrs.json in /etc/arda/gen15-admission AND public-r13 of the witness trees,
#        a new R13 policy sha accepted by the arda-r13-verifier worker, and a new signed boot deployment pinning r13_policy_sha256 — NOT yet designed,
#        NOT authorised), or (b) restore the table row (root edit of ring0 generation state; not recommended). Nothing below runs before D1.
# 0c B  R13 capture-only probe, after D1 and after step 12 (it needs the installed context): spends no leaf, no Rekor, no GitHub run
python3 g15_collect.py collect --stop-before votes     # expect OK_STOPPED_BEFORE_VOTES; HTTP_400_PCR_POLICY_MISMATCH again => the gate was not really passed
# 1  R  I: verify only (the release dir survives reboots); reinstall per section I if a hash differs
sha256sum /usr/lib/arda/releases/gen15-foedus-r1/arda_os/backend/services/bpf/* /usr/lib/arda/releases/gen15-foedus-r1/arda_os/backend/services/arda_bpf_authority.py
# 2  R  baselines for C and K (live BPF, read-only)
sudo /usr/sbin/bpftool link show > /tmp/g15-links-before.txt; sudo /usr/sbin/bpftool map dump pinned /sys/fs/bpf/arda/state_map > /tmp/g15-state-before.txt
sudo /usr/sbin/bpftool map dump pinned /sys/fs/bpf/arda/deny_count > /tmp/g15-deny-before.txt
#    C preconditions on this boot: /run/arda has no foedus-gen15-cutover.json (checked: only ring0-ready*, ring0-restore.json); no gen15 links; arda-ring0 + -verify active
# 3  R  C: section (C) exactly (cutover, receipt, checks). Expect FOEDUS_GEN15_CUTOVER=STACKED_OVER_GEN14, empty enrolment map. Never enrol 3260.
# 4  R  (optional) read-only: python3 g15-10-clean-stale-generation-rows.py --count     (the reboot emptied the map; expect about 0)
# 5  R  G4: section (G4) exactly (g15-22-build-and-stage.sh, build+stage back to back). Byron reports: manifest id, digest, scope, expiry.
# 6  B  move the old boot's artifacts aside, then seal
#    (old-boot artifacts were moved aside BEFORE G4 on 14 Dec ~20:55 by the agent - suffix .boot09a9bf12-<S>; do NOT move g15-staged.json here, G4 just wrote it)
S=$(date +%Y%m%dT%H%M%S)
python3 g15-40-make-request.py --manifest /var/lib/arda/projection/measured-<NEW-ID>.json | tee $OUT/g15-40-$S.log     # new SEALED
SEALED=$(sha256sum $OUT/g15-request.json | cut -d' ' -f1); echo $SEALED
# 7  B  Q1 (new branch, new stamp; g15-60 now also re-pins github_review_config POLICY to the epoch-2 sha)
bash g15-60-rebind-witnesses.sh $OUT/g15-request.json $EP | tee $OUT/g15-60-$S.log      # prints branch arda/gen15-quorum-rebind-<STAMP>, RO dir, shas
#    RO=$OUT/rebind-<STAMP>; check github.json commit_sha == the printed commit (no second commit needed)
# 8  P  Q2 — exactly the lines g15-60 printed: back up the 4 repo variables first (gh api repos/Byron2306/arda-pq-witnesses/actions/variables/NAME > out/q-provider-backup/before-<S>-NAME.json),
#       git push -u origin <branch> (new branch; never main, never force), deployment-branch policy for arda-pq-review, then gh variable set
#       ARDA_ENROLLMENT_JSON / ARDA_GITHUB_CONFIG_JSON / ARDA_GITHUB_CONFIG_SHA256 / ARDA_APPROVED_COMMIT_SHA. Secret scan of the diff vs 52d11b9 before the push.
#       All enables stay false (PROVIDER_DEPLOYMENT, PERMIT, ENROLLMENT, RENEWAL, RELEASE).
# 9  B  Q3-Q6 (offline)
bash g15-61-prepare-hf-space.sh <worktree> $RO ; python3 g15-64-hf-deploy.py $RO --check
bash g15-62-prepare-cf.sh <worktree> $RO --cf-config ~/arda-gen15-prep/out/w-renewal/run-20261214/cf-fresh-ceremony.8tojyn11/cf-config.json --cf-config-sha256 cc05b933ca54d640bc7877b4ea6fd3e45859d3e195551a411bec7c534856e75f
#    => $RO/cf-live/cf-review-config.<id>/cf-review-variables.json has ARDA_CF_RELEASE_ENABLED="true" (as generated). Make the safe copy (never edit the original):
python3 - $RO/cf-live/cf-review-config.<id> <<'PY'
import json,os,sys; d=sys.argv[1]; v=json.load(open(d+'/cf-review-variables.json')); assert v['ARDA_CF_RELEASE_ENABLED']=='true'; v['ARDA_CF_RELEASE_ENABLED']='false'
fd=os.open(d+'/cf-review-variables.release-disabled.json',os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600); os.write(fd,json.dumps(v,sort_keys=True,separators=(',',':')).encode())
PY
bash g15-65-cf-deploy.sh $RO/cf-live/cf-review-config.<id>/cf-review-variables.release-disabled.json --plan
# 10 P  Q7 HF, Q8 CF (RELEASE_ENABLED=false, no G15_CF_ALLOW_SPEND_PATH_ENABLE)
~/GitHub/EdgeK-BEAST/.venv/bin/python g15-64-hf-deploy.py $RO --provider-change-approved --expect-hf-config-sha256 <hf.json sha>
bash g15-65-cf-deploy.sh $RO/cf-live/cf-review-config.<id>/cf-review-variables.release-disabled.json --provider-change-approved
#    verify: HF healthz configured_for_review_only; CF healthz enrollment_only; cf_operator status ACTIVE next_leaf 8 (read-only)
# 11 B  context, runtime, collector repo (offline)
python3 g15-41-make-context.py --request $OUT/g15-request.json --permit-public-key $OUT/gen15-permit-public.pem --enrollment-sha256 $ENROLL_SHA
bash g15-55-build-runtime.sh $SEALED ~/.local/share/arda/venvs/shadow-sigstore-4.5.0/bin/python        # prints GEN15_RUNTIME_STAGE / _MANIFEST_SHA256 / _BOOTSTRAP_SHA256
bash g15-66-prepare-collector-repo.sh $SEALED
# 12 R  install (the old releases/3c065ffc… dir may stay; g15-50 backs up the existing /etc/arda/gen15-admission itself)
S=<GEN15_RUNTIME_STAGE>; PIN=<MANIFEST_SHA256>
sudo install -d -m 755 -o root -g root /usr/lib/arda/gen15-admission /usr/lib/arda/gen15-admission/releases
sudo cp -a $S/payload /usr/lib/arda/gen15-admission/releases/$PIN; sudo chown -R root:root /usr/lib/arda/gen15-admission/releases/$PIN; sudo chmod 700 /usr/lib/arda/gen15-admission/releases/$PIN
sudo install -m 755 -o root -g root $S/gen15-host-bootstrap.py /usr/local/libexec/arda/gen15-host-bootstrap.py
sudo bash g15-50-install-approval.sh <permit-pem-sha 3918ded7…> $SEALED <context-sha from g15-41> $ENROLL_SHA
sudo sh -c "umask 022; for n in runtime activation-runtime; do printf '%s\n' $PIN > /etc/arda/gen15-admission/\$n.sha256; done; printf '%s\n' <BOOTSTRAP_SHA256> > /etc/arda/gen15-admission/activation-bootstrap.sha256; chmod 644 /etc/arda/gen15-admission/*.sha256"
sudo -n /usr/bin/python3 -I -S -B /usr/local/libexec/arda/gen15-host-bootstrap.py checkpoint        # expect GEN15_HOST_CHECKPOINT_PASS, this boot_id
# 13 B  probe 0c now (after D1); re-run the PCR gate; confirm no runs queued
# 14 P  X pre-steps (provider, no spend): permit-environment variables for the NEW plan: ARDA_GEN14_PERMIT_PLAN_SHA256=<plan from g15-41>,
#       ARDA_GEN14_PERMIT_CONTEXT_SHA256=<context sha>, ARDA_GEN14_PERMIT_BOOT_ID=<boot id of the boot that sealed the request> (env arda-gen14-permit-authority).
#       ARDA_GEN14_PERMIT_APPROVED_COMMIT stays dc91da4f… (re-check main with git ls-remote; change only if main moved). PEM sha stays 3918ded7….
# 15 G  X: section (X) G1-G8 with the NEW rebind branch name and G15_WITNESS_REPO=~/arda-gen15-work/arda-pq-witnesses; then the post-X cleanup.
```
**Needs a decision / go:** D1 (PCR 11 baseline) before anything else; a fresh explicit go for steps 8 and 10 (the earlier Q go covered the sealed request f4dcc831 and its
branch; they are the same kinds of provider changes and the enables stay false); and the X go itself.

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
The permanent fix is section (F) (post_boot_valinor_gate.py removes its own mirrored rows in a finally: block; FINDINGS F2).
Restart the timer after the window: `sudo systemctl start arda-valinor-postboot.timer`. A reboot also clears the maps, but then
re-derive boot/scope; the leak refills in ~3.5 days.

## (W) Witness enrollment renewal, epoch 1 → 2 — B/R, **NEEDS GO** (spends CF leaf 7; changes GitHub/HF/CF provider state)
Epoch 1 expires **Wed 16 Dec 14:52 SAST**. Renewal does not need epoch 1 to be valid, so that is a deadline only for anything
that must be signed under epoch 1. Plan + route: gen15/witness-renewal/WITNESS-RENEWAL-PLAN.md. **The CF route is new code:
review cf-gen15.patch first.** All three registrations and the finalize must fall inside ONE ceremony's 24 h window.
1. B: review `gen15/witness-renewal/cf-gen15.patch` (route + release-config generation 15) and `cloudflare/hss-renewal.mjs`.
2. B: new epoch-2 ceremony exactly as for epoch 1 (`tools/prepare_enrollment.py` in the reviewed witness tree; same image digest
   and identities, fresh nonce, 24 h). `CEREMONY_SHA256=$(sha256sum ceremony.json | cut -d' ' -f1)`.
3. B: write a variables file with ONLY the public values (allow-list enforced): ARDA_CF_CONFIG_JSON / ARDA_CF_CONFIG_SHA256
   (the CF config carrying the new ceremony) and ARDA_CF_ALLOW_EXISTING_KEY_RENEWAL=$CEREMONY_SHA256; then offline
   `bash gen15/admission/g15-65-cf-deploy.sh <renewal-variables.json> --plan` (patched scratch copy of the deployed bundle with
   make_cf_gen15.py --deploy-bundle, route + generation 15 checked, wrangler commands printed with value sizes only).
   **[PROVIDER] (provider state change)** `bash gen15/admission/g15-65-cf-deploy.sh <renewal-variables.json> --provider-change-approved`
   (wrangler deploy --dry-run, then deploy --keep-vars, then healthz).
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

**W run log — 14 Dec 2026 (pre-flight only; STOPPED before any provider change, nothing spent).** Byron's go (17:16 SAST) covered W.
Read-only discovery, all as byron on the Lenovo:
* Epoch-1 artifacts: ~/arda-pq-enrollment-review.boSQi3bV/ — ceremony.json ed506e9d31ce6eff9cbfb3c8ecc1d89308d3d61a7845111d0631a37f71759ec9
  (made by tools/cf_operator.py prepare in ~/arda-cf-enrollment.WRmoy3G0/cf-fresh-ceremony.a9hhg7az, 16 Nov), enrollment-candidate.json
  30f2dd83… (= installed epoch-1 policy, expires 1797425525 = 16 Dec 14:52 SAST), cloudflare-registration.json (canonical) sha
  **f497b76d2806bec9557bdc5af7605ad318fb560ca70278b583fded710662beae** = old_registration_sha256 for W6; keys GitHub d6aaed60…,
  HF 41750e29…, CF 0718f17f402d9f4454eafd163fcecf79f984e5bbff4746e90b46c0fd21ce2df5.
* CF: GET /v1/enrollment-status (cf_operator.py status, setup token by --token-file ~/arda-cf-enrollment.WRmoy3G0/setup-client.token)
  → key ACTIVE 0718f17f…, **next_leaf 7**, ceremony ed506e9d…, deployed config 784b00c8… (cf-fresh-ceremony.a9hhg7az/cf-config.json),
  anchor read check valid. /healthz → CF_RELEASE_NOT_CONFIGURED (release path; expected after the patch too until a gen15 release
  config exists). wrangler: logged in (OAuth, workers_scripts write). Response kept in ~/arda-gen15-prep/out/w-renewal/cf-status.f1t5dh58.
* GitHub: gh logged in as Byron2306 (repo, workflow). Candidate head a22b2e6492574ac39ff42960a947b90d4716569b; its
  arda-pq-enroll.yml is the renewal workflow and pins renew_existing.py e4710eaa… (matches). ARDA_APPROVED_RENEWAL_COMMIT is still the
  16 Nov value 1f76aac…; W4 must set it to a22b2e6… (GITHUB_SHA must equal it). Environment arda-pq-enrollment: no protection rules,
  no branch policy. ARDA_EXISTING_KEY_RENEWAL_ENABLED=false, ARDA_ENROLLMENT_ENABLED=false.
* **BLOCKER — HF: no Hugging Face token on the Lenovo.** ~/.cache/huggingface/ is an EMPTY root-owned directory (created 9 Dec);
  HF_TOKEN unset; the Space is private (API 401, healthz 404 without auth). W5 (Space commit, variables, hf-client gateway) cannot run.
  Fix (Byron): `hf auth login` as byron (or put the token in a byron-owned ~/.cache/huggingface/token, mode 600; the root-owned
  directory may need `sudo chown byron: ~/.cache/huggingface` first — root, not run).
* Also needed before W7: the pinned verifier image is not pulled locally (docker pull
  ghcr.io/byron2306/arda-pq-witness@sha256:02dc4bac…; native HSS/ML-DSA/SLH-DSA checks run in it).
* Not started on purpose: no ceremony created (its 24 h window would start), no CF deploy, no GitHub variable/dispatch, no HF change,
  no leaf spent. Re-run W from step 2 once HF auth works.

**W run log — 14 Dec 2026, 17:29–17:33 SAST (run 2; STOPPED at W4, before the leaf-7 gate; nothing spent).**
Byron cleared the HF login and approved renewal commit a22b2e6 at 17:26. Work dir ~/arda-gen15-prep/out/w-renewal/run-20261214.
* W2 OK: cf_operator.py prepare from the deployed epoch-1 CF config 784b00c8… → cf-fresh-ceremony.8tojyn11.
  **CEREMONY_SHA256=8c3416c5a6fc7f27b03bb7d315653d794cd292aad3e520de122c72e57e9339f3**, issued 1797262199 (14 Dec 17:29:59 SAST),
  expires 1797348599 (**15 Dec 17:29:59 SAST**); same image digest/identities as epoch 1, new nonce. CF config cc05b933ca54d640bc7877b4ea6fd3e45859d3e195551a411bec7c534856e75f.
* W3 OK (adapted): g15-65 --plan passed. Plan mismatch found: on the live worker ARDA_CF_CONFIG_JSON/_SHA256 are SECRET bindings, so
  g15-65's --var path would collide. Used w3-cf-live.sh instead: same patched bundle (make_cf_gen15.py --deploy-bundle), then
  wrangler secret bulk cf-renewal-secrets.json (public values: config, config sha, ARDA_CF_ALLOW_EXISTING_KEY_RENEWAL=8c3416c5… as a
  secret so W8 can delete it), wrangler deploy --keep-vars. No review-token secret put. Version 8547ebd9-155a-40e9-a9b1-01e5168f9875;
  plain vars kept. Unauthenticated POST /v1/renew-existing-cf 404 → 401 (patched code live). /v1/enrollment-status: ceremony 8c3416c5…,
  config cc05b933…, key 0718f17f… ACTIVE, **next_leaf 7**, key still bound to ed506e9d…, anchor check valid.
* W4 FAILED: variables set (ARDA_APPROVED_RENEWAL_COMMIT=a22b2e6…, ARDA_APPROVED_RENEWAL_REF, ARDA_ENROLLMENT_ENABLED=false,
  ARDA_EXISTING_KEY_RENEWAL_ENABLED=true); dispatch run https://github.com/Byron2306/arda-pq-witnesses/actions/runs/49322826357
  failed with 0 steps: annotation "The job was not started because your account is locked due to a billing issue." The GitHub key only
  exists as a GitHub Actions secret, so there is no other way to get the GitHub registration. ARDA_EXISTING_KEY_RENEWAL_ENABLED set back
  to false (15:32:41Z).
* W5–W8 NOT RUN: no HF Space change, no leaf-7 POST, no finalize. CF next leaf still 7.
* Left in place: the patched gen15 CF worker with the new config and ARDA_CF_ALLOW_EXISTING_KEY_RENEWAL=8c3416c5… (setup-token gated).
  To resume inside the window (until 15 Dec 17:29 SAST) after GitHub billing is fixed: W4 (set the enable true, re-dispatch) → W5 → W6 → W7 → W8.
  After the window: new ceremony (W2), then secret bulk with the new config + enable, then W4 onward. To disarm now:
  cd ~/arda-gen15-prep/out/w-renewal/run-20261214/cf-deploy/bundle/providers/cloudflare && ./node_modules/.bin/wrangler secret delete ARDA_CF_ALLOW_EXISTING_KEY_RENEWAL

**W run log — 14 Dec 2026, 17:48–17:57 SAST (run 3; W4–W8 DONE; exactly one leaf spent: CF leaf 7).** GitHub billing fixed 17:48.
Work dir ~/arda-gen15-prep/out/w-renewal/run-20261214. Ceremony 8c3416c5… (window to 15 Dec 17:29:59 SAST).
* Billing check: the billing REST endpoints need the gh "user" scope (not granted), so no read-only proof was possible; the dispatch
  itself was the probe (a failed dispatch spends nothing).
* W4 OK: ARDA_EXISTING_KEY_RENEWAL_ENABLED=true (15:49:30Z); ARDA_APPROVED_RENEWAL_COMMIT=a22b2e6… and ARDA_ENROLLMENT_ENABLED=false kept.
  Run https://github.com/Byron2306/arda-pq-witnesses/actions/runs/49326701700 success at a22b2e6. github-registration.json natively verified
  in the pinned image (verify_records.py): key d6aaed60…, pin 667c375d850ba336e5ac2962b19ff441bc102739911d734028e3288cd524ace9. Enable back to false 15:50:30Z.
* W5 OK: Space variables ARDA_RENEWAL_CEREMONY_JSON / ARDA_ALLOW_EXISTING_KEY_RENEWAL / ARDA_RENEWAL_EXPECTED_KEY_SHA256 added; Space commit
  84793680d97b713f44aba2c2604984eef96f02e7 (Dockerfile = providers/hf/Dockerfile.renewal @ a22b2e6; renew_existing.py e4710eaa… unchanged).
  /healthz: existing_key_renewal_only, WAITING, ceremony 8c3416c5…, key 41750e29…. hf-client (pinned image, setup token
  ~/arda-hf-client.c3r36508/setup-client.token and HF token by env name only) → hf-registration.json pin 465fd92093d73bbe8a9762ca507e5de9893e0bc4a8d6fd79b1a022d42203acd6, verified.
* W6 gate PASS (w6-gate.sh): GitHub + HF verified; /v1/enrollment-status ceremony 8c3416c5…, config cc05b933…, key 0718f17f… ACTIVE,
  next_leaf 7, key still on ed506e9d…, anchor valid; unauth renew route 401. ONE POST /v1/renew-existing-cf (w6-renew-once.py; request sha
  d1dc58206ea998675db0036f08272eb5333b4e5ae78415f918fca3ff21cb1980) → **HTTP 409 CF_ENROLLMENT_REFUSED_OPERATOR_REVIEW_REQUIRED**. Not retried.
  Read-only diagnosis: status then showed key ACTIVE (not quarantined), **next_leaf 8**, key ceremony 8c3416c5…; anchor tag
  arda-hss-leaf-0718f17f…-0007 exists (tag object 5823773281aac89152de01c5e7bf08b2cf86513a, 15:52:49Z, kind registration, context 8c3416c5…,
  leaf 7, issued_at 1797263569); no -0008 tag. So the guarded signer burned leaf 7, signed and committed key + registration atomically, and
  the error was thrown later in renewExisting/the reply (post-commit checks or receipt write; exact check not identified — the renewal
  receipt may not be stored). Recovery without a spend: cf_operator.py enroll (POST /v1/enroll-cf) takes the CACHED-registration branch
  (state at leaf 8 makes key generation and signing impossible; no storage write) → HTTP 200 cached registration, natively verified:
  cloudflare-registration.json pin **3022a8bb02c73d4330d4ee0c12cc7c024d916954f27b417014c40a20e8c94360**, signature leaf 7, issued 1797263569.
  Status afterwards unchanged (next_leaf 8). No arda.cf.hss.renewal_receipt.v1 was received; the anchor tag is the burn evidence.
* W7 OK: all three verified together; finalize_enrollment.py (rebind-20261207T011753-r2 tree @ 52d11b9, --github-commit 52d11b9…, run in
  the pinned image) → ~/arda-gen15-prep/out/epoch2. **ENROLL_SHA=607934f23fc0e031bfe4dffff9b4a0c6ad209164e1f16631d7604e9e8c31db84**, epoch 2,
  issued 1797263732 (14 Dec 17:55:32 SAST), **expires 1799855732 (13 Jan 2027 17:55:32 SAST)**. hf.json/github.json are bound to the gen14
  staging request of that tree; rebind for gen15 in Q.
* W8 OK: wrangler secret delete ARDA_CF_ALLOW_EXISTING_KEY_RENEWAL (secret list no longer has it; CF keeps the patched gen15 code and the
  epoch-2 config cc05b933…); GitHub ARDA_EXISTING_KEY_RENEWAL_ENABLED=false, ARDA_ENROLLMENT_ENABLED=false; HF renewal variables deleted
  and Dockerfile restored from c59be32 in commit 10c4d8f7e794ecf146dc86981423722dc2adb7cd; Space RUNNING, /healthz configured_for_review_only.
* Follow-up: reproduce the 409 offline (patched worker + real Wasm engine) before the renewal route is used again; CF next leaf is 8
  (reserved for the gen15 admission vote, needs Byron's go).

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
Witness rebind to generation 15 (g14-60/61/62/64/65 equivalents; offline-tested by
tests/gen15-admission/test_gen15_rebind_scripts.py). Steps marked **[PROVIDER]** change GitHub/HF/CF state (no leaf, no Rekor):
```bash
EP=~/arda-gen15-prep/out/epoch2/enrollment.json   # epoch-2 policy (W 7), ENROLL_SHA=607934f23fc0e031bfe4dffff9b4a0c6ad209164e1f16631d7604e9e8c31db84
bash g15-60-rebind-witnesses.sh ~/arda-gen15-prep/out/g15-request.json $EP          # Q1 B: local worktree + commit on a NEW
#   branch arda/gen15-quorum-rebind-<stamp> off the deployed r2 lineage (52d11b9); make_witness_gen15 --provider-tree;
#   inputs/generation15-staging-request.json; REVIEWED_REQUEST_SHA256=$SEALED; REVIEWED_SOURCE_FILES.json regenerated
#   (27 files = 26 gen14 + the gen15 authority overlay, every hash == the request artifact); workflow ref re-pinned;
#   writes github.json / hf.json / policy.json to ~/arda-gen15-prep/out/rebind-<stamp>/ and PRINTS the next commands.
# Q2 [PROVIDER] exactly the lines g15-60 printed: git push -u origin <branch> (new branch; never main, never force);
#   gh api environments/arda-pq-review/deployment-branch-policies (name=<branch>); gh variable set ARDA_ENROLLMENT_JSON,
#   ARDA_GITHUB_CONFIG_JSON, ARDA_GITHUB_CONFIG_SHA256, ARDA_APPROVED_COMMIT_SHA.
bash g15-61-prepare-hf-space.sh <worktree> <out>                                    # Q3 B: hf-space/{Dockerfile,README,overlay}
python3 g15-64-hf-deploy.py <out> --check                                           # Q4 B: offline; prints the [PROVIDER] plan
bash g15-62-prepare-cf.sh <worktree> <out> [--cf-config F --cf-config-sha256 H]     # Q5 B: docker --pull=never --network=none
bash g15-65-cf-deploy.sh <out>/cf-live/<dir>/cf-review-variables.json --plan        # Q6 B: offline patched-bundle check
# Q7 [PROVIDER] HF:  ~/GitHub/EdgeK-BEAST/.venv/bin/python g15-64-hf-deploy.py <out> --provider-change-approved --expect-hf-config-sha256 <hf.json sha>
# Q8 [PROVIDER] CF:  bash g15-65-cf-deploy.sh <cf-review-variables.json> --provider-change-approved   (v2: secret bulk; refuses
#   ARDA_CF_RELEASE_ENABLED=true without G15_CF_ALLOW_SPEND_PATH_ENABLE=1 — that flag belongs to the X go)
```
Check `load_runtime` in a ready run before going on.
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

**Q run log — 14 Dec 2026, 18:00–18:10 SAST (Byron's go for Q at 18:00; NOT X).**
* **Q1–Q8 BLOCKED (not run): there is no sealed gen15 request yet.** g15-40 --manifest needs a gen15 manifest STAGED in the ledger
  on this boot (G4), and G4 follows I and C, which are all root and none has run: /usr/lib/arda/releases/gen15-foedus-r1 does not
  exist, /run/arda has no foedus-gen15-cutover.json, and /var/lib/arda/projection has no measured-critical-v15-*.json. The rehearsal
  request is never for witnesses (g15-60 refuses it without --dry-run). hf.json/github.json bind stage_request_sha256 = the sealed
  request, so they cannot be rebound before G4 + g15-40. Byron (root, same boot as X): I, C, G4 exactly as written above, then tell me.
* Ready for when the request exists: EP=~/arda-gen15-prep/out/epoch2/enrollment.json,
  ENROLL_SHA=607934f23fc0e031bfe4dffff9b4a0c6ad209164e1f16631d7604e9e8c31db84 (g15-41 --enrollment-sha256), G15_TEST_POLICY=$EP (now
  the test default). Q5: pass the renewed CF config: --cf-config ~/arda-gen15-prep/out/w-renewal/run-20261214/cf-fresh-ceremony.8tojyn11/cf-config.json
  --cf-config-sha256 cc05b933ca54d640bc7877b4ea6fd3e45859d3e195551a411bec7c534856e75f.
* g15-65 v2 (backup g15-65-cf-deploy.sh.bak-q-20261214): wrangler secret bulk + deploy --keep-vars, no --var. Reads binding names/types
  first; targets still bound as plain_text (ARDA_CF_ENROLLMENT_JSON, ARDA_CF_RELEASE_*) are migrated by one deploy without --keep-vars
  then secret bulk, only if the file covers every plain var; checks afterwards that every target is secret_text. Live mode refuses
  spend-path enables (ARDA_CF_ALLOW_EXISTING_KEY_RENEWAL, ARDA_CF_RELEASE_ENABLED != "false") with exit 3 unless
  G15_CF_ALLOW_SPEND_PATH_ENABLE=1. **Q8 as generated sets ARDA_CF_RELEASE_ENABLED=true** (tools/prepare_cf_review.py) = the review-vote
  signing path, so Q8 will be refused until Byron decides: deploy Q8 with "false" now and flip to "true" only inside the X go, or
  run Q8 with the flag as part of X.
* Provider changes (enables OFF): CF ARDA_CF_RELEASE_ENABLED true → false (plain var, wrangler deploy --keep-vars from the unchanged
  W bundle; version 2267c28d-807e-44bd-a0e4-6b078db98784; healthz now enrollment_only/WAITING_OR_CACHED; release path was already inert
  because the gen14 release config fails the gen15 stage pin). GitHub ARDA_PROVIDER_DEPLOYMENT_ENABLED true → false (16:05:39Z); X's
  predispatch needs it true again. Already off: ARDA_ENROLLMENT_ENABLED, ARDA_EXISTING_KEY_RENEWAL_ENABLED, CF renewal enable (deleted),
  HF renewal variables (deleted). No push, no HF change, no leaf, no Rekor.
* Tests: tests/gen15-admission/test_gen15_rebind_scripts.py with the epoch-2 policy: 9/9 OK (4 RebindChain + 5 new CfDeployGuards).

**Q run log 2 — 14 Dec 2026, 18:10–18:40 SAST (I/C/G4 done by Byron on boot 09a9bf12; go for Q, NOT X).**
* g15-40: SEALED=f4dcc831046f0d6a5bb97d730852cc248d5e8eb81cd5b26ef46be922264e12a8 (manifest measured-d17df871cb9a46c0a3f8773597a3a256,
  digest sha256:eb7f0004…, scope 3260, 137 entries, prior_generation 12). Log out/g15-40.log.
* Q1 g15-60: branch arda/gen15-quorum-rebind-20261214T181037 commit da1fdcdb7b55cf06b12690c3c75e3753cfa845f1 (off 52d11b9), 27 sources,
  tests OK. Out RO=out/rebind-20261214T181037: github.json dc63098e…, hf.json ec97fe1f…, policy.json = epoch 2 (607934f2…).
* Q2 [PROVIDER] GitHub: pushed the new branch only (pre-push secret scan of diff vs 52d11b9 clean); arda-pq-review deployment-branch
  policy 70936406 for it; variables ARDA_ENROLLMENT_JSON (sha 607934f2…), ARDA_GITHUB_CONFIG_JSON / _SHA256 (dc63098e…),
  ARDA_APPROVED_COMMIT_SHA=da1fdcd… (was 52d11b96…). Previous values backed up to out/q-provider-backup/github-vars-before.json.
* Q3 g15-61 OK (22 overlay files). Q4 g15-64 --check PASS.
* Q5 g15-62: first run refused (CF_REVIEW_CONFIGURATION_REFUSED: the docker run could not see the absolute --cf-config path; output kept
  in RO/cf-live.failed-1). **Fix** (backup g15-62-prepare-cf.sh.bak-q2-20261214): an absolute --cf-config is bind-mounted read-only at
  /cf-config.json. Rerun OK: CF release config generation 15, config_sha256 ec124737d7324220a1dc617df63860403856228e6c1556aea0c2ac8a5a9c0d4e.
* Q6: the generated variables file sets ARDA_CF_RELEASE_ENABLED="true"; a copy cf-review-variables.release-disabled.json with "false"
  (everything else identical) was used. g15-65 --plan OK.
* Q7 [PROVIDER] HF: backup out/hf-space-backup-20261214T181303; Space commit c56fcc9d9521 "gen15 rebind overlay"; variables
  ARDA_PROVIDER_CONFIG_JSON/_SHA256 (ec97fe1f…), ARDA_ENROLLMENT_JSON (607934f2…); factory restart; RUNNING at c56fcc9d; healthz 200
  configured_for_review_only, production_authorized=false.
* Q8 [PROVIDER] CF (no G15_CF_ALLOW_SPEND_PATH_ENABLE): binding mode migrate (the 4 targets were plain_text): deploy 873cef04-…, then
  secret bulk of the 4 targets → version 39585d20-5662-4eb2-ae48-4e7662f0cab5, G15_CF_DEPLOY_BINDINGS_OK (all targets secret_text),
  ARDA_CF_RELEASE_ENABLED="false". healthz enrollment_only / WAITING_OR_CACHED / KEEP_CLOSED. HSS status read-only: ACTIVE, next_leaf 8.
* g15-41: **NOT RUN — out/gen15-permit-public.pem does not exist** and no step creates it. Byron decides which Ed25519 permit public key
  gen15 uses (e.g. reuse the gen14 permit key, pin 3918ded7…, whose private half is the arda-gen14-permit-authority secret, or a new one).
* g15-55: two script fixes (backup g15-55-build-runtime.sh.bak-q2-20261214): patched_witness() also prints WITNESS_GEN15_APPLIED on
  stdout, so W is now the last line; the test step "| tail -3" under pipefail always aborted — now the run must fail only the 11 known
  tests (6 baseline + 5 R13 fixture-boot, as SELFTEST-20261214.log); the builder is run as -m tools.build_gen14_host_package (docs).
  Sigstore python = ~/.local/share/arda/venvs/shadow-sigstore-4.5.0/bin/python (gen14 G3). Result: GEN15_RUNTIME_STAGE_SMOKE_PASS,
  STAGE=out/arda-gen15-runtime-0ti_t7fy, MANIFEST=3c065ffc58805584a304aac7bd1ae0422c65e13ff98988562d078e07b04505c7,
  BOOTSTRAP=468a2220fb2e62b6e22c8925f46cec5063daabef28ce1cc5f648680b8aec639e, 1918 files.
* out/enrollment.json (needed by g15-50) = copy of out/epoch2/enrollment.json (607934f2…).
* Enables after Q: GitHub ARDA_PROVIDER_DEPLOYMENT_ENABLED=false, ARDA_ENROLLMENT_ENABLED=false, ARDA_EXISTING_KEY_RENEWAL_ENABLED=false,
  ARDA_GEN14_PERMIT_ENABLED=false, ARDA_RELEASE_ENABLED=false (both envs); CF ARDA_CF_RELEASE_ENABLED="false", no renewal binding; HF no
  renewal variables. No enable was flipped in this run. No leaf, no Rekor, no signing, no sudo, no BPF.
* Root still to run (Byron): runtime install + runtime.sha256 pin, then (after g15-41) g15-50 and checkpoint.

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

**X preparation — 14 Dec 2026, 19:05–19:40 SAST (prep only: nothing dispatched, signed or spent; no enable flipped).**
Status before this: runtime 3c065ffc… installed, permit key = gen14 key 3918ded7… (Byron's choice), g15-41 context 9ccb3e92…
(plan e28f8fe4…, boot 09a9bf12…), g15-50 done, runtime.sha256 written, checkpoint GEN15_HOST_CHECKPOINT_PASS.

Findings (offline, read-only):
* BLOCKER 1 (fixed locally, needs push + variables): the rebind branch's tools/github_review_config.py still pinned
  POLICY=30f2dd83… (epoch 1). With ARDA_ENROLLMENT_JSON = epoch 2 the review run's "Validate public configuration" step would
  refuse (simulated with the live variable values: REFUSED at the POLICY assert) — this is what "load_runtime in a ready run" would
  have caught. Fix: commit 3ac87b4d03a07db0e4b559dbf88ec364fc190058 on arda/gen15-quorum-rebind-20261214T181037 (local, NOT pushed),
  POLICY=607934f2…; test_github_review_config OK. The file is not a reviewed source (source manifest 9619351f… unchanged), so the
  request/HF/CF bindings do not move; only github.json's commit_sha does: out/rebind-20261214T181037/github.r2.json,
  sha fd357226f422b0f2835b1ce589c0400446c7ec3d30fea2266ed392ceeb067df8. Offline: validate() PASS with the r2 values, and
  provider_runtime.load_runtime("github") in the witness image (network none, rebind tree at 3ac87b4, operator-config = r2 + epoch 2)
  passes every config / image / identity / enrollment / source-closure check and stops only at the private key (dummy key; the
  real key is a GitHub secret). HF already runs load_runtime at startup (healthz configured_for_review_only).
  g15-60 fixed for reruns (backup g15-60-rebind-witnesses.sh.bak-x-20261214): it now re-pins POLICY too. Rebind tests 9/9 OK.
* BLOCKER 2 (prepared locally, needs PR to main + Byron's merge): arda-gen14-permit.yml runs on main (ref_protected), and main's
  tools/gen14_permit_authority.py only signs generation 14 plans (plan_not_gen12_to_gen14) with the GEN14 schema/domain, while the
  installed gen15 runtime verifies arda.gen15.admission_permit.v1 / ARDA/GEN15/ADMISSION-AUTHORIZATION/v1. The permit stage of X
  would refuse AFTER leaf 8 and the Rekor entry were spent. Prepared: worktree ~/arda-gen14-work/gen15-permit-authority-20261214T1920,
  branch arda/gen15-permit-authority-20261214T1920 off origin/main 87002fc, commits 6de8ea0 + 678b110 (= the gen15-patched
  tools/gen14_permit_authority.py, tools/gen14_inbox.py, tests/test_gen14_permit_authority.py from the patched tree; 3 files,
  +15/-12). Permit + inbox tests OK; full suite = same 10 baseline failures as origin/main, nothing new. NOT pushed.
  The permit environment variables also still hold the gen14 values (APPROVED_COMMIT 87002fc…, PLAN eaad97a1…, CONTEXT 9d86ae0e…,
  BOOT 40dbf169…).
* Collector repo: g15_collect's default G15_WITNESS_REPO ~/arda-gen15-work/arda-pq-witnesses did not exist; created it (patched
  gen15 tree, sealed pin f4dcc831, sealed request as input, sources regenerated). collect --rehearse with the sealed request:
  status ACTIVATED (offline, disposable keys; log out/g15-rehearse-x.log). predispatch --dry-run prints the 3 dispatches
  (review @ rebind branch, rekor @ main, permit @ main with plan/boot 09a9bf12/context 9ccb3e92/ttl 300).
* Fresh predispatch + ready: spends no leaf and no Rekor entry, but dispatches 3 single-use runs and needs
  ARDA_PROVIDER_DEPLOYMENT_ENABLED=true (review job "if") and deployment approvals, so it belongs to the X go. Not run.
  collect --stop-before votes (R13 capture probe) is a live TPM quote + verifier call: not run (no signing in this prep).
* Deadlines: request deployment window ends 21 Dec 18:10:21 SAST; G4 manifest 21 Dec 18:09:24 SAST (16:09:24Z); CF release config
  stage_window 21 Dec 18:09:24 SAST → binding deadline **21 Dec 2026 18:09:24 SAST**, and X must run on boot 09a9bf12 (a reboot voids
  request/context). Epoch-2 policy 13 Jan 2027 17:55:32 SAST. CF ceremony config cc05b933 expires 15 Dec 17:29:59 SAST (confirmed);
  per worker code the review-vote path validates only the release config (policy + stage window) and the stored registration, not
  the ceremony expiry, so it does not bind X (cf_operator status needs it). Context has no own expiry; permit ttl 300 s; R13 window 120 s.
* Activation pins (bootstrap require_activation_pins; same format as /etc/arda/gen14-admission): root:root 0644, nlink 1,
  exactly 64 lowercase hex + "\n" (65 bytes). activation-runtime.sha256 = runtime manifest pin 3c065ffc…;
  activation-bootstrap.sha256 = sha256 of /usr/local/libexec/arda/gen15-host-bootstrap.py = 468a2220….

Prepared X sequence (B = byron/agent, R = root, P = provider change, G = needs Byron's X go):
```bash
# --- PRE-X, no spend (P steps need Byron's OK; they arm nothing) ---
R  sudo sh -c 'cd /etc/arda/gen15-admission && umask 022 && printf "%s\n" 3c065ffc58805584a304aac7bd1ae0422c65e13ff98988562d078e07b04505c7 > activation-runtime.sha256.new && printf "%s\n" 468a2220fb2e62b6e22c8925f46cec5063daabef28ce1cc5f648680b8aec639e > activation-bootstrap.sha256.new && chown root:root activation-*.new && chmod 644 activation-*.new && mv -f activation-runtime.sha256.new activation-runtime.sha256 && mv -f activation-bootstrap.sha256.new activation-bootstrap.sha256'
R  sudo sha256sum /usr/local/libexec/arda/gen15-host-bootstrap.py; sudo cat /etc/arda/gen15-admission/activation-*.sha256; sudo stat -c '%U %G %a %h %s %n' /etc/arda/gen15-admission/activation-*.sha256
R  sudo /usr/sbin/bpftool map dump pinned /sys/fs/bpf/arda/deny_count > /tmp/g15-deny-before.txt     # for K
P  git -C ~/arda-gen14-work/gen15-rebind-20261214T181037 push origin arda/gen15-quorum-rebind-20261214T181037   # fast-forward to 3ac87b4
P  RO=~/arda-gen15-prep/out/rebind-20261214T181037; R=Byron2306/arda-pq-witnesses
P  gh variable set ARDA_GITHUB_CONFIG_JSON -R $R < $RO/github.r2.json
P  gh variable set ARDA_GITHUB_CONFIG_SHA256 -R $R --body fd357226f422b0f2835b1ce589c0400446c7ec3d30fea2266ed392ceeb067df8
P  gh variable set ARDA_APPROVED_COMMIT_SHA -R $R --body 3ac87b4d03a07db0e4b559dbf88ec364fc190058
P  git -C ~/arda-gen14-work/gen15-permit-authority-20261214T1920 push -u origin arda/gen15-permit-authority-20261214T1920
P  gh pr create -R $R --base main --head arda/gen15-permit-authority-20261214T1920 --title "Gen15 permit authority" --body "..."
   # Byron reviews + merges on GitHub (main is protected); then MAIN=$(gh api repos/$R/commits/main -q .sha)
P  gh variable set ARDA_GEN14_PERMIT_APPROVED_COMMIT -R $R --env arda-gen14-permit-authority --body $MAIN
P  gh variable set ARDA_GEN14_PERMIT_PLAN_SHA256    -R $R --env arda-gen14-permit-authority --body e28f8fe417511ce216c99da9195a8794cca086882d9a657373f835f53bed28d8
P  gh variable set ARDA_GEN14_PERMIT_CONTEXT_SHA256 -R $R --env arda-gen14-permit-authority --body 9ccb3e9262dcf2677728873c070bfdafca3d7e8c37c6f7ace7af187bc297474f
P  gh variable set ARDA_GEN14_PERMIT_BOOT_ID        -R $R --env arda-gen14-permit-authority --body 09a9bf12-e9c8-4180-83f8-dafa6e062c35
   # ARDA_GEN14_PERMIT_PUBLIC_PEM_SHA256 stays 3918ded7986a5ac0862b5dd9011ecefe05b478230202c0cb9f0f0c0c1ceba03b
# --- X (G: Byron's explicit go) — enables ON ---
G1 gh variable set ARDA_PROVIDER_DEPLOYMENT_ENABLED -R $R --body true
G2 gh variable set ARDA_GEN14_PERMIT_ENABLED -R $R --env arda-gen14-permit-authority --body true
G3 cd ~/arda-foedus-gen14-work/gen15/admission; V=~/arda-gen15-prep/out/rebind-20261214T181037/cf-live/cf-review-config._p22dja_
   G15_CF_ALLOW_SPEND_PATH_ENABLE=1 bash g15-65-cf-deploy.sh $V/cf-review-variables.json --provider-change-approved   # ARDA_CF_RELEASE_ENABLED=true (arms the leaf path; spends nothing)
   curl -fsS https://arda-pq-release-witness.dio-workflows.workers.dev/healthz    # expect mode release_review_only, next_leaf 8
G4 export G15_WITNESS_REPO=~/arda-gen15-work/arda-pq-witnesses
   python3 g15_collect.py collect --stop-before votes          # optional R13 capture probe (no leaf, no Rekor)
G5 python3 g15_collect.py predispatch --review-ref arda/gen15-quorum-rebind-20261214T181037     # 3 runs dispatched (no spend)
G6 Byron approves the 3 deployments on GitHub: arda-pq-review, arda-rekor-signing, arda-gen14-permit-authority
G7 python3 g15_collect.py ready      # expect READY x3 + READY hf + READY cloudflare next_leaf=8; go on at once (run timeouts 12–20 min)
G8 sudo -v
   python3 g15_collect.py collect --activate --enrollment ~/arda-gen15-prep/out/epoch2/enrollment.json
   #   review tokens: hidden prompts (or ARDA_HF_CLIENT_TOKEN / ARDA_CF_REVIEW_CLIENT_TOKEN set from their files without echo)
   #   type ACTIVATE. Stages inside this one command:
   #   capture → votes  ==> **SPENDS CF HSS LEAF 8** (POST /v1/review-vote; GitHub + HF votes sign statelessly)
   #           → cert   → rekor ==> **SPENDS THE ONE REKOR ENTRY** (arda-rekor-commitment run)
   #           → permit (GitHub permit signature, ttl 300 s) → activate (sudo -n evidence install + launcher activate)
   #   expect "status": "ACTIVATED". An abort after votes means a retry needs a new capture → leaf 9.
# --- POST-X, always, whatever the outcome ---
P1 gh variable set ARDA_PROVIDER_DEPLOYMENT_ENABLED -R $R --body false
P2 gh variable set ARDA_GEN14_PERMIT_ENABLED -R $R --env arda-gen14-permit-authority --body false
P3 bash g15-65-cf-deploy.sh $V/cf-review-variables.release-disabled.json --provider-change-approved    # ARDA_CF_RELEASE_ENABLED=false
P4 gh run list -R $R --status waiting; gh run list -R $R --status in_progress   # cancel leftovers: gh run cancel <id>
P5 verify: GitHub enables all false (ARDA_ENROLLMENT_ENABLED, ARDA_EXISTING_KEY_RENEWAL_ENABLED, ARDA_RELEASE_ENABLED x2 untouched);
   CF healthz enrollment_only; cf_operator status next_leaf 9 (8 spent); no CF renewal binding, no HF renewal variables.
R  then section K (checkpoint, active_generation_map = 15, services, deny_count diff).
```

**X pre-step log — 14 Dec 2026, 19:20–19:30 SAST (Byron "I approve" at 19:19; spends nothing, no enable flipped, no dispatch, no CF change).**
* Root (Byron): activation-runtime.sha256 / activation-bootstrap.sha256 written (root:root 644, 65 bytes); deny baseline saved.
* Pre-push secret scans (diff vs remote, regex + known token files): rebind 0 hits, permit 0 hits.
* Rebind branch arda/gen15-quorum-rebind-20261214T181037 fast-forwarded da1fdcd -> 3ac87b4 (no force).
* Repo variables (backup out/q-provider-backup/before-r2-*.json, chmod 600): ARDA_GITHUB_CONFIG_JSON dc63098e -> fd357226 (len 672),
  ARDA_GITHUB_CONFIG_SHA256 -> fd357226f422b0f2835b1ce589c0400446c7ec3d30fea2266ed392ceeb067df8, ARDA_APPROVED_COMMIT_SHA da1fdcd -> 3ac87b4d03a07db0e4b559dbf88ec364fc190058.
* Permit branch arda/gen15-permit-authority-20261214T1920 pushed (678b110); PR https://github.com/Byron2306/arda-pq-witnesses/pull/36 OPEN, not merged (Byron merges).
* Still TO DO after the merge: set arda-gen14-permit-authority env variables APPROVED_COMMIT=<merge commit>, PLAN_SHA256, CONTEXT_SHA256, BOOT_ID (PEM sha stays 3918ded7…).
* Enables after: ARDA_PROVIDER_DEPLOYMENT_ENABLED, ARDA_ENROLLMENT_ENABLED, ARDA_EXISTING_KEY_RENEWAL_ENABLED, ARDA_GEN14_PERMIT_ENABLED, ARDA_RELEASE_ENABLED (both envs) all false.

**X go — G1–G3 log — 14 Dec 2026, 19:30–19:35 SAST (Byron's GO for X; PR #36 merged at dc91da4f38d7d322b38d102d8fe87a4632cfea5b).**
* Pre-flight (read-only): boot 09a9bf12 unchanged; activation-runtime/-bootstrap/runtime.sha256 root:root 644 nlink 1 65 bytes (3c065ffc / 468a2220 / 3c065ffc); review ref at 3ac87b4;
  main = dc91da4 and its permit authority/inbox are byte-identical to ~/arda-gen15-work/arda-pq-witnesses (note: that tree is a plain copy, not a git repo — nothing to fetch;
  generation 15/12, REVIEWED_REQUEST_SHA256 f4dcc831 = input = out/g15-request.json = /etc/arda/gen15-admission/reviewed-request.json); no queued/waiting/in_progress runs;
  permit env vars set (APPROVED_COMMIT dc91da4f, PLAN e28f8fe4, CONTEXT 9ccb3e92, BOOT_ID 09a9bf12, PEM 3918ded7). The sandbox user has no sudo -n, so the checkpoint was not re-run by the agent.
* ARDA_PROVIDER_DEPLOYMENT_ENABLED is read at JOB level of arda-pq-review.yml (vars.* in a job "if"), where only repo variables exist: set at repo level (no environment-level copy).
  Rekor workflow has no enable variable; permit workflow reads the env-level ARDA_GEN14_PERMIT_ENABLED.
* G1 repo ARDA_PROVIDER_DEPLOYMENT_ENABLED false -> true. G2 env arda-gen14-permit-authority ARDA_GEN14_PERMIT_ENABLED false -> true.
* G3 g15-65 with G15_CF_ALLOW_SPEND_PATH_ENABLE=1 on the ORIGINAL cf-review-variables.json: keep mode (targets already secret_text), secret bulk of 4 secrets, new worker version
  6406ec0f-5e04-4146-810b-814b914051d4, G15_CF_DEPLOY_BINDINGS_OK; healthz release_review_only, next_leaf 8, policy 607934f2, config ec124737; read-only cf_operator status ACTIVE next_leaf 8.
  Log out/g15-65-x-live.log. No dispatch, no signing, no leaf, no Rekor. ENABLES NOW ON: PROVIDER_DEPLOYMENT (repo), GEN14_PERMIT (env), CF RELEASE. Post-X cleanup turns them off.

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

## (F) Postboot gate leak fix — R, **NEEDS BYRON** (writes /usr/lib/arda; no spend, no provider)
gen15/gate-fix: release/post_boot_valinor_gate.py = byte copy of the installed gate (1394541c…); post_boot_valinor_gate.py =
patched (c320b2c6…); post_boot_valinor_gate.gen15-fix.patch = the diff; make_gate_fix.py --check reproduces both;
test_gate_fix.py (10 OK). The gate records the rows it mirrors into its own cgroup and removes them in a finally: clause
(active_generation first, then measured_exec); never the source cgroup, never a cgroup other than
arda-valinor-postboot.service. Only the /usr/lib/arda/src copy is used by the unit (WorkingDirectory/PYTHONPATH); its service
has a working _delete_active_generation. (The campaign-d release service forbids selector deletes; under it the fix keeps the
measured rows and reports ok=false — no self-denial.)
```bash
G=/usr/lib/arda/src/arda_os/kernel/valinor/scripts/post_boot_valinor_gate.py; F=~byron/arda-foedus-gen14-work/gen15/gate-fix
sha256sum $G $F/post_boot_valinor_gate.py          # 1394541c… (installed) / c320b2c6… (fix); stop if the first differs
sudo cp -a $G $G.pre-gen15-fix-$(date +%Y%m%dT%H%M%S)
sudo install -m 644 -o root -g root $F/post_boot_valinor_gate.py $G
sudo python3 ~byron/arda-foedus-gen14-work/gen15/admission/g15-10-clean-stale-generation-rows.py --count        # before
sudo systemctl start arda-valinor-postboot.service  # one run (or wait for the timer)
sudo python3 -c "import json;print(json.load(open('/var/lib/arda/postboot/latest.json'))['current_cgroup_cleanup'])"   # ok: true
sudo python3 ~byron/arda-foedus-gen14-work/gen15/admission/g15-10-clean-stale-generation-rows.py --count        # no new stale row
```
Rollback: `sudo install -m 644 -o root -g root $G.pre-gen15-fix-<stamp> $G`.

**F2 — reinstall fix v2 (14 Dec, after the 16:57 SAST run).** v1 (c320b2c6…) removed the active_generation row, but its
cleanup deleted measured rows by path. measured_exec is keyed by (cgroup, generation, inode, dev) and os.stat follows
symlinks, so the 12 tpm2 names (symlinks to /usr/bin/tpm2) are one row: the first delete succeeded, the other 11 got ENOENT
and ok=false. v2 (a19a7090…) records the inode/dev the service returned for each staged path, deletes once per distinct row,
uses a path only while it still resolves to that row, and treats ENOENT as "row absent" (not an error), so ok is true when
the cgroup is left with no rows. NOTE: in the offline inode-keyed model v1 also leaves no measured row, so the 4 stale
measured rows seen after the 16:57 run are NOT explained by the alias ENOENTs. Check the count below.
```bash
G=/usr/lib/arda/src/arda_os/kernel/valinor/scripts/post_boot_valinor_gate.py; F=~byron/arda-foedus-gen14-work/gen15/gate-fix
sha256sum $G $F/post_boot_valinor_gate.py          # c320b2c6… (installed v1) / a19a7090… (v2); stop if the first differs
sudo cp -a $G $G.pre-gen15-fix-v2-$(date +%Y%m%dT%H%M%S)
sudo install -m 644 -o root -g root $F/post_boot_valinor_gate.py $G
sha256sum $G                                       # a19a7090…
sudo python3 ~byron/arda-foedus-gen14-work/gen15/admission/g15-10-clean-stale-generation-rows.py --apply --include-measured   # clear the 4 stale measured rows first
sudo python3 ~byron/arda-foedus-gen14-work/gen15/admission/g15-10-clean-stale-generation-rows.py --count        # before: stale 0 in all maps
sudo systemctl start arda-valinor-postboot.service  # one run (or wait for the timer)
sudo python3 -c "import json;print(json.load(open('/var/lib/arda/postboot/latest.json'))['current_cgroup_cleanup'])"   # ok: true, errors: [], 4 measured_exec_deleted
sudo python3 ~byron/arda-foedus-gen14-work/gen15/admission/g15-10-clean-stale-generation-rows.py --count        # after: stale 0 in all maps (measured_exec 133 rows)
```
Rollback: `sudo install -m 644 -o root -g root $G.pre-gen15-fix-v2-<stamp> $G` (back to v1), or the pre-gen15-fix backup (the original gate).

## (S) Sophia — later, separate decision (gen15/SOPHIA-CGROUP-PLAN.md, gen15/foedus/README.md)
Tool: gen15/foedus/sophia_foedus.py (offline-tested, 24 OK incl. the host decision model). Prerequisites: (C) cutover live,
(M) done, (F) installed, Byron's decisions (unit/slice, exec set with fs-verity enabled, Sophia's manifest generation, the
production FOEDUS authority key and who signs). **Never 3260 / 3303 / ring0 / system cgroups — the tool refuses them.**
All steps are root, no spend, no provider; --apply changes live BPF maps (enrolment = the flip for that cgroup only).
```bash
S=~byron/arda-foedus-gen14-work/gen15/foedus; CG=/sys/fs/cgroup/arda.slice/arda-sophia.slice/arda-sophia.service
python3 $S/test_sophia_foedus.py                                                        # S1 B: offline, 24 OK
sudo python3 $S/sophia_foedus.py admit --dry-run --cgroup-path $CG --generation <G>   --exec-manifest <exec-manifest.json> --envelope <signed envelope for THIS start's cgroup id> --authority-pub <prod pub pem>   # S2 R: prints the exact writes
sudo python3 $S/sophia_foedus.py admit --apply  --cgroup-path $CG --generation <G> --exec-manifest … --envelope … --authority-pub …   # S3 R: rows 1-5, receipt in /var/lib/arda/foedus/sophia/receipts
sudo python3 $S/sophia_foedus.py project --apply --cgroup-path $CG --generation <G> --envelope <fresh> --authority-pub …   # S4 R: refresh before expiry (≤1 h TTL)
sudo python3 $S/sophia_foedus.py project --apply --pre-flip --cgroup-path $CG --generation 15 --envelope … --authority-pub …   # S5 R: project gen15 BEFORE a flip
sudo python3 $S/sophia_foedus.py flip --apply --cgroup-path $CG --receipt <admit receipt> --generation 15 --exec-manifest … --envelope … --authority-pub …   # S6 R
sudo python3 $S/sophia_foedus.py retire --apply --receipt /var/lib/arda/foedus/sophia/receipts/sophia-<cg>-g<G>.json   # S7 R: reverse order
sudo python3 $S/sophia_foedus.py recover --apply                                       # S8 R: only after a crash mid-projection
```
Per start the cgroup id changes: the unit would run admit as ExecStartPre=+ and retire as ExecStopPost=+ (design only; the
unit is not written).

## Risks
1. Kernel verifier passed in the qualification run (a); libbpf pin-reuse compatibility is first exercised by `cutover`.
2. Stacking doubles BPF work per exec while both programs are attached.
3. While stacked, tooling sees two `arda_sovereign_ignition` programs; the installed gen14 verify_attachment still verifies prog 32
   (the overlay accepts both). Guardian/watchdog reaction to an extra LSM program: NOT CHECKED.
4. The release `test_arda_bpf_authority.py` is stale against its own module (EXPECTED_TAG); results use a test-only shim.
5. Enrolment is powerful: a malformed row or a missing/expired projection denies every exec in that cgroup.
6. The postboot leak refills active_generation_map until the gate is fixed; keep the timer stopped during the window or re-run (M).
7. arda-valinor-os-grade fails on a PCR11 baseline mismatch (cause NOT VERIFIED); unrelated to gen15 but keeps the verdict red.
8. The CF renewal route is new, unreviewed code that spends a leaf. The rebind scripts (Q) are offline-tested only; their
   provider steps have never run.
9. The Sophia projector is offline-tested only (dry-run + host model); its bpftool backend has never touched a live map.
