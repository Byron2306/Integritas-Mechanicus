# PCR 11 re-baseline (decision D1(a)): design for review

Written 14 Dec 2026 ~20:05 SAST by Grok Bot on boot d0f52269-9db0-480e-b0ea-d093f8865262. **Design only.** Nothing here
has been signed, deployed, pushed or installed. No sudo or BPF was used, and nothing under /etc/arda, /usr/lib/arda or
/var/lib/arda was written. Offline artifacts are in ~/arda-gen15-prep/out/pcr11-rebaseline-20261214-v3/ (built by
gen15/admission/g15-02-pcr11-rebaseline-build.py). Tests: tests/gen15-admission/test_gen15_pcr11_rebaseline.py (9 OK) and
tests/gen15-admission/test_gen15_pcr11_worker.test.mjs (3 pass).

## 0. Summary

* PCR 11 is extended once per boot by phase4_live_attestation (userspace):
  "PCR11 = H(H(0^32 || active_row.manifest_digest) || H(policy_generation))". The active row is the generation-table row,
  today gen14 measured-0d7eb35c (sha256:3ba2eecd…), so every boot gives **bc686839…**. The g15-02 script recomputes it from
  pcr11_binding_state.json and checks it against the live PCR and pcr_after. The old b51e5ade… belongs to the pre-gen14 row,
  and no boot can reproduce it now.
* New approved set: the old set with only "11" changed. The current boot matches all 7 PCRs; the old set differs on PCR 11 only.
* New R13 policy (arda.r13.pcr_policy.v2, same AK 56080ee4…): **b3e9b811… → a032e84c59dc06079531240121fd72a77ebf6fdbdffea3c86837b40dfb6cb82a**.
* **The hard part is the signed gen12 boot deployment, not the verifier.** The gen15 host preflight
  (tools/gen14_host_preflight.py checkpoint, BASELINE_FIELDS) requires the live boot deployment's r13_policy_sha256 to equal
  the gen15 target's, and it also requires the ring0 restore receipt of the activation boot to name that deployment
  (restore.deployment_sha256 == context current_boot_deployment_sha256). So 8af1964a has to be re-signed with the gen12
  release key, and the activation boot has to restore from the new deployment. That means installing it and then
  **rebooting once more** before the REDO starts.
* The re-baseline itself spends no CF leaf, no HSS signature and no Rekor entry. It costs one Ed25519 signature by the gen12
  release key in the GitHub "arda-release-authority" environment. X later spends leaf 8 and one Rekor entry, as before.

## 1. Pinned and checked locations (old → new, computed offline)

| # | Where | What is pinned | Old | New | Changed by |
|---|-------|----------------|-----|-----|-----------|
| 1 | Host /etc/arda/gen15-admission/approved-pcrs.json (g15-50 copies it from /etc/arda/gen14-admission/) | file sha256 | 56ce399a5fa4… | 143d881812812b15c3ad39d0c067c2eeebcf6a7f65961cdf307407ca96b040b8 | R (g15-50 change: take it from OUT with the expected sha) |
| 2 | Host /etc/arda/gen14-admission/approved-pcrs.json (gen14 runtime, gen14 postboot_r13) | file sha256 | 56ce399a… | leave it (the gen14 directory is not touched); see #13 | — |
| 3 | Witness repo **main** (origin/main dc91da4) providers/public-r13/approved-pcrs.json | file | 56ce399a… | no change needed for X: providers run from the rebind ref. Optional follow-up PR | P (optional) |
| 4 | Witness **rebind branch** providers/public-r13/approved-pcrs.json + SHA256SUMS.json entry (provider_runtime.py:55 loads it into PinnedR13; NodePolicy.sha256 must equal request deployment.r13_policy_sha256) | file / policy | 56ce399a… / b3e9b811… | 143d8818… / a032e84c… | B in Q1 (g15-60 copies the new file before regenerating SHA256SUMS / REVIEWED_SOURCE_FILES) |
| 5 | CF worker **arda-r13-verifier** (code r13-source/verifier.mjs, unchanged). The policy is computed at load from the **R13_ENROLLMENT** secret (canonical JSON: verifier_id, node_id, AK, pcrs). Deployed with "wrangler secret put" on the account in ~/arda-r13-cloudflare (README §3) | enrollment sha / computed policy | 3272fcd1… / b3e9b811… | 3a53c7dec656331d767b34b5d3caa3e7ee69352ad82a8c496ec1cd2737edcc86 / a032e84c… | P (one secret, R13_ENROLLMENT only. R13_TOKEN and R13_SIGNER are untouched, so verifier_spki stays 3fc3be4f…) |
| 6 | ~/.local/state/arda-r13-cloudflare-test-45abb5ae/pins.json (local record from prepare_deploy) | policy_sha256 | b3e9b811… | a032e84c… (write a new pins file beside it; do not overwrite) | B |
| 7 | **Signed gen12 boot deployment** (payload canonical sha) | r13_policy_sha256 inside the signed payload | 8af1964a2c86… (deployment_id e88bcd5f…, expires 5 Jan 2027 17:53 SAST) | NEW_DEPLOYMENT_SHA (known only after signing: new deployment_id, issued_at, expires_at) | S |
| 7a | tools/gen12_release_authority.py on witness main | TEMPLATE_PIN (sha of the canonical boot_deployment_fields) | ae01a888e4dc… | 1b21d24b13ea0cfc2b326b2371a8d41ab2d6ffd78631a74f24816363ede99873 (GEN12_MANIFEST_ID unchanged) | P (PR to main, Byron merges) |
| 7b | env arda-release-authority secret ARDA_GEN12_RELEASE_TEMPLATE_ZLIB_B64 | encoded template | from r12-request.json (a46ce72d…) | from r12b-request.json (d17d2095…) | P |
| 7c | Signing key | Ed25519 gen12 release key, env secret ARDA_GEN12_RELEASE_ED25519_PKCS8_B64. Public pin: var ARDA_GEN12_RELEASE_PUBLIC_PEM_SHA256 and host production-profile release_public_key_file_sha256 | unchanged | unchanged | — |
| 8 | Host /etc/arda/production-profile.json → deployment path (root-only) | deployment envelope | gen12-remeasured e88bcd5f… | the new envelope under /var/lib/arda/deployment-staging/ | R (the 40-verify-and-install-envelope.sh pattern) |
| 9 | gen15 request: deployment.r13_policy_sha256 (draft gen15-request.DRAFT.json, then sealed by g15-40) | policy | b3e9b811… | a032e84c… | B (draft re-pin before g15-40) |
| 9a | gen15 request: live_prior.deployment_sha256 (draft, from make_gen15_request_draft) | deployment | 8af1964a… | NEW_DEPLOYMENT_SHA | B |
| 10 | gen15_common.G12_DEPLOYMENT_SHA256, which g15-41 uses as context current_boot_deployment_sha256 | deployment | 8af1964a… | NEW_DEPLOYMENT_SHA (parameterize: --deployment-sha256 already exists on g15-41) | B |
| 11 | g15_collect.py:200 PinnedR13: pins come from the request deployment (#9), approved-pcrs.json from /etc/arda/gen15-admission (#1). :420 passes --policy-sha256 to the capture | — | follows #1/#9 | follows | none (no code change) |
| 12 | Host preflight gen14_host_preflight.py BASELINE_FIELDS: live deployment r13_* == target r13_*, plus the restore receipt deployment == context | code | unchanged | unchanged (this is why #7, #8 and a reboot are required) | — |
| 13 | Live OS r13_observer (reviewed-runtime r13_observer.py:102-104): approved_pcrs file from its config must hash to the **profile deployment's** r13_policy, else observer_profile_r13_pin_binding | file referenced by the observer config (root-only; not located without root) | 56ce399a… presumably | 143d8818… | R (locate: "sudo grep -rn approved_pcrs /etc/arda /etc/systemd/system/arda-*") |
| 14 | os-grade / phase4 local gate (latest-verdict.json: baseline_pcrs 0,1,7,11; failing **local_evidence_pcr_mismatch** on 11, expected b51e5ade…, actual bc686839…, since the gen14 row became active) | root-only baseline (arda_generate_pcr_baseline.py) | b51e… for PCR 11 | bc686839… | R (regenerate the baseline; not X-gating, needed for K) |
| 15 | rekor-policy.json (certificate_identity, oidc_issuer, rekor_log_id_sha256, trust_config_sha256) | — | unchanged | unchanged: no PCR or R13 content | — |
| 16 | Permit plan (approved_pcrs_sha256 is a PLAN_FIELD) and permit env vars PLAN/CONTEXT/BOOT | plan / context | old | new values printed by the new g15-41 | P (REDO X pre-steps, already listed) |
| 17 | github.json / hf.json / CF release config (g15-62): carry the r13 pins taken from the sealed request | config shas | old | regenerated in REDO Q1–Q8 | P (REDO Q) |

## 2. Timing: what happens to PCR 11 after X

At X capture time the row is still gen14, so the PCR 11 extended on the activation boot is bc686839 and the a032e84c policy
is right for the capture, the votes and the permit. Activating gen15 rewrites the active row to the gen15 manifest. PCR 11 on
the **running** boot does not change, because the extension runs once per boot. The **next** boot gives
"PCR11' = H(H(0 || md15) || H(policy_generation))", where md15 is the gen15 manifest digest that G4 produces. Once G4 has
run, g15-02 --forecast-manifest-digest sha256:<md15> computes PCR11' and the matching policy offline.

* **Section K (same boot as X):** unaffected. R13, postboot and os-grade still see bc686839 and, after #13 and #14, pass. K
  must finish **before any reboot**.
* **os-grade after the next reboot:** fails local_evidence_pcr_mismatch again, as it has failed since gen14 became active.
  It is the same mechanism, so every generation change breaks os-grade until its baseline is regenerated.
* **R13 after the next reboot:** the verifier holds one exact PCR tuple (verifier.mjs:156, r13_v2.verify_quote:227), so
  quotes with PCR11' are refused (PCR_POLICY_MISMATCH). The gen15 boot deployment signed at activation carries
  r13_policy a032e84c, which is the bc686839 tuple, so the restored gen15 boot binds a policy that its own PCR 11 can never
  meet. Any gen16 admission would start from the same blocker we have today.
* **gen16 and later:** every activation moves PCR 11. If the baseline stays hard-coded, every generation needs this
  procedure twice: a re-baseline before X for the prior row, and one after X for the new row, each with a release-key
  signature and a verifier update.

### Options

| Option | What it is | Pros | Cons |
|---|---|---|---|
| A. bc686839 only (this design) | Exact tuple for the activation boot | No code change: verifier, r13_v2, PinnedR13, preflight and the deployment schema are untouched. Smallest reviewed diff. Correct for X | Breaks again on the first reboot after X. Needs a planned post-X re-baseline (step K+) before any reboot |
| B. Accept both bc686839 and PCR11' | Two tuples | Survives the first reboot after X | Not expressible today: the deployment carries **one** r13_policy_sha256, NodePolicy and the worker hold one exact tuple, and preflight compares one value. Needs a schema change (policy set) in verifier.mjs, r13_v2, r13_bridge, deployment_profile, the preflight and the release authority, which means a new review cycle. md15 is known only after G4, which is in the same REDO, so the gen15 deployment template would have to be re-signed after G4. Doubles the accepted state space |
| C. Derive PCR 11 from the signed active row | Policy v3: fixed PCRs 0,1,4,7,8,9 plus the rule "PCR11 == chain(manifest_digest, policy_generation) of the **signed** deployment the host restored" | Never needs re-baselining for PCR 11. Binds PCR 11 to a signed statement instead of an unsigned sqlite row: today PCR 11 attests whatever arda_measured_generation.sqlite3 said at first postboot, which root can rewrite | Largest change: worker, r13_v2, PinnedR13, the observer, os-grade and the deployment schema. The verifier then needs the manifest digest in the evidence and a new policy hash definition. The evidence has to carry the signed deployment. A bug in the derivation weakens the one PCR the verifier checks for the OS |

**Recommendation:** **A now**, for the gen15 X. It is the only option that needs no reviewed-code change and no new review
cycle, and it is exact. Add to the plan:

1. A **K+ step** right after K, on the same boot: compute PCR11' from md15 with g15-02 --forecast and repeat steps P1, S1
   and R2–R4 for the gen15 era. The gen15 boot deployment is signed by the gen15 release key (the permit PEM that g15-50
   installs as release-public.pem), so this is a permit-authority signature, not the gen12 key. Do not reboot until it is
   done, or accept that R13 and os-grade stay red after the reboot.
2. **C as gen16 design work.** Deriving from the signed row is safer than hard-coding. It is the only design where PCR 11
   attests something signed, and it removes this procedure from every future generation. It is too large to build or review
   before this activation. B is not recommended: it costs as much code as C, needs a second signature after G4 and buys
   only one reboot.

## 3. Ordered steps

R = Byron as root. B = me, no root. P = provider change (needs Byron's go). S = signing (needs Byron's explicit go).
Spend is per step. CF ceremony config: **not needed**. The R13 verifier is a separate worker (arda-r13-verifier) with
plain secrets, and the 15 Dec 17:29:59 SAST ceremony expiry governs only the HSS enrollment routes; the earlier finding
was that it does not bind the review vote. None of these steps has to land before 15 Dec 17:29 SAST. The binding clocks
are the new boot deployment's lifetime (at most 30 days, MAX_LIFETIME) and the REDO's own G4/request windows (7 days from
sealing).

| Step | Who | Command / action | Expected output | Rollback | Spend |
|---|---|---|---|---|---|
| B0 | B | python3 gen15/admission/g15-02-pcr11-rebaseline-build.py | the summary above; G15_PCR11_REBASELINE_OUT=… | delete the out dir | none (done: …-20261214-v3) |
| B1 | B | python3 -B tests/gen15-admission/test_gen15_pcr11_rebaseline.py; G15_REBASELINE_OUT=<out> node --test tests/gen15-admission/test_gen15_pcr11_worker.test.mjs | 9 OK; 3 pass | — | none (done) |
| P1 | P (Byron's go) | cd ~/arda-r13-cloudflare && npx --yes wrangler@4.162.0 whoami (account that owns arda-r13-verifier), then npx --yes wrangler@4.162.0 secret put R13_ENROLLMENT --name arda-r13-verifier < <out>/r13-enrollment.json | "Success! Uploaded secret R13_ENROLLMENT"; the next challenge carries policy_sha256 a032e84c… | same command with r13-enrollment.OLD.json (sha 3272fcd1…; equal to the deployed value, checked) | none. Effect: the verifier stops accepting b51e (which no boot produces) and accepts bc686839 |
| B2 | B | challenge-only probe (issue a challenge, no quote): policy_sha256 must be a032e84c…, verifier_spki 3fc3be4f… | match | — | none (the verifier signs the challenge with its own Ed25519 key; no leaf, no Rekor) |
| P2 | B prepares, P to push (Byron's go) | branch arda/gen12-r13-rebaseline-pin off origin/main: tools/gen12_release_authority.py TEMPLATE_PIN ae01a888… → 1b21d24b… (keep the "Previous:" comment), run tests/test_gen12_release_authority*, push that branch only, open the PR | PR URL | close the PR | none |
| P3 | P (Byron) | merge the PR. Then python3 -I -B tools/gen12_release_authority.py encode-template --request <out>/r12b-request.json \| gh secret set ARDA_GEN12_RELEASE_TEMPLATE_ZLIB_B64 --repo Byron2306/arda-pq-witnesses --env arda-release-authority; gh variable set ARDA_RELEASE_APPROVED_COMMIT --body <merge sha>; ARDA_RELEASE_ENABLED=true | variables set | re-set the template from ~/arda-gen13-prep/out/r12-request.json and TEMPLATE_PIN back to ae01a888 (revert PR) | none |
| S1 | S (Byron's explicit go) | gh workflow run arda-release-gen12-continuity.yml --ref main --repo Byron2306/arda-pq-witnesses, then approve the arda-release-authority environment; afterwards ARDA_RELEASE_ENABLED=false | artifact arda-gen12-boot-continuity-signature | an unused signature is inert (the host only trusts what R2 installs); the old 8af1964a envelope stays valid until 5 Jan 2027 | **one Ed25519 signature with the gen12 release key.** No CF leaf, no HSS, no Rekor |
| B3 | B | gh run download <run> -n arda-gen12-boot-continuity-signature -D <out>; python3 -I -B tools/gen12_release_authority.py assemble --request <out>/r12b-request.json --receipt … --public-key <copy of the installed release-public.pem> --public-key-sha256 <pin> → <out>/r12b-deployment.signed.json; verify offline (signature, r13_policy == a032e84c, all other fields == 8af1964a's) | NEW_DEPLOYMENT_SHA printed | — | none |
| R1 | R | sudo bash ~/arda-gen13-prep/40-verify-and-install-envelope.sh <out>/r12b-deployment.signed.json (same manifest_id, 569 artifacts and BPF object as 8af1964a; the script verifies key pin, signature, artifacts and ledger binding, backs up the profile and repoints production-profile.json). **Review it before running:** it was written for the 6 Dec re-measure | "verified" plus the profile backup path | restore production-profile.json from the backup the script prints | none |
| R2 | R | install <out>/approved-pcrs.json (143d8818…) where the r13_observer config points (#13; locate first) and regenerate the phase4/os-grade local baseline (#14). Back up both | sha256 printed | restore the backups | none |
| R3 | R | **reboot**; choose GRUB "Valinor TPM log-budget test" | new boot_id | boot with the old profile backup restored (R1 rollback) and reboot | none |
| B4 | B | python3 g15-00-pcr-gate.py --approved <out>/approved-pcrs.json --wait 150; check /run/arda/ring0-restore.json deployment_sha256 == NEW_DEPLOYMENT_SHA (read as root if needed: R) | PCR_GATE_PASS on all 7 (PCR 11 = bc686839 again, because the row is still gen14) | — | none |
| → | | continue with the REDO (section 4) on this boot | | | |

Nothing done on boot d0f52269 that is boot-bound survives R3. Only do the boot-independent steps (B0–B3, P1–P3, S1, R1, R2)
on d0f52269, and start the REDO after R3.

## 4. How it slots into the REDO runbook (ahead of the reseal)

The order becomes: §3 steps → R3 reboot → REDO step 0 (PCR gate against the **new** approved-pcrs.json) → I, C, G4 → reseal
with these changes:

1. Draft request (before g15-40): deployment.r13_policy_sha256 = a032e84c… and live_prior.deployment_sha256 =
   NEW_DEPLOYMENT_SHA (re-derive live_prior on the new boot, as the REDO already does). g15-40 then seals a request whose
   target deployment matches the live boot deployment on every BASELINE_FIELD.
2. gen15_common.G12_DEPLOYMENT_SHA256 → NEW_DEPLOYMENT_SHA, or pass g15-41 --deployment-sha256 NEW_DEPLOYMENT_SHA. The
   context then binds the new boot deployment. rekor_policy is unchanged.
3. Q1 (g15-60 rebind): copy <out>/approved-pcrs.json into providers/public-r13/ before SHA256SUMS / REVIEWED_SOURCE_FILES
   are regenerated. github.json, hf.json and the CF release config (g15-61/62) inherit the a032e84c pins from the sealed
   request.
4. g15-50: install approved-pcrs.json from OUT with expected sha 143d8818… instead of copying the gen14 file (code change, B,
   before the run). Everything else in g15-50 is unchanged.
5. g15-66 collector repo and X pre-steps: unchanged in form. The permit PLAN/CONTEXT/BOOT variables come from the new
   g15-41 as already written.
6. After X: K on the same boot, then **K+** (section 2 recommendation) before any reboot.

## 5. Offline tests (done, all green)

* tests/gen15-admission/test_gen15_pcr11_rebaseline.py, using the witness tree's r13_v2:
  - PCR 11 = chain(gen14 row 3ba2eecd…, ARDA-POLICY-V1@1.1.0) = bc686839…
  - real AK: old set → b3e9b811…, new set → a032e84c…; the new file's sha is 143d8818…
  - new set == current-boot values on all 7 PCRs; old set differs only on 11
  - a disposable-AK TPM quote of the current boot passes verify_quote under the new set, is refused PCR_POLICY_MISMATCH under
    the old set, a quote with the old PCR 11 is refused under the new set, and each single-PCR change is refused
  - any other row (as after gen15) gives another PCR 11 and another policy
  - the out/ summary matches
* tests/gen15-admission/test_gen15_pcr11_worker.test.mjs, using the unchanged verifier.mjs (worker code) with a disposable
  signer and token:
  - with the real new R13_ENROLLMENT, the worker's challenge carries policy_sha256 a032e84c… (old → b3e9b811…)
  - current-boot quote → 200 PASS; old set vs current quote and new set vs old-PCR11 quote → PCR_POLICY_MISMATCH

## 6. Open points / blockers

* #13 and #14 sit in root-only config, so their exact paths need a root read.
* 40-verify-and-install-envelope.sh is assumed reusable for a same-manifest re-sign. It has not been dry-run (root).
* S1 needs the gen12 release authority enabled again for one run, which is Byron's call.
* gen16: the C design (derive from the signed row) should be written before the next activation.
