# Witness enrollment renewal (epoch 1 → epoch 2) — plan and drafted CF route

Status: **investigated read-only and drafted offline. Nothing called, deployed or spent.** No CF worker request
(not even /healthz) was made, no GitHub/HF action ran, no leaf and no Rekor entry was used.

## What expires, and what that blocks

* The current enrollment policy (arda.pq.enrollment.v1, epoch 1, installed at /etc/arda/gen14-admission/enrollment.json,
  root-only, sha pinned in approved-context.json) expires **Wed 16 Dec 2026 14:52 SAST**. assemble() in
  arda_quorum/enrollment.py always sets expires_at = issued_at + 30 days.
* After that, every vote path refuses: the CF release worker's validateReleaseConfig → window(policy) fails →
  CF_RELEASE_NOT_CONFIGURED; the GitHub/HF review code and the host's activate() check the policy window as well.
* **Nothing in renewal needs the old policy to be unexpired.** GitHub/HF renew_existing.py check only the new ceremony;
  finalize_enrollment.py checks only the new ceremony and the three new registrations; the drafted CF route checks the
  old ceremony read-only (configuration(...,{readOnly:true}) skips its window) and the reviewed hash of the previous
  public registration. So 16 Dec 14:52 is a deadline only for a witnessed action under epoch 1 (none is planned: gen15
  admission needs generation-15 witness code first). Renewal can run before or after it.

## What renewal requires (from the code)

1. One fresh ceremony (arda.pq.enrollment_ceremony.v1, 24 h window, new nonce, the same image digest and identities).
2. Three public registrations bound to that ceremony, signed with the EXISTING keys:
   * GitHub: candidate branch workflow arda-pq-enroll.yml (= providers/github/arda-pq-renew.yml), variables
     ARDA_EXISTING_KEY_RENEWAL_ENABLED / ARDA_APPROVED_RENEWAL_COMMIT / ARDA_APPROVED_RENEWAL_REF, key d6aaed60….
   * Hugging Face: Space commit with tools/renew_existing.py + providers/hf/Dockerfile.renewal, public variables
     ARDA_RENEWAL_CEREMONY_JSON / ARDA_ALLOW_EXISTING_KEY_RENEWAL / ARDA_RENEWAL_EXPECTED_KEY_SHA256, key 41750e29…,
     then hf-client. (Both already exist: docs/EXISTING_KEY_RENEWAL.md.)
   * **Cloudflare: no existing route.** /v1/enroll-cf with a new ceremony refuses with CACHED_REGISTRATION_BINDING
     (cloudflare/hss-enrollment.mjs line 74; no leaf spent). /v1/replace-orphaned-key requires expected_next_leaf === 1
     and would retire the key; the enrolled key is at next leaf 7, so it can't be used, and it would change the key anyway.
3. tools/finalize_enrollment.py --epoch 2 inside the same 24 h window → new enrollment.json (epoch 2, 30 days) plus
   provider config files. NOTE: finalize also validates and binds the staging request it finds at
   inputs/generation14-staging-request.json (gen15 tree: inputs/generation15-staging-request.json) into hf.json/
   github.json (stage_request_sha256). The POLICY itself has no stage binding: renew the policy now with the current
   tree; rebind the provider configs to the sealed gen15 request later (the g14-60 "rebind witnesses" step, gen15 port
   not yet written — see runbook B5).
4. Host: a new approved context with enrollment_sha256 = sha256(new enrollment.json) (g15-41 --enrollment-sha256), and
   /etc/arda/gen15-admission/enrollment.json installed by g15-50. The CF release config's ARDA_CF_ENROLLMENT_JSON and the
   HF/GitHub configs carry the new policy.

## The drafted CF route (this directory)

* cloudflare/hss-renewal.mjs — renewExisting(): re-registers the ACTIVE enrolled HSS key under the fresh ceremony.
  - Spends **exactly one leaf, the key's next leaf (7)**, through the existing GuardedHssSigner (external GitHub burn
    marker first, then sign, then one atomic commit of the advanced key + the new public registration).
  - Request (canonical JSON, setup token): action renew_existing_cloudflare_key, ceremony_sha256 (the new configured
    ceremony), config_sha256, expected_key_sha256, expected_next_leaf, old_ceremony (the epoch-1 ceremony object),
    old_registration_sha256 (sha256 of the canonical cached registration Byron reviewed).
  - Explicit per-ceremony enable: env ARDA_CF_ALLOW_EXISTING_KEY_RENEWAL must equal the new ceremony's sha256.
  - Refuses: wrong key/counter/old ceremony/old registration, same ceremony, a quarantined key, a leaf-0 key, outside
    the ceremony window. No key generation, no reset, no rotation, no vote. Votes, nonces and review_epoch are kept.
  - Idempotent replay of the same request returns the committed result without signing (receipt renewal/<request sha>).
  - The previous registration is archived as registration-history/<old ceremony sha>.
  - A refusal before the burn leaves a retryable re-bound key; a failure after the burn quarantines the key
    (existing signer behaviour; operator review).
* make_cf_gen15.py — applies the route wiring (hss-enrollment.mjs, providers/cloudflare/worker.mjs) and the gen15 stage pin
  (release-config.mjs expected.generation 14 → 15, fixture ported) to a SCRATCH copy of the CF deploy repo;
  cf-gen15.patch is its output against candidate/cloudflare-hss-v5-20261115 @ 98ded8f.
  The deployed bundle ~/arda-cf-hss-v5.XXzqCEWF/arda-cf-hss-v5 has byte-identical runtime files to that commit
  (checked; only test-only files are absent from the bundle), and the Wasm is unchanged (config wasm_sha256 still valid).
* Tests (node 24, offline, on a scratch copy + the deployed build/ Wasm):
  - hss-renewal.test.mjs: 9/9 pass.
  - full cloudflare/*.test.mjs: patched 95/98, baseline 86/89. The same 3 tests fail on the UNPATCHED baseline too
    (real-Wasm/native-verifier tests: "real Wasm key generation…", "enrollment Worker core produces a real
    Python-verifiable HSS registration", "real HSS release vote verifies natively…") — pre-existing, environment.

## Leaf accounting (CF HSS H10 = 1024 leaves)

| leaf | use |
| --- | --- |
| 0 | original registration (Nov) |
| 1–6 | gen14 rehearsals/votes (as recorded in the gen14 run) |
| **7** | **epoch-2 renewal registration** (this plan) |
| **8** | **gen15 admission vote** (NEEDS BYRON'S GO) |

So the gen15 admission spends leaf 8 (not 7) if renewal goes first, plus one Rekor entry. A failed collect attempt costs
at most one more leaf and one more Rekor entry, as in gen14.

## Ordered steps (Byron; all NOT RUN)

See ROOT-RUNBOOK-GEN15.md section W for the exact commands. In short: review cf-gen15.patch → deploy the patched worker
with the new ceremony config and the per-ceremony enable (wrangler, keep-vars) → GitHub renewal run → HF renewal Space
commit + hf-client → CF /v1/renew-existing-cf (spends leaf 7) → verify all three records → finalize_enrollment --epoch 2
inside the 24 h window → unset the enable variables.
