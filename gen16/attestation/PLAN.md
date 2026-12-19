# gen16 — PCR enforcement and Acer verifier hardening (branch only)

Branch `foedus-gen16-attestation` off `foedus-gen15-deployment` (9de5045). Nothing here is installed. Byron merges and
runs ROLLOUT.md. Layout follows gen15/gradefix:

* `src/` — byte-exact copies of the live files this work changes (SOURCE.sha256). The postboot gate copy is the deployed
  gen15 gate-fix v2 (sha a19a7090…).
* `patched/` — gen16 versions of those files plus new modules.
* `policy/` — PCR policy (which PCRs, which baseline, pre-approved candidates).
* `tools/` — secret scan, commit helper, PCR prediction.
* `tests/` — `python3 -m unittest discover -s gen16/attestation/tests -v` (no root, no TPM, no network).

## Pieces (priority order)

1. PCR set from policy, not hard-coded (gate :198, :210, :273, :408; live capture PCR_SELECTION :60), target 0,1,4,7,8,9,11,
   plus predict-and-pre-approve for kernel/grub updates.
2. Signed request_digest covering PCR values, quote, nonce, AK name, EK SPKI hash, boot id.
3. Acer side: verifier-issued nonce (postboot :1078), verifier-run checkquote, EK chain check, verifier-pinned baseline
   (postboot :552 stops being trusted), signing-key recommendation.
4. LAWFUL_FULL in the envelope (attestation_service.py:59-66).
5. AK MakeCredential / ActivateCredential binding.
6. ROLLOUT.md with logging, snapshotting root commands and rollback stamps.

Status of each piece is kept at the bottom of this file.

## Status

* [x] 1 PCR policy (1a `8b17c85`, 1b `fa0f8e3`)
* [x] 2 request_digest v2 (`199fef4`)
* [x] 3 Acer verifier (`f2e05de`); signing-key recommendation: `SIGNING-KEY.md` (keep `arda-lenovo-r13-20261015`, f962e15b)
* [x] 4 envelope LAWFUL_FULL (`09e7bae`): `_get_boot_context()` measures with the evidence bundle's quoted PCRs
* [x] 5 AK credential activation, Lenovo side (`62f7f43`): `ak_credential_client.py`, capture nonce hook, post-boot wiring
      behind `ARDA_GEN16_VERIFIER_SESSION=1`
* [x] 6 ROLLOUT.md + `rollout/g16-*` scripts (verify-only / dry-run / apply / post-check / rollback, snapshots, rollback stamp)

Known follow-ups: the fs-verity measured-file replacement procedure for g16-20 is Byron's admission step; the Acer's
live file shas and baseline location were not inspected (no Acer access), so g16-30/31 verify them on the Acer first.
