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

* [ ] 1 PCR policy
* [ ] 2 request_digest
* [ ] 3 Acer verifier
* [ ] 4 envelope LAWFUL_FULL
* [ ] 5 AK credential activation
* [ ] 6 ROLLOUT.md
