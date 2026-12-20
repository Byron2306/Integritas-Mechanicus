# ARDA gen16 clean-room reproduction bundle

Offline, 0-spend reproduction of the independent cryptographic verification of the Lenovo ARDA gen16
public artifacts for boot `c936fe08-7699-44ab-958e-26989d7c0979`, plus the admission-tier failure matrix.

## Contents

- `independent_verifier.py` - copy of `../independent_verifier.py` (stdlib + `cryptography`; shells out to `openssl` and, if present, `tpm2_checkquote`).
- `artifacts/` - exported copies of public, non-secret artifacts, laid out like `/`:
  - `var/lib/arda/verifier/latest-verdict.json` - Acer remote-verifier signed verdict (Ed25519).
  - `var/lib/arda/attestation/latest/` - readable attestation files. The raw quote/signature/PCR/AK files
    (`04_tpm_quote*.bin`, `03_ak_public.pem`, ...) are root-only (0660) on Lenovo; the same bytes are embedded
    base64 in `07_sovereign_attestation.json`, and their SHA-256 values are checked against its `file_hashes`.
  - `var/lib/arda/transparency/boot-c936fe08-....json` - boot transparency receipt with the Rekor v2 bundle.
  - `etc/arda/verifier/verifier-key.pub.pem` - pinned verifier public key.
- `artifacts-extra/public-commitment.json` - the exact bytes the Rekor workflow signed (GitHub Actions artifact of run 50576590849).
- `trust/` - pinned public trust anchors (see `../trust/PINS.md`).
- `verify.sh` - runs checksum verification, the verifier, its unit tests and the admission matrix.
- `.github/workflows/arda-independent-verify.yml` - manual (`workflow_dispatch`) CI job. GitHub only runs workflows
  from the repository root `.github/workflows/`; this file has not been copied there and no workflow was dispatched.

## Pinned tool versions used for the recorded results

| Tool | Lenovo (recorded run) | Notes |
|---|---|---|
| Python | 3.13.5 | |
| cryptography | 43.0.0 | |
| OpenSSL | 3.5.7 | SLH-DSA-SHA2-192s requires OpenSSL >= 3.5 |
| tpm2_checkquote | 5.7 | optional; required with `--require-checkquote` / `verify.sh --live` |
| node | v24.x | only for the Cloudflare refusal probe and CF route tests; gcc for the HSS test signer/verifier |

## Run

```bash
bash gen16/qualification/repro-bundle/verify.sh            # exported artifacts
bash gen16/qualification/repro-bundle/verify.sh --live     # live Lenovo paths (tpm2_checkquote required if installed)
```

Expected: `REPRO_VERIFY_PASS`. Every negative case in the report must say `Rejected: YES`, and the fuzz
rounds must show 0 accepted.

## What is verified

1. Signed verdict: Ed25519 signature against the pinned verifier key, request_digest v2 recomputation, binding to the attestation bundle.
2. TPM quote: TPMS_ATTEST parse (magic, type, extraData = nonce, PCR selection, PCR digest), PCR digest recomputed from the
   tpm2-tools PCR blob and from the PCR values, AK name, RSASSA-SHA256 quote signature (openssl + cryptography), `tpm2_checkquote`.
3. EK chain: EK certificate -> device EKICA -> AMD Pluton factory ICA -> Microsoft Pluton Policy CA A -> pinned Microsoft Pluton Root CA 2021 (`32ab5fe7...`).
4. Rekor v2 bundle: canonical commitment SHA-256, public-commitment wrapper digest, Fulcio leaf identity and chain to the
   Sigstore trusted root, Fulcio signature over `public-commitment.json`, hashedrekord body, RFC 6962 inclusion proof,
   checkpoint log signature (Ed25519), embedded SCT, RFC 3161 timestamp, and the Sigstore TUF chain authenticating `trusted_root.json`.

The four checkpoint witness cosignatures are listed but not verified (their keys are not pinned).
