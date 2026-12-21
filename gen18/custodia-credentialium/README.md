# CUSTODIA CREDENTIALIUM — Gen18 + PROBATIO-R24 HeadAuth × Wave 1–4 Binding

Offline qualification package that (1) implements the Gen18 **CUSTODIA CREDENTIALIUM**
system credential custody module and (2) binds the PROBATIO-R24 Crystal Compute
`HeadAuth` admission gate directly against the **actual** ARDA Gen18 Wave 1–4
modules in this repository (`zero_mocked_rules: true`).

## Background: INCIDENTIA I (20 Dec 2026)

Live routine quorum fell to Acer-only for five consecutive collection failures when
the Hugging Face bearer token was missing and the collector fell back to the personal
cache `~/.cache/huggingface/token`. CUSTODIA CREDENTIALIUM removes that fallback.

## Files

- `custodia_credentialium.py` — system-owned credential root contract
  (`/etc/arda/credentials` in production, parameterised in offline tests): `0700`
  non-symlink directory, `0600` regular file, owner check, `O_NOFOLLOW` + `fstat`
  TOCTOU guard, unconditional personal-cache refusal, revocation/freshness checks,
  atomic rotation (`mkstemp` + `0600` + `fsync` + `os.replace` + directory `fsync`)
  with rollback-safe backup stamp and audit event, and fail-closed 2-of-2 witness
  credential gate (never downgrades to 1-of-2).
- `test_custodia_credentialium.py` — unit + adversarial tests, including replay of all
  five non-green INCIDENTIA I scenarios and atomic rotation recovery/rollback.
- `gen18_wave1_4_headauth_bind.py` — 22-case integration suite wiring HeadAuth to:
  - Wave 1 `gen18/audit-ringbuf/arda_ringbuf_consumer.py` + `gen16/foedus-sophia/foedus_evidence_archive.py` (NT-03 loss, exactly-once dedup)
  - Wave 2 `gen18/quorum-state/arda_quorum_state_writer.py` (56-byte ABI, round_id generation resolution)
  - Wave 3 `tests/FOEDUS-PROJECTION-R1/foedus_projection.py` + `gen18/ipe-floor/` (SERAPH non-expansion)
  - Wave 4 `gen18/portable-proofs/` (RATS/EAT, C2SP tlog-tiles, clean-room verifier)
- `evidence/` — `GEN18_BIND_REPORT.json`, `SHA256SUMS`, and exported Wave 4 public
  proof files (signed EAT bundle with ephemeral test key; tlog tiles + checkpoints).
  No private keys are included.

## Run (from the repository root)

```bash
cd gen18/custodia-credentialium
python3 -IB -m unittest discover -s . -p "test_custodia_credentialium.py" -v
OUT=$(mktemp -d)
GEN18_BIND_OUT="$OUT" python3 -IB gen18_wave1_4_headauth_bind.py
(cd "$OUT" && sha256sum -c SHA256SUMS)   # run from this directory
# Verify the committed evidence (paths are relative to this directory):
sha256sum -c evidence/SHA256SUMS
sha256sum evidence/SHA256SUMS   # master seal
```

The Wave 1–4 sources are resolved automatically from the enclosing repository.
Set `GEN18_ABI_SO=/path/to/libarda_gen18_abi.so` to additionally cross-check the
optional compiled 56-byte ABI library; without it the ctypes layout check still runs.

## Scope flags

`execution_authority: "NONE"`, `production_changes: false`,
`hardware_attestation: false`, `bpf_enforcement: "UNKNOWN"`,
`soak_disturbance: false`. Strictly offline: no BPF loads, no live ARDA paths,
ephemeral test tokens and ephemeral Ed25519 keys only.
