# Arda Strengthening — Upstream Integrations Implemented

**Date:** 2026-12-21 · **Branch:** `arena/270dd857-integritas-mechanicus`
**Companion analysis:** `COMPARISON_ARDA_VS_KEYLIME_SPIRE_TETRAGON_COSIGN.md`

This change takes the best mechanism from each of Keylime, SPIRE, Tetragon and
Cosign and wires it into the lane Arda already had, plus closes the fail-open
paths found in the audit. All new behaviour is covered by
`arda_os/backend/tests/test_hardening_integrations.py` (14 tests, passing).

---

## Round 2 (2026-12-21): KubeArmor / Falco / Tracee / Fulcio / in-toto / Fleet

Same treatment — mechanism borrowed, fail-closed, tested
(`arda_os/backend/tests/test_upstream2_integrations.py`, 9 tests):

| Upstream | Mechanism taken | Arda implementation |
|---|---|---|
| kubearmor/KubeArmor | Declarative host policies: process/file/network/capability/device restrictions + per-section default posture (block/audit) + allow-lists; compiled to enforcement | `services/kubearmor_policy.py` (`KubeArmorEngine.evaluate`, `compile_to_tracing_policy()` → Tetragon TracingPolicy JSON for the round-1 engine) + sample `config/kubearmor/host_policy.json`; kernel floor in BPF (below) |
| falcosecurity/falco | Rules language: macros/lists/rules with `condition` expressions, `append:` tuning, priorities, `%field` output | `services/falco_rules.py` (tokenizer/parser/evaluator subset; loud errors on unsupported syntax) + `config/falco/arda_default_rules.yaml` |
| aquasecurity/tracee | Event normalization + enrichment (/proc parent/exe, binary hashing) + MITRE-mapped signature detections → sinks | `services/tracee_pipeline.py` (`normalize_event` emits Tracee schema + Falco dotted fields; `SignatureEngine`; `MemorySink`/`JsonlSink`); wired into `kernel_audit_tailer.py` (`event_pipeline=` arg) |
| sigstore/fulcio | 10-minute code-signing certs bound to OIDC identity (email/sub/issuer), CSR-keyed, issuance logged to transparency log | `services/fulcio_ca.py` (RS256 OIDC JWT vs JWKS, ≤10-min cert issuance, hash-chained log + inclusion proofs); identity pinning for Cosign bundles: `cosign_verification.verify_fulcio_certificate_identity` |
| in-toto/in-toto | Signed layouts (functionaries/thresholds/artifact rules) + signed links; MATCH chaining across steps | `services/intoto_attestation.py` + CLI `backend/scripts/intoto_chain.py` (`record`/`verify`) for the Valinor build lane (source → kernel → UKI → ISO) |
| fleetdm/fleet | Scheduled osquery packs with intervals/platforms + distributed results + host vitals | `services/fleet_queries.py` (collectors: system_info/users/processes/listening_ports/software_packages/uptime; `FleetAgentCore.run_pack` scheduler; `host_vitals()` for attestation evidence) |

**BPF (KubeArmor kernel floor, `arda_physical_lsm.c`):** new
`lsm/file_permission` and `lsm/socket_connect` hooks — in lockdown mode
writes and outbound connects are denied in-kernel (deny reasons 9/10,
ringbuf events), so the posture floor holds even if userspace is
compromised. **Loader fix (`arda_lsm_loader.c`):** previously attached
only the *first* program in the object; now attaches every program
(`bpf_object__for_each_program`) and destroys all links on shutdown —
without this, hooks 2..n would have silently never been enforced.

Operator notes: rebuild the BPF `.o` on a host with clang/libbpf (same
as round 1 — the sandbox has no clang); load
`config/kubearmor/host_policy.json` and `config/falco/arda_default_rules.yaml`
via the engines above; issue Fulcio certs only against an OIDC issuer
whose JWKS the verifier pins.

---

## What was integrated, from where

### 1. Keylime → continuous off-box verifier + measured-boot replay
*Mechanism borrowed: the Verifier (not the prover) challenges, verifies and
replays; secret release only on continued pass.*

- **`backend/services/continuous_verifier.py`** (new) — `ContinuousVerifier`:
  issues one-time expiring nonces; verifies evidence by re-running
  `tpm2_checkquote` **in the verifier** (`verify_quote_locally`); compares
  PCRs to baseline; on failure invokes `on_failure` (Arda use: advance the
  kernel generation to quarantine). `run_once(evidence_provider)` is the poll
  loop shape for both pull and push transports.
- **`backend/services/measured_boot_replay.py`** (new) — real TCG2
  `binary_bios_measurements` parser + PCR-extend replay
  (`parse_tcg2_event_log`, `replay_pcrs`, `verify_replay`). This is the
  Keylime MBA/elparsing idea: recompute PCRs from the log, don't trust
  final values.
- **`boot_eventlog_reader.py`** — now really parses the securityfs log via
  the module above. Missing/unparsable log → empty list (fails closed
  downstream). Mock records are only available behind
  `ARDA_ALLOW_MOCK_EVENTLOG=1` on non-Linux dev hosts, and are never
  labelled real.
- **`phase4_attestation_gate.py`** — removed the shortcut that trusted a
  prover-embedded `quote_verification.ok`. The gate always re-verifies.
- **`phase4_secret_release.py`** — sealed bundles are now **AES-256-GCM**
  (`arda.phase4.sealed_secret.v2`, fresh 12-byte nonce, AAD-bound to
  purpose+manifest). The old v1 scheme XORed with a repeating 32-byte
  keystream; v1 bundles are **denied by default** (migration opt-in:
  `ARDA_ALLOW_LEGACY_SEALED_BUNDLES=1`, then re-seal and unset it).

### 2. SPIRE → attested workload identity (SVIDs, not strings)
*Mechanism borrowed: node+workload attestation → short-lived X.509-SVIDs
with selector-based registration.*

- **`backend/services/spire_identity.py`** (new) — `validate_x509_svid`
  (SAN SPIFFE-ID extraction, expiry enforcing, chain validation against a
  trust bundle), `workload_selectors(pid)` mirroring SPIRE's unix
  (uid/user/gid/path/sha256) and systemd (unit/fragment) attestors from
  `/proc`, and `match_registration_entry` for selector→SPIFFE-ID entries.
- **`backend/services/identity.py`** — new `register_workload_from_svid()`:
  identity is registered **only** from a validated SVID (ID from cert SAN,
  fingerprint from the cert, expiry from the cert). The legacy
  trust-score registration remains but is explicitly not equivalent.
- Deployment shape: run SPIRE Agent on the host (`tpm_devid` node
  attestation + `unix`/`systemd` workload attestors); services fetch SVIDs
  via the Workload API; project SVID→cgroup at manifest activation so the
  BPF generation map means "*this attested workload*", not any process in
  a cgroup.

### 3. Tetragon → policy language + ring-buffer sensor events
*Mechanism borrowed: declarative TracingPolicy selectors/actions and
structured, loss-accounted kernel events.*

- **`backend/services/tracing_policy.py`** (new) — Tetragon-vocabulary
  `TracingPolicyEngine` (JSON, or YAML if PyYAML present): `matchBinaries`,
  `matchArgs` with In/Equal/Prefix/Postfix/Contains/Re/Glob, actions
  `Post`/`Sigkill`/`Override`, and `rateLimit` (`1m`, `30s`, …).
- **`kernel_audit_tailer.py`** — optional `tracing_policy_engine` evaluates
  every audit EXECVE/SYSCALL event; the decision rides in the payload.
  The synthetic mock stream now requires `ARDA_ALLOW_MOCK_AUDIT=1`.
- **`backend/services/bpf/arda_physical_lsm.c`** — two changes:
  1. **`fsverity_strict` now requires `FS_VERITY_FL`** on the inode
     (deny reason 8) before the measured-exec map is consulted. Once
     verity is enabled the kernel makes the file immutable and
     hash-verified against the enrolment Merkle root, closing the
     in-place-modification TOCTOU on enrolled inodes.
  2. **Ring-buffer deny events** (`arda_events`, 256 KiB): every veto emits
     a structured `arda_audit_event` (ts, pid_tgid, reason, inode/dev,
     mode, comm), consumable by the gen18 ringbuf consumer schema.
- **`backend/services/fsverity_measurer.py`** (new) — the concrete
  `FsverityCliMeasurer` implementing the previously protocol-only
  `VerityDigestMeasurer` (`fsverity digest` → `(alg_id, hex)`), wired via
  `arda_kernel_projection.default_verity_measurer()`. Missing tool/verity
  → `FsverityMeasureError` (fail-closed).

### 4. Cosign/Sigstore → fail-closed bundle verification
*Mechanism borrowed: keyless/KMS signing with offline-verifiable bundles;
verification pins identity+issuer or key, never auto-accepts.*

- **`backend/services/cosign_verification.py`** (new) — single doorway:
  `verify_blob_with_bundle` (`cosign verify-blob --bundle …`, identity and
  issuer must be pinned together; missing tool → **deny**, with only a
  loudly-named `allow_missing_tool_insecure` dev override), `sign_blob`
  for the build lane, `inspect_bundle` (diagnostics only).
- **`attestation_service.py`** (backend) — a Sigstore envelope whose bundle
  is merely *structurally* present now reports
  `verified: False / sigstore_cryptographic_verification_unavailable`
  instead of `True`. The HMAC fallback secret is no longer a hardcoded
  literal: set `ARDA_ATTESTATION_SECRET` (from sealed material), otherwise
  an ephemeral per-process secret is used with a warning.
- **`arda_launcher.py`** (both copies) — removed the host-side mock that
  auto-authenticated Cosign off `/opt/arda`; `unseal_root_of_law()` now
  denies on missing/failing `tpm2_pcrread` or zero PCR7. Dev bypass is
  exactly one loud env var: `ARDA_INSECURE_HOST_MOCK=1`.
- **`formation_manifest.py`** (both copies) — removed the hash-as-signature
  lane and the hardcoded legacy-sentinel acceptance. The pinned root
  RSA-PSS verification is now the only path. (The shipped
  `formation_manifest.signed.json` has a real 344-char RSA signature and
  still loads — verified.)

### 5. Secrets hygiene (all four upstreams agree: keys never live in git)
- Removed from the tree: `arda_uki_priv.key` (×2), `node_identity.key` (×2);
  `.gitignore` now excludes `*.key`, `*.pem`, `ak.priv`, etc.
- `node_identity_service.py` — key files are created atomically `0600`
  (no briefly-world-readable window) and encrypted at rest when
  `ARDA_NODE_KEY_PASSPHRASE` is set (load supports both).
- `arda_os/requirements.txt` — declares `cryptography` (already imported
  tree-wide) and `pyyaml`.

---

## ⚠️ Required operator actions (breaking changes)

1. **Rotate the UKI and node keys — mandatory.** Removing files from HEAD
   does not un-publish them: clones/history already exposed
   `arda_uki_priv.key`. Generate a new UKI signing key inside a TPM/HSM
   (or Cosign KMS key), re-sign the UKI, re-enrol via MOK, and mint a fresh
   node identity. Treat the old UKI key as compromised.
2. **Rebuild the BPF object** (the committed `.o` predates this change;
   no `clang` was available in the audit sandbox):
   ```bash
   sudo clang -O2 -target bpf -c arda_os/backend/services/bpf/arda_physical_lsm.c \
       -o arda_os/backend/services/bpf/arda_physical_lsm.o
   ```
   Then restart `arda_lsm_loader` and re-run the denial gauntlets.
3. **Enable fs-verity on strict-mode executables** (`fsverity enable <file>`;
   note: files become immutable) or strict mode will deny them with
   reason 8 (`FSVERITY_NOT_ENABLED`) — by design.
4. **Re-seal secret bundles** to schema v2 with `build_sealed_bundle()`.
   Migration window: `ARDA_ALLOW_LEGACY_SEALED_BUNDLES=1`, re-seal, unset.
5. **Set `ARDA_ATTESTATION_SECRET`** from sealed/KMS material for
   restart-stable envelope verification (otherwise ephemeral per-process).
6. **Install the CLIs** the verifiers shell out to: `cosign` (or `sigstore`),
   `tpm2-tools`, `fsverity` (fsverity-progs). Missing tool = deny.
7. Know the dev-only bypasses (all default **off**):
   `ARDA_INSECURE_HOST_MOCK=1`, `ARDA_ALLOW_MOCK_EVENTLOG=1`,
   `ARDA_ALLOW_MOCK_AUDIT=1`, `ARDA_ALLOW_LEGACY_SEALED_BUNDLES=1`.

## Testing

```bash
pip install cryptography pyyaml pydantic pytest   # + flask/aiohttp for full tree
python3 -m pytest arda_os/backend/tests/test_hardening_integrations.py -q   # 14 passed
cd arda_os && python3 -m pytest backend/tests/ -q --ignore=backend/tests/gauntlets
# 52 passed; 3 pre-existing failures untouched by this change
# (test_quantum_security_service ×2, test_score_observation_spam_attack)
```

Pre-existing breakage noted, not introduced here:
`arda_os/tests/test_invariants.py` imports a nonexistent `backend.services.ledger`.

## Suggested follow-on deployments (next steps, in order)

1. Stand up `ContinuousVerifier` on a second trusted host/VM (or run Keylime
   itself with an Arda mb/runtime policy); wire `on_failure` → advance
   kernel generation to quarantine; periodic polling with verifier nonces.
2. Deploy SPIRE Server+Agent (`tpm_devid` after LDevID provisioning;
   `unix`+`systemd` attestors); swap `TokenBroker` principals to SVIDs.
3. Sign UKI/kernel/BPF objects/policy/ISO with `sign_blob` (private
   Sigstore or KMS key) and verify bundles in the loader/build path with
   pinned identity+issuer; add SLSA attestations at ISO build time.
4. Optionally run Tetragon in host mode as the sensor plane feeding the
   same telemetry chain; keep Arda's LSM as the admission plane.
5. Collapse the duplicated `arda_os/*.py` ↔ `backend/services/*.py` trees
   and add CI running the test suite above on every PR.
