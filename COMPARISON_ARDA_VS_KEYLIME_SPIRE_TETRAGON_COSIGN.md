# ARDA vs. Keylime · SPIRE · Tetragon · Cosign

**Date:** 2026-12-21 · **Arda base audited:** `main@90c30c7` (branch `arena/270dd857-integritas-mechanicus`)
**Upstreams checked live 2026-12-21:** [keylime/keylime](https://github.com/keylime/keylime) ·
[spiffe/spire](https://github.com/spiffe/spire) · [cilium/tetragon](https://github.com/cilium/tetragon) ·
[sigstore/cosign](https://github.com/sigstore/cosign)

> **Question asked:** compare the Arda Integritas Mechanicus system to those four repos and look for
> weaknesses in Arda that these systems can strengthen.
>
> **Short answer:** Arda's *composition* is genuinely unique — constitutional policy + Sophia advisory
> layer + BPF-LSM exec gate + TPM evidence + Valinor kernel + live ISO in one chain of authority.
> None of the four does that whole stack. But in each of the four lanes, the upstream system is
> deeper, continuously operating, and battle-tested where Arda is one-shot, single-host, or — in
> several places this audit found — implemented as a protocol/mock/fallback instead of the
> mechanism its name claims. The fastest strengthening path is not replacing Arda; it is adopting
> each upstream's *core mechanism* into the lane Arda already has.

---

## 1. Executive verdict

| Lane | Arda today (as audited in code) | Upstream mechanism that exposes the gap |
|---|---|---|
| **Remote attestation** | One-shot, same-host TPM quote capture; verifier runs on the prover host; nonce often locally generated; boot-log reader returns mock records | **Keylime:** off-box Verifier continuously polls a Rust Agent, replays measured-boot + IMA logs, releases secrets only on continued pass, revokes on failure |
| **Workload identity** | `spiffe://seraph.local/...` is a formatted string; trust score is points added to self-reported bools; HMAC shared secrets ephemeral per process | **SPIRE:** node attestation + workload attestation → short-lived X.509/JWT SVIDs over the Workload API, auto-rotated, selector-based |
| **Runtime observability / enforcement breadth** | One BPF-LSM hook (`bprm_check_security`, exec only); userspace tailing of `audit.log`; deny telemetry = one counter + one last-deny slot | **Tetragon:** generic kprobe/tracepoint/uprobe `TracingPolicy`, full process-tree events, file/network/cred selectors, `Post`/`Sigkill` actions, structured export |
| **Artifact & policy signing** | RSA-PSS manifests (good) but UKI private key committed to git; DSSE over HMAC with a default secret; Sigstore branch auto-accepts; launcher mock-bypasses Cosign off-host | **Cosign/Sigstore:** keyless Fulcio identity certs + Rekor transparency + offline-verifiable bundles + SLSA/in-toto attestations |

**The cross-cutting finding is more important than any single row:** Arda repeatedly *names* a
mechanism (`fsverity_strict`, `spiffe_id`, `sigstore`, `ima.enabled`, `verify_envelope`,
`unseal_root_of_law`) whose shipped implementation is a stub, a protocol, a mock fallback, or a
return-`True`. Each instance is documented in §6 with file evidence. Fixing the naming-vs-mechanism
gap is Arda's highest-leverage work, ahead of adding features.

### Priority summary (detail in §7–§8)

| Pri | Action | Borrowed from |
|---|---|---|
| **P0** | Rotate & purge committed private keys (`arda_uki_priv.key` ×2, `node_identity.key` ×2); never commit keys again; TPM-seal or HSM them | Cosign (HSM/KMS/ephemeral), SPIRE (TPM DevID), Keylime (payload keys never leave TPM policy) |
| **P0** | Make the BPF program actually consume fs-verity digests — today `arda_verity_identity_map` is staged by userspace but **never read by the program** | Keylime IMA content-hash model + Tetragon content-based process identity |
| **P0** | Stop trusting embedded verification results (`phase4_attestation_gate` accepts `quote_verification.ok` from the evidence bundle itself) and locally generated nonces | Keylime off-box Verifier |
| **P0** | Replace homebrew secret-release crypto (repeating 32-byte XOR keystream in `phase4_secret_release.py`) with TPM sealing / Keylime-style split-key payloads / KMS AEAD | Keylime secure payload (`u_key`/`v_key`) |
| **P1** | Deploy a real off-box, continuous verifier (pull or push model); bind its signed verdict to kernel projection generations with expiry enforced in BPF | Keylime Verifier/Registrar/Agent |
| **P1** | Replace string SPIFFE IDs with SPIRE Agents issuing SVIDs; bind (cgroup → SPIFFE ID) so the LSM maps generation to *attested workload*, not just a cgroup number | SPIRE node+workload attestation |
| **P1** | Add a Tetragon-class observer plane (or Tetragon itself in host mode) feeding Arda's deny telemetry; move off `audit.log` tailing + `bpf_printk` | Tetragon TracingPolicy + ring-buffer events |
| **P1** | Sign everything with Cosign/Sigstore bundles — UKI, kernel, BPF objects, policy manifests, ISO — and *verify* bundles (never auto-True); private Sigstore for sovereign/offline use | Cosign keyless + bundle + `attest` (SLSA) |
| **P2** | Real measured-boot log replay (TCG2 parser, PCR recomputation) to replace `boot_eventlog_reader` mock; fill the `FIXME_EXPECTED_UKI_PCR11_HEX_HASH` placeholder | Keylime MBA/`elparsing` |
| **P2** | Collapse the duplicated trees (`arda_os/*.py` vs `arda_os/backend/services/*.py`, 51 `* (copy 1).py` files), add CI; Arda currently has **no `.github/workflows`** while all four upstreams live by CI/e2e | All four |

---

## 2. What Arda actually is (audited inventory)

Setting lore aside, the mechanism-bearing core in this checkout is:

1. **Ring-0 exec gate** — `arda_os/backend/services/bpf/arda_physical_lsm.c`: a single
   `SEC("lsm/bprm_check_security")` program. Modes: `audit` (allow), `legacy_inode`
   (`(inode,dev)` ∈ `arda_harmony_map`), `fsverity_strict` (`(cgroup_id, generation, inode, dev)`
   ∈ `arda_measured_exec_map` with `arda_active_generation_map[cgroup_id]`). Plus lockdown map,
   deny counter, and a single-slot last-deny map. Loader: `arda_lsm_loader.c` (libbpf, maps pinned
   under `/sys/fs/bpf/arda`, dir created `0755`).
2. **Measured-identity lifecycle** — `backend/services/measured_identity.py` +
   `arda_kernel_projection.py`: signed manifests, monotonic generation anti-rollback in SQLite
   (genuinely good), staging→activation, duplicate path/digest rejection. The kernel-projection
   module *declares* the intended boundary carefully (“never treats filesystem coordinates as
   proof of content identity”, `arda_kernel_projection.py:5`) — but its
   `VerityDigestMeasurer` and `DetachedSignatureVerifier` are **Protocols with no concrete
   implementation in the repo**, and the live reconciler constructor
   (`create_live_kernel_projection_reconciler`) wires neither a measurer nor verifiers.
3. **TPM evidence** — `phase4_live_attestation.py` (EK/AK creation via `tpm2_createak`,
   `tpm2_quote`, `tpm2_checkquote`), `phase4_attestation_gate.py` (PCR baseline compare, signed
   verdict), `tpm_attestation_service.py` (mock PCRs off-production), `boot_measurement.py`.
   README claims a bare-metal hardware-rooted milestone (2026-07-29/30, Valinor 6.12.96,
   `fsverity_strict` live, generation 112); that is a *repo-recorded claim* this audit cannot
   re-verify from the checkout alone — the code paths below are what a fresh deployment gets.
4. **Identity & tokens** — `identity.py` (SPIFFE-*style* IDs, trust-score arithmetic),
   `token_broker.py` (capability tokens + secret vault, HMAC), `node_identity_service.py`
   (RSA-4096 keypair written to disk with `NoEncryption()`).
5. **Attestation envelopes** — `attestation_service.py`: DSSE-style PAE envelope, HMAC-SHA3-256
   fallback labelled honestly, optional Python `sigstore` signing; `arda_launcher.py` gatekeeper
   with a `cosign verify-blob` path.
6. **Userspace observation** — `kernel_audit_tailer.py` tails `/var/log/audit/audit.log`;
   `kernel_valinor.py` is an older BCC program (kprobes on `execve`/`connect`,
   `sched_process_fork` tracepoint) that **cannot kill before exec** — it observes and then
   sends a signal after the fact, and falls back to “Simulation Mode” without BCC.
7. **Valinor kernel + distribution** — custom kernel config fragment, `ukify`/`sbsign` in
   `distribution/scripts/assemble_artifact_workspace.py`, live-ISO pipeline.
   A newer *probatio/gen18* tree prototypes a ringbuf-based audit consumer, IPE policy,
   quorum state, and portable (RATS/TLog) proofs — promising, but not wired into the mainline
   BPF program (which defines no ring-buffer/perf map at all).

Scale signals: 533 Python files under `arda_os/`, ~211 in `backend/services/` alone, many files
duplicated between `arda_os/` and `arda_os/backend/services/` (the copies have diverged), 51
`* (copy 1)*` files, 3-line `requirements.txt`, no CI. The system is broad; depth per lane is
uneven exactly where the four upstreams are deep.

---

## 3. The four upstreams at a glance

| | Keylime | SPIRE | Tetragon | Cosign |
|---|---|---|---|---|
| **One-liner** | TPM-based remote attestation & secret provisioning (Verifier / Registrar / Agent) | SPIFFE Runtime Environment: attested workload identity (Server / Agent) | eBPF security observability & runtime enforcement | Signing & transparency for containers and binaries (Sigstore) |
| **Trust root** | TPM EK/AK (+ IDevID/IAK), manufacturer cert store | Node attestation (incl. TPM DevID) → Server CA issues SVIDs | Kernel BTF/BPF hooks; data plane it observes | Fulcio short-lived identity certs (OIDC/KMS/key) → Rekor log |
| **Continuous operation** | Verifier polls Agent quotes forever; failure actions + revocation | Agents rotate SVIDs forever; Server TTLs & bans | Sensors stream enriched events forever | n/a (sign-time + verify-time; bundles are offline-verifiable) |
| **Policy surface** | Runtime (IMA) policy DSL + measured-boot policy, both signable (`keylime_policy`) | Registration entries: selectors → SPIFFE ID/DNS/TTL | `TracingPolicy` CRD: matchBinaries/matchArgs/process selectors + actions | Verify flags: key or cert identity+issuer; attestations (SLSA/in-toto predicates) |
| **Maturity signals (2026-12-21)** | CNCF incubating; Rust Agent is now the official agent (Python agent deprecated) | CNCF **graduated**; Cure53-audited | Cilium project; policy library incl. CVE detectors | Sigstore/CNCF; 2.x stable, development moving to `sigstore-go` |

None overlaps Arda's constitutional/policy-interpretation layer (Sophia, Mandos, governance
epochs) — that remains Arda's differentiator and is *not* a weakness. The weaknesses are in the
four substrate lanes below.

---

## 4. Keylime — attestation that never stops, and never grades itself

### What Keylime does that Arda needs

- **Separation of prover and verifier.** A long-lived off-box *Verifier* polls the *Agent*
  (now Rust) for TPM quotes on an interval; the *Registrar* holds EK/AK public keys and vendor
  certs. The measured machine cannot pass itself.
- **Measured boot with log replay.** Agent sends PCRs 0–9, 11–14 *and*
  `/sys/kernel/security/tpm0/binary_bios_measurements`; Verifier **replays the TCG log,
  recomputes PCRs, then applies an operator measured-boot policy** (`elparsing`). Final-PCR-value
  comparison alone is explicitly treated as insufficient.
- **Runtime integrity via IMA.** Kernel IMA measures `BPRM_CHECK`/`FILE_MMAP(MAY_EXEC)`/
  `MODULE_CHECK` into PCR 10; Verifier validates the runtime log against a *signed* runtime
  policy (IMA policy AST/DSL in `keylime/ima/`), including keyring-learning checks.
- **Attestation-gated secret release.** Secure payloads encrypt to a bootstrap key split into
  agent-held `u_key` and verifier-released-on-pass `v_key`; cert-package mode delivers node
  certs/keys and supports signed **revocation notifications** when a node falls out of policy.
- **Device identity onboarding.** IDevID/IAK (IEEE 802.1AR + TCG) lets the Registrar require
  manufacturer-provisioned device certs before enrolment.
- **Push model (experimental)** for NAT/firewalled edge: agent-initiated evidence submission.

### Arda weaknesses this exposes

1. **Same-host grading.** `phase4_live_attestation._verify_quote` runs `tpm2_checkquote`
   *on the prover host* and stores `08_quote_verification.json`; then
   `phase4_attestation_gate._verify_tpm_quote` short-circuits: *if the evidence bundle embeds a
   verification result with `"ok"`, trust it* (`source: embedded_evidence`). A compromised
   prover can embed `{"ok": true}`. README is candid that off-box separation is “scaffolded but
   not yet fully deployed” — Keylime shows that scaffold *is* the product.
2. **Nonce provenance.** Quotes are labelled `nonce_source: locally_generated` unless an env var
   matches (`phase4_live_attestation.py:72,489,589`). A locally chosen nonce proves only
   freshness against yourself. Keylime's challenge nonces come from the Verifier per poll.
3. **No continuous attestation, no failure actions.** No periodic re-quote, no quarantine/kill/
   webhook on drift, no revocation propagation into the BPF maps. A generation stays “active”
   in the kernel indefinitely — `expires_at` exists in manifest contracts but the BPF program
   never checks wall-clock or lease expiry.
4. **Mock measured-boot log.** `boot_eventlog_reader.py` checks the log file *exists*, then
   returns `_generate_mock_event_log(is_real=True)` — hardcoded event types/digests. There is no
   TCG2 parsing and no PCR replay. The Keylime policy file Arda ships
   (`keylime_sovereign_policy.json`) still contains
   `"FIXME_EXPECTED_UKI_PCR11_HEX_HASH"`, and its `runtime_policy.ima` block is declarative
   intent: no IMA policy is deployed and PCR 10 is never consumed anywhere in the codebase.
5. **Secret release without TPM binding or real AEAD.** `phase4_secret_release.py` “unseals”
   with an env-var seal key using `SHA256(seal_key|key_id)` repeated as an XOR keystream
   (32-byte stream, reused for every byte position cycle) + HMAC. That is not TPM sealing
   (despite `tpm_attestation_service.tpm_seal`, whose real path is a comment sketch) and not
   modern AEAD. Keylime's split-key payload and TPM-policy-bound decryption exist precisely to
   avoid a long-lived symmetric seal key in the environment.

### Concrete strengthening (keep Arda's gate, borrow Keylime's loop)

- Stand up **one off-box verifier** (second machine/VM, or Keylime itself with an Arda
  `mb_policy` + runtime policy): it issues the nonce, receives quote + event log + IMA log,
  runs `tpm2_checkquote` *and* log replay *there*, and emits the signed verdict Arda's
  `ArdaAttestationResultV1` contract already anticipates. Delete the `embedded_evidence`
  trust shortcut; fail closed if re-verification cannot run.
- Poll on an interval (e.g. 30–120 s) with Keylime-style failure actions; on failure, advance
  the kernel generation to a deny/quarantine generation in `arda_active_generation_map`
  (Arda already has the map — it needs a *driver*).
- Replace mock secret bundles with Keylime secure-payload semantics (or TPM `createprimary` +
  policy-bound sealed objects released by the verifier's `v_key` share). Rotate to
  XChaCha20-Poly1305/AES-GCM via a KMS/TPM-backed key immediately as a stopgap.
- Adopt the real TCG2 replay (Keylime's `elparsing` is Python and inspectable) and sign runtime
  policies with `keylime_policy`-style tooling; fill PCR 11 expectations from the actual UKI
  measurement at build time.

**Don't borrow:** Keylime's full tenant/registrar multi-tenancy surface day one; Arda needs the
verifier loop + replay + payload, not a cloud control plane. Mind the push-model's
experimental status if NAT traversal is the motive.

---

## 5. SPIRE — identity that is attested, short-lived, and rotated

### What SPIRE does that Arda needs

- **Two distinct attestations.** *Node attestation* proves the machine (join token, X.509-PoP,
  cloud IID, **TPM DevID**: server sends PoP + proof-of-residency challenges; agent proves the
  LDevID key lives in a genuine TPM) → node SVID. *Workload attestation* over the local
  Workload API socket proves the calling process via selectors — `unix:uid/user/gid`,
  `unix:path`, `unix:sha256`, `systemd:id/fragment_path`, k8s/docker variants.
- **Short-lived SVIDs, automatically rotated.** X.509-SVIDs (mTLS) and JWT-SVIDs with TTLs,
  fetched and refreshed by the Agent; trust bundles distributed/rotated and federatable between
  domains. No long-lived bearer secrets.
- **Registration entries** map selectors → SPIFFE ID (`spiffe://<trust-domain>/…`), DNS names,
  TTL — a declarative, auditable identity policy.

### Arda weaknesses this exposes

1. **SPIFFE in name only.** `identity.py: generate_spiffe_id()` returns
   `f"spiffe://seraph.local/{workload_type}/{agent_id}"`. No certificate, no key, no Workload
   API, no attestor. `cert_fingerprint` is a caller-supplied string; the “trust score” adds
   points for self-reported booleans (`secure_boot`, `tpm_available`, `key_isolated`) and a
   self-reported posture score (`identity.py: calculate_trust_score`) — precisely the
   self-grading pattern SPIRE's attestor plugins exist to remove.
2. **Ephemeral symmetric keys as root of trust.** `IdentityService.signing_key` and
   `TokenBroker.master_key/signing_key` default to `secrets.token_hex(32)` per process;
   `attestation_service._ATTEST_SECRET` defaults to the literal
   `"ARDA-ATTEST-SECRET-REPLACE-IN-PRODUCTION"`. Restart the backend and every token/attestation
   issued before it becomes unverifiable (or forgeable in the default-secret case). SPIRE's
   answer is asymmetric, rotated, bundle-distributed trust.
3. **The kernel gate binds to cgroup, not workload.** `fsverity_strict` trusts
   `(cgroup_id → generation)`. Any process inside the service cgroup inherits the allowance;
   there is no per-process attestation (uid, binary hash, systemd unit) feeding the map.
   SPIRE's `unix`/`systemd` attestors produce exactly the selectors Arda's map key lacks.
4. **Node key on disk, unencrypted.** `node_identity_service.py` writes an RSA-4096 private key
   with `NoEncryption()` and `password=None` — and copies are tracked in git (§6). SPIRE's
   `tpm_devid` keeps the DevID private blob TPM-resident; KeyManager plugins push SPIRE's own
   keys to KMS/HSM.

### Concrete strengthening

- Run **SPIRE Server (single node is fine) + Agent on the Valinor host** with `tpm_devid`
  node attestation (Arda already operates EK/AK — the marginal step is LDevID provisioning),
  plus `unix` + `systemd` workload attestors. Sophia/backend/MCP workloads receive X.509-SVIDs
  via the Workload API; `TokenBroker` capability tokens bind to the SVID (replace the
  free-text `principal_identity` with the SVID + `sub` claim).
- Project **SPIFFE ID → cgroup_id** at activation time: the pinned generation map then means
  “this attested workload identity, with this measured manifest, generation N” — closing the
  “any process in the cgroup” hole and giving revocation a handle (ban the SVID / expire the
  entry → advance generation).
- Delete trust-score arithmetic as an *authority* input (keep it, if at all, as telemetry).
  Admission becomes: attested node + attested workload + valid SVID + fresh verdict — all
  checkable, none self-reported.

**Don't borrow:** federation/multi-domain SPIRE and Envoy SDS day one; a single trust domain
with disk/KMS upstream authority covers Arda's single-sovereign deployment.

---

## 6. Tetragon — from one exec hook and log-tailing to a real sensor plane

### What Tetragon does that Arda needs

- **Generic, policy-driven sensors.** `TracingPolicy` (kprobes, tracepoints, uprobes, raw
  tracepoints) with selectors over binary/path/args/namespace/pod and **actions**
  (`Post`, `Sigkill`, `Override`, follow-fd, rate limiting…). Dozens of shipped examples,
  including CVE detectors (e.g. xz/liblzma 5.6.0–5.6.1 loaded by `sshd`) and file-monitoring
  enforcement (kill on read of `/etc/shadow`, write to `/boot`, `/usr/lib`, …).
- **Full-fidelity process events.** `process_exec`/`process_exit` with ancestry, credentials,
  capabilities, namespaces, loaded libraries — exported via gRPC/JSON with an event-checker
  test harness (`tetra` CLI, `eventchecker`).
- **Production eBPF plumbing.** BTF-aware generic kprobe handling, multi-probe support,
  per-CPU ring buffers with loss accounting — the unglamorous machinery Arda's homegrown paths
  lack.

### Arda weaknesses this exposes

1. **One hook, exec only.** The mainline program hooks only `bprm_check_security`. It cannot see
   (let alone deny) `mmap(PROT_EXEC)` of a data file, `dlopen`ed libraries, module loads,
   writes to sensitive paths, credential-raising (`setuid`), or network egress. (The gen18
   `ipe-floor` prototype gestures at IPE, but IPE is not in the mainline LSM chain.) Tetragon's
   policy library is an existence proof of how much signal a broader hook surface yields.
2. **The `fsverity_strict` name overclaims — the program never checks a verity digest.**
   `arda_verity_identity_map` is defined in C and populated by userspace
   (`os_enforcement_service._stage_pinned_verity_identity`,
   `BpftoolPinnedProjectionSink.apply`), but the BPF program contains **no lookup** of that map;
   the strict branch checks only `(cgroup, generation, inode, dev)` membership. Content identity
   is verified once, in userspace, at projection time (via a `VerityDigestMeasurer` protocol
   that has no concrete implementation in-tree) — leaving a TOCTOU window: modify the file
   in place (same inode), then exec. Legacy inode mode has the same flaw by design. Keylime/IMA
   and Tetragon both key on *content* (file hash at exec/mmap; loader path+hash in events);
   Arda should make the kernel check the digest (fs-verity Merkle root via LSM file-digest
   hooks / IMA appraisal), or require `FS_VERITY_FL` on enrolled inodes and bind the map entry
   to the verity root read *in the hook*.
3. **Observability is bpf_printk + text-log tailing.** The `/bpf` variant logs via
   `bpf_printk` (ring-buffer-to-nowhere in production); the mainline program records a deny
   *counter* and a *single* last-deny slot (concurrent denies overwrite each other).
   `kernel_audit_tailer.py` tails `/var/log/audit/audit.log` as text — lossy, spoofable if
   auditd is blinded (it even falls back to a *mock stream* when the log is missing), and
   disconnected from the BPF deny path. The older `kernel_valinor.py` BCC path uses
   `BPF_PERF_OUTPUT` and post-hoc `kill(pid)` — racy, and both a second, divergent enforcement
   story next to the libbpf loader. Tetragon demonstrates the target: ring-buffer events with
   process lineage and explicit loss accounting (Arda's gen18 ringbuf consumer already designs
   exactly this accounting — promote it into the mainline program).
4. **Policy expressiveness ceiling.** Kernel-projected policy is: opaque mode + generation per
   cgroup + a redline *count/flag* + lockdown bit. There is no way to express “allow sshd,
   kill it if it mmaps `liblzma.so.5.6.0`”, “deny writes under `/boot`”, or “observe-but-alert
   on `setuid` to root” — Tetragon TracingPolicy selectors are the reference design, and Keylime's
   IMA DSL is the content-policy counterpart. Also note the redline branch as written vetoes
   **every** exec whenever the redline flag is set with count > 0 (outside audit) — a
   deny-all that reads like a lockdown alias; whichever semantics is intended, it needs tests
   pinning it down.
5. **Pinned-map hygiene.** Loader creates `/sys/fs/bpf/arda` mode `0755`; map pin permissions
   and “which uid may `bpftool`/OBJ_GET the pinned maps” are the real boundary once root is
   compromised — worth an explicit threat-model entry and `0700` pin root with the loader as
   sole writer (Tetragon's sensor model assumes a privileged, minimal writer too).

### Concrete strengthening (two tiers)

- **Tier 1 (no new daemon):** grow the Arda program — add a ring-buffer map emitting structured
  deny/allow events (promote the gen18 `arda.audit.ringbuf-event.v1` schema + exactly-once
  consumer), add `security_mmap_file` / `file_permission` / `socket_connect` LSM hooks with
  selector maps, replace the last-deny slot with the ring buffer, delete `bpf_printk` paths,
  retire the BCC `kernel_valinor.py` path (or quarantine it as simulation-only, clearly labelled).
- **Tier 2 (adopt upstream):** run Tetragon in host mode with a small Arda TracingPolicy set
  (exec lineage for Sophia/backend, sensitive-file reads/writes, `Sigkill` on policy hits) and
  pipe its JSON events into Arda's telemetry chain. Tetragon becomes the *sensor* plane; the
  Arda LSM remains the *admission* plane. That division is cleaner than re-implementing
  generic tracing.

**Don't borrow:** Kubernetes-aware enrichment day one — Arda is a bare-metal/desktop target;
host mode with binary/namespace selectors suffices.

---

## 7. Cosign / Sigstore — signing whose verification actually verifies

### What Cosign does that Arda needs

- **Identity-based keyless signing:** ephemeral Fulcio certs bound to OIDC identity (or
  KMS/HSM/hardware keys, or bring-your-own PKI); signatures + certs logged to **Rekor**
  transparency log; **bundles** carry cert + inclusion proof + timestamps for *offline*
  verification against a TUF-distributed trusted root.
- **Verify with explicit identity expectations:** `--certificate-identity` +
  `--certificate-oidc-issuer` (or `--key`) — a signature from the wrong identity fails.
- **Attestations:** `cosign attest` attaches in-toto/SLSA predicates to artifacts by digest —
  the standard shape for “this kernel/ISO/BPF object was built from this source, by this
  builder, with these materials”.
- **Algorithm agility:** migration to `sigstore-go` bundles (protobuf, multi-signer).

### Arda weaknesses this exposes

1. **Committed signing keys (P0).** Tracked in git today:
   `arda_uki_priv.key` (at `arda_os/` and `arda_os/backend/config/keys/`),
   `node_identity.key` (×2). Whoever clones the repo holds the UKI signing key — every
   “signed UKI / PCR11” claim downstream of that key is void until rotation + history purge.
   (This report intentionally does not reproduce key material.) Cosign's model — ephemeral
   certs or KMS-held keys, nothing long-lived in the repo — is the corrective pattern; SPIRE/
   Keylime TPM-resident keys are the hardware variant.
2. **Verification that auto-accepts.**
   - `attestation_service.verify_envelope`: for any `sigstore`-labelled envelope it logs
     “verify via CLI” and **returns `True`** — no bundle, inclusion-proof, identity, or
     timestamp check.
   - `arda_launcher.verify_decision_envelope`: on Windows or any host lacking `/opt/arda` or
     `/etc/arda`, it logs “Sigstore Bundle Logic Verification: Authenticated” and skips Cosign;
     `unseal_root_of_law()` returns `True` on TPM-tool failure. Fail-open everywhere the
     substrate is absent — the opposite of the stated fail-closed doctrine.
   - `formation_manifest.py` pins a hardcoded master RSA pubkey (credit: it ignores the
     envelope's own key) but retains downgrade lanes: short “signatures” are accepted as a bare
     SHA-256 hash comparison, and a hardcoded legacy sentinel string returns `True`. Hardcoded
     anchors also have no rotation story (TUF/Fulcio bundle rotation is the upstream answer).
3. **HMAC DSSE with a shared, defaultable secret** is not a signature anyone else can verify
   without holding the secret — fine as an internal MAC, mislabelled as attestation. Cosign
   bundles give third-party verifiability (the property Arda's “sovereign proof” bundles want).
4. **No supply-chain provenance for the big artifacts.** UKI is `sbsign`-ed (with, per above,
   a repo-committed key; the VM lane uses OVMF snakeoil), the BPF `.o` files are committed
   binaries with no recorded provenance, the Valinor kernel/ISO have no SBOM/SLSA attestation,
   and `keylime_sovereign_policy.json`'s PCR11 value is a `FIXME` placeholder. A verifier
   cannot answer “which source commit and builder produced this kernel, and can I check the
   log entry?” — the exact question Rekor + bundles answer.

### Concrete strengthening

- **Rotate first, tool second:** generate a new UKI signing key in a TPM/HSM (or Cosign KMS
  key), re-sign, re-enrol via MOK, purge old keys from git history, add pre-commit secret
  scanning. Treat the old key as compromised in the threat model, full stop.
- **Sign every artifact as a bundle:** `cosign sign-blob … --bundle` for the UKI, kernel image,
  BPF objects + loader, `formation_manifest.signed.json` successors, and the ISO; store bundles
  beside artifacts; verify in the loader path with `--certificate-identity`/`--key` pinned to
  the expected signer — offline via `--trusted-root` for sovereign/air-gapped use. Replace the
  auto-`True` branches with real `sigstore-go`/`cosign verify-blob` verification that fails closed.
- **Attest the build:** emit SLSA/in-toto predicates (`cosign attest --type slsaprovenance` or
  a custom Arda predicate type: source commit, kernel config hash, BPF source hash) at ISO/kernel
  build time; the Phase-4 verifier (Keylime-style, §4) checks predicate + PCR11 + bundle together.
- **Private Sigstore for sovereignty:** public Fulcio/Rekor leak metadata and assume network;
  run a private Fulcio/Rekor (or key-based Cosign + private transparency log) with a TUF
  trusted-root Arda controls. Keyless ergonomics without public exposure.

**Don't borrow:** OCI-registry signature storage — Arda's artifacts are files/images; blob
bundles fit better than registry-attached signatures.

---

## 8. Cross-cutting weaknesses (visible only across all four)

1. **Homebrew cryptography.** Repeating-XOR secret release (§4), HMAC-shared-secret “signatures”
   with default literals, trust scores from booleans, `NoEncryption()` key storage. Every
   upstream's first lesson is the same: use the standard primitive (TPM sealing, AEAD,
   asymmetric signatures, short-lived certs) — Arda invents a weaker one per lane.
2. **Mocks and fallbacks that fail open.** Mock PCRs, mock boot logs (returned as real),
   simulation-mode kernel hooks, mock audit streams, host-side Cosign bypass, embedded-evidence
   trust. Individually “dev conveniences”, collectively they invert the fail-closed claim.
   Upstream pattern to copy: Keylime refuses emulator TPMs in production; SPIRE has no
   unauthenticated mode; Tetragon drops events but *accounts* for loss. Arda needs a single
   `ARDA_ENV=production` gate that turns every mock/fallback into a hard error, enforced in CI.
3. **No continuous operation anywhere.** Attestation is episodic; identity keys are static or
   per-process; telemetry is a counter. All four upstreams are *loops* (poll, rotate, stream,
   log). Arda's kernel maps already support the loop's effects (generation advance, map swap) —
   the drivers are what's missing.
4. **Duplication without a canonical tree.** Near-identical modules under `arda_os/` and
   `arda_os/backend/services/` have diverged (identity, TPM, attestation, launcher…); 51
   `* (copy 1)*` files; two BPF loading stories (libbpf loader vs BCC). Attackers and auditors
   both prefer one canonical path. Upstreams' monorepo discipline (single agent, single policy
   engine) is the model.
5. **No CI, no e2e harness for the substrate.** There is no `.github/workflows` in this repo;
   tests exist but are largely gauntlet/proof scripts (31 `test_*.py`, many duplicated).
   Tetragon's eventchecker, Keylime's verifier tests, SPIRE's plugin tests, Cosign's e2e verify
   flows are the bar: policy fixtures that must deny/allow deterministically, run on every change.
6. **What Arda has that none of them do** (keep): constitutional red-line semantics projected to
   kernel state, generation-monotonic anti-rollback for measured manifests, an advisory AI layer
   explicitly denied final authority, and a full vertical (firmware→kernel→ISO→desktop) built by
   one project. The recommendations above strengthen the substrate *under* that differentiator;
   none require adopting the upstreams' policy philosophies.

---

## 9. Target architecture (how the four compose with Arda)

```
                         ┌──────────────────────────── OFF-BOX (trusted) ───────────────────────────┐
                         │  Keylime-style Verifier: issue nonce · poll/push quotes · replay TCG+IMA │
                         │  logs · check Cosign bundle + SLSA predicate + PCR11 · sign verdict      │
                         │  SPIRE Server (trust domain) · private Fulcio/Rekor or KMS + TUF root    │
                         └───────▲───────────────────────────────▲──────────────────▲────────────────┘
                                 │ quote+logs (verifier nonce)     │ node attest      │ bundles (offline ok)
┌─────────────── VALINOR HOST ───┴───────────────────────────────┴──────────────────┴────────────────┐
│  SPIRE Agent ── tpm_devid node attestation · unix/systemd workload attestation ──► SVIDs (mTLS/JWT)│
│        │ binds workload ─► cgroup_id                                                             │
│  Arda control plane: TokenBroker (SVID-bound) · measured-manifest lifecycle · generation store     │
│        │ projects (signed, fresh, SVID+cgroup-scoped generation)                                   │
│  BPF LSM (Arda): bprm + mmap/file/socket hooks · verity-digest lookup IN-PROGRAM · ringbuf events │
│  Tetragon (host mode, sensor plane): lineage/cred/file/network events ──► Arda telemetry chain     │
│  Keylime Agent (Rust) or Arda agent: PCR10 IMA log · TPM quotes · secure payload (u_key/v_key)     │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
   Build lane: cosign sign-blob --bundle (UKI/kernel/BPF/policy/ISO) + attest (SLSA predicate)
               keys in TPM/HSM/KMS — never in git.  Loader verifies bundle before loading BPF/UKI.
```

Arda's LSM program stays the admission point (its compositional role); Keylime supplies the
*loop*, SPIRE supplies the *identity*, Tetragon supplies the *eyes*, Cosign supplies the
*provenance*. Each maps to a module Arda already half-builds — the work is finishing those
modules to upstream semantics rather than adding a fifth architecture.

---

## 10. Roadmap & acceptance tests

### P0 — stop the bleeding (days)
1. Rotate UKI + node keys into TPM/HSM; purge from git history; secret-scan CI gate.
   *Test:* old key's signature rejected by loader; `git log --all -S 'PRIVATE KEY'` clean.
2. Kill auto-accept paths: `verify_envelope` sigstore branch, launcher host bypass,
   `unseal_root_of_law` exception-`True`, embedded-evidence trust, sentinel/short-hash lanes.
   *Test:* fuzz each verifier with wrong-identity/forged bundles → deny.
3. Replace XOR secret-release with KMS/TPM AEAD; remove default secrets
   (`ARDA-ATTEST-SECRET-REPLACE-IN-PRODUCTION`, per-process random master keys).
   *Test:* restart backend → tokens still verify (asymmetric) or are cleanly expired.

### P1 — close the four lanes (weeks)
4. Off-box verifier loop with verifier nonces, log replay, failure actions, signed verdicts;
   BPF generation expiry. *Test:* tamper a measured file post-attestation → next poll fails,
   generation advances to quarantine, exec denied — without touching the host.
5. SPIRE Agent (tpm_devid + unix/systemd); SVID-bound TokenBroker; cgroup↔SVID projection.
   *Test:* process in service cgroup without SVID cannot exec enrolled binaries.
6. BPF consumes verity digests in-program; ring-buffer deny telemetry; retire BCC/printk paths.
   *Test:* in-place inode modification after enrolment → exec denied in-kernel.
7. Cosign bundles for UKI/kernel/BPF/policy/ISO verified offline; SLSA attestations in build.
   *Test:* air-gapped verify of ISO bundle + predicate against pinned identity passes; wrong
   identity fails.

### P2 — polish to upstream grade (one–two quarters)
8. Real IMA runtime policy (signed, DSL-checked) + PCR10 consumption; measured-boot policy
   replacing final-value compare; fill PCR11 from build measurement.
9. Collapse duplicate trees to one canonical `backend/services`; delete `* (copy 1)*` files;
   CI with policy-fixture tests (Tetragon eventchecker-style) + substrate e2e on every PR.
10. Promote gen18 prototypes (ringbuf consumer, portable proofs) into mainline or delete them;
    record SBOM for kernel/ISO.

---

## Appendix A — Evidence index (Arda paths cited)

| Claim | Location |
|---|---|
| Single LSM hook; verity map never read in-program; redline deny-all branch | `arda_os/backend/services/bpf/arda_physical_lsm.c` |
| Verity identities staged userside; Protocols without implementations; live reconciler wires neither measurer nor verifiers | `os_enforcement_service.py:1455ff,1548ff` · `arda_kernel_projection.py:36–47,199,603` |
| Embedded-evidence trust shortcut; PCR exact-compare | `phase4_attestation_gate.py:320ff` (`_verify_tpm_quote`) |
| Locally generated nonces; same-host `tpm2_checkquote` | `phase4_live_attestation.py:72,489,499ff,589` |
| XOR-keystream secret release | `phase4_secret_release.py:105–107,138–141` |
| Mock boot log returned as real; IMA path unimplemented | `boot_eventlog_reader.py:42ff` |
| `FIXME_EXPECTED_UKI_PCR11_HEX_HASH`; declarative-only IMA | `arda_os/keylime_sovereign_policy.json` |
| String SPIFFE IDs; trust-score arithmetic; ephemeral signing key | `identity.py:83,140,calculate_trust_score` |
| `NoEncryption()` node key | `node_identity_service.py:101` |
| Sigstore branch returns `True`; default HMAC secret | `attestation_service.py` (`verify_envelope`, `_ATTEST_SECRET`) |
| Host-side Cosign bypass; unseal returns `True` on failure | `arda_launcher.py` (`verify_decision_envelope`, `unseal_root_of_law`) |
| Sentinel / short-signature downgrade lanes; hardcoded root key | `formation_manifest.py:109ff` |
| audit.log tailing + mock-stream fallback | `kernel_audit_tailer.py` |
| BCC observe-then-kill, simulation fallback | `kernel_valinor.py` |
| Committed private keys | `git ls-files` → `arda_uki_priv.key` (×2), `node_identity.key` (×2) |
| No CI | absence of `.github/workflows/` |

## Appendix B — Upstream references

- Keylime: [architecture & components](https://github.com/keylime/keylime#keylime-consists-of-three-main-components-the-verifier-registrar-and-the-agent) ·
  [runtime IMA guide](https://keylime.readthedocs.io/en/latest/user_guide/runtime_ima.html) ·
  [measured boot](https://keylime.readthedocs.io/en/latest/user_guide/use_measured_boot.html) ·
  [secure payloads](https://keylime.readthedocs.io/en/latest/user_guide/secure_payload.html) ·
  [IDevID/IAK](https://keylime.readthedocs.io/en/latest/user_guide/idevid_and_iak.html)
- SPIRE: [SPIFFE/SPIRE docs](https://spiffe.io/spire/docs/) ·
  [tpm_devid node attestor](https://github.com/spiffe/spire/blob/main/doc/plugin_agent_nodeattestor_tpm_devid.md) ·
  [unix workload attestor](https://github.com/spiffe/spire/blob/main/doc/plugin_agent_workloadattestor_unix.md) ·
  [systemd workload attestor](https://github.com/spiffe/spire/blob/main/doc/plugin_agent_workloadattestor_systemd.md)
- Tetragon: [docs](https://tetragon.io/docs/) ·
  [TracingPolicy examples](https://github.com/cilium/tetragon/tree/main/examples/tracingpolicy) ·
  [CVE policy library](https://github.com/cilium/tetragon/tree/main/examples/tracingpolicy/cves)
- Cosign: [overview](https://github.com/sigstore/cosign#cosign-supports) ·
  [sign/verify & bundles](https://docs.sigstore.dev/cosign/overview/) ·
  [`cosign attest`](https://github.com/sigstore/cosign/blob/main/doc/cosign_attest.md)

*Audit method note: Arda findings are from static inspection of this checkout (no live TPM/Valinor
host was exercised); upstream capability claims were checked against each repo's README/docs/tree
on 2026-12-21. README milestone claims for Arda's bare-metal run are repo-recorded and were not
independently re-attested here.*
