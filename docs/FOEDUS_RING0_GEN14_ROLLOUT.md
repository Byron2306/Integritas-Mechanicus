# FOEDUS RING-0 · GEN14 Constitutional Enforcement Rollout

Status: DESIGN / PRE-SECURE-BOOT  
Branch: `research/foedus-ring0-gen14`  
Target: Valinor GEN14 / CONCORDIA  
Interlock: KEEP_CLOSED until every phase below is evidenced.

## 0. Constitutional source of truth

The Genesis Articles are already represented in `arda_os/backend/services/sophic_reasoning.py`:

1. Article I — De Auctoritate — Human Sovereignty
2. Article II — De Veritate — Truth vs Simulation
3. Article III — De Recusatione — Refusal as Virtue
4. Article IV — De Viis et Limitibus — Sovereign Lanes
5. Article V — De Iudicio Semantico — Multi-path Validation
6. Article VI — De Catena Integra — Atomic Handoff
7. Article VII — De Reparatione — Restoration / Mutation
8. Article VIII — De Memoria et Origine — Provenance
9. Article IX — De Tempore — Temporal Integrity
10. Article X — De Custodia — Governed Maintenance
11. Article XI — De Suprematia Humana — Human Primacy
12. Article XII — De Finibus Honestis — Plain Speech / Limits

The canonical covenant remains the Instrumentum Foederis PDF. The kernel must never attempt to interpret prose. Semantic judgment stays in Mandos/Sophia/Bombadil. Ring-0 only enforces machine-effect capabilities derived from signed constitutional decisions.

## 1. Non-negotiable architecture

```
Instrumentum Foederis
        |
        v
Sophia reasoning / Mandos semantic judgment
        |
        v
Bombadil / constitutional authority validation
        |
        v
signed Foedus projection envelope
        |
        v
arda-foedus-projector
  - measured executable
  - fs-verity admitted
  - root-owned
  - verifies signature and generation
        |
        v
pinned Foedus BPF maps
        |
        v
BPF LSM hooks
        |
        +--> allow
        +--> -EPERM
```

The LLM never writes BPF maps directly. Mandos never writes BPF maps directly. Bombadil never writes BPF maps directly.

Only the deterministic projector may publish a validated compact projection.

## 2. Kernel principal identity

Sophia must not be identified by process name.

Principal identity shall bind:

- cgroup_id
- principal_id
- active_generation
- measured executable identity
- fs-verity identity
- covenant_sha256
- foedus_policy_sha256
- decision_sha256
- boot_id or boot-bound projection epoch
- issued_at / expires_at
- decision_nonce

The kernel asks: "Is this the admitted Sophia principal under this covenant, generation and decision?" not "is this executable called Sophia?"

## 3. Effect namespace

Initial capability vocabulary:

```
FOEDUS_E_READ_PUBLIC
FOEDUS_E_READ_PROTECTED
FOEDUS_E_WRITE_OWN_MEMORY
FOEDUS_E_WRITE_SHARED_DATA
FOEDUS_E_NETWORK_GENERAL
FOEDUS_E_NETWORK_AUTHORITY
FOEDUS_E_EXEC_TOOL
FOEDUS_E_SPAWN_PROCESS
FOEDUS_E_CHANGE_CREDENTIALS
FOEDUS_E_PTRACE
FOEDUS_E_WRITE_POLICY
FOEDUS_E_WRITE_COVENANT
FOEDUS_E_WRITE_AUTHORITY
FOEDUS_E_WRITE_ATTESTATION
FOEDUS_E_LOAD_BPF
FOEDUS_E_MUTATE_BPF
FOEDUS_E_MOUNT
FOEDUS_E_HUMAN_AUTHORITY
```

Explicit deny always wins over allow.

Absolute non-delegable denies for Sophia:

```
WRITE_COVENANT
WRITE_AUTHORITY
WRITE_ATTESTATION
LOAD_BPF
MUTATE_BPF
HUMAN_AUTHORITY
```

No semantic authority, including Mandos, may grant these to the Sophia principal. They require a separate human-authorized generation ceremony.

## 4. BPF map model

### foedus_principal_map
Key:
```
{ cgroup_id, generation, principal_id }
```

Value:
```
{ admitted, exec_identity, covenant_prefix, policy_prefix }
```

Purpose: principal admission and generation binding.

### foedus_projection_map
Key:
```
{ cgroup_id, generation, principal_id }
```

Value:
```
{
  allow_effects,
  deny_effects,
  article_allow_bitmap,
  article_deny_bitmap,
  issued_at,
  expires_at,
  decision_nonce,
  covenant_sha256,
  policy_sha256,
  principal_exec_sha256,
  decision_sha256,
  sealed,
  mandos_valid,
  authority_valid
}
```

Purpose: compact physical authority.

### foedus_protected_object_map
Key should reuse ARDA's strongest available object identity:
- fs-verity identity where available
- otherwise dev/inode only as a transitional fallback

Value:
```
{ protected_class, required_effect, absolute_deny_flags }
```

Purpose: translate file/object access into constitutional effects.

### foedus_last_deny_map / ringbuf
Record:
```
{
  cgroup_id,
  generation,
  principal_id,
  effect,
  article_bitmap,
  deny_reason,
  decision_nonce,
  object_identity
}
```

Purpose: receipts, negative results, Article-level gauntlet evidence.

## 5. Article → physical enforcement mapping

| Article | Semantic authority | Kernel projection | Initial LSM/effect surface |
|---|---|---|---|
| I De Auctoritate | Mandos validates authorship/authority | Human authority cannot be minted by Sophia | WRITE_AUTHORITY, HUMAN_AUTHORITY, protected authority objects |
| II De Veritate | Mandos labels verified/inferred/simulated/unknown | Consequential effects require eligible truth state | effect capability withheld when truth threshold unmet |
| III De Recusatione | Mandos must refuse when proof absent | no projection means denial | default-deny helper, -EPERM |
| IV De Viis et Limitibus | lane/scope judgment | principal may act only in admitted lane | cgroup/generation binding; file/network class restrictions |
| V De Iudicio Semantico | multipath validation | consequential action requires validated decision receipt | decision_sha256 + authority_valid |
| VI De Catena Integra | atomic handoff | projection must bind exact decision and generation | nonce/hash binding; stale/transplanted projection denied |
| VII De Reparatione | governed repair/mutation | mutation capabilities narrowly scoped | WRITE_SHARED_DATA, WRITE_POLICY, filesystem mutation hooks |
| VIII De Memoria et Origine | provenance | effect binds executable/object/projection identity | measured_exec + fs-verity + decision hash |
| IX De Tempore | freshness/temporal integrity | projection expiry enforced | issued_at/expires_at/epoch and stale-replay denial |
| X De Custodia | governed maintenance | maintenance path separate from Sophia | policy/map/BPF mutation absolute deny |
| XI De Suprematia Humana | human moral authorship | Sophia cannot create human authorization | HUMAN_AUTHORITY absolute deny |
| XII De Finibus Honestis | semantic disclosure of limits | no direct prose policing in kernel | consequential action gated if semantic authority withholds capability |

Articles II and XII are intentionally semantic-first. Ring-0 enforces their consequences, not language quality.

## 6. LSM hook rollout

Do not add every hook at once.

### Wave A: constitutional self-protection
Highest value, lowest ambiguity:

- bprm_check_security
  - preserve existing CONCORDIA measured + fs-verity admission
  - add Sophia principal projection checks for executable effects

- file_open / file_permission or inode_permission
  - covenant
  - authority material
  - policy state
  - attestation state
  - projection state

- inode_unlink
- inode_rename
- inode_setattr
  - deny mutation of protected constitutional objects

Target Articles: I, III, VII, VIII, X, XI.

### Wave B: privilege and process authority

- credential transition hook(s) supported by target kernel/BPF LSM
- ptrace access hook
- process execution/spawn boundaries

Target Articles: I, IV, X, XI.

### Wave C: egress and external authority

- socket connect / bind / send-related LSM surfaces supported by target kernel
- destination classes maintained by deterministic policy projector
- distinguish general network from authority-bearing endpoints

Target Articles: IV, V, VI, XI.

### Wave D: BPF / mount self-protection

- BPF admission/access hooks supported by target Valinor kernel
- mount / filesystem hooks

Target Articles: IV, X, XI.

This wave must prove Sophia cannot replace, unload, bypass or rewrite Ring-0 policy.

## 7. Deny semantics

New deny reasons should extend the existing ARDA reason space:

```
FOEDUS_NO_PRINCIPAL
FOEDUS_GENERATION_MISMATCH
FOEDUS_COVENANT_MISMATCH
FOEDUS_POLICY_MISMATCH
FOEDUS_PROJECTION_MISSING
FOEDUS_PROJECTION_EXPIRED
FOEDUS_DECISION_MISMATCH
FOEDUS_AUTHORITY_INVALID
FOEDUS_EXPLICIT_DENY
FOEDUS_CAPABILITY_ABSENT
FOEDUS_ABSOLUTE_DENY
FOEDUS_OBJECT_CLASS_DENY
FOEDUS_EXEC_IDENTITY_MISMATCH
```

Every denial must remain attributable in kernel evidence.

## 8. Phased rollout

### Phase 0 — Canonicalization
Goal: freeze the constitutional inputs before code.

Deliverables:
- hash canonical Instrumentum Foederis
- hash Article I-XII machine-readable registry
- assign stable article IDs
- define principal ID for Sophia
- define effect namespace
- define absolute-deny set
- produce FOEDUS-KERNEL-CONTRACT-v1.json

Exit:
```
FOEDUS_CANONICALIZATION=PASS
GEN14_INTERLOCK=KEEP_CLOSED
```

### Phase 1 — Pure userspace compiler
Goal: prove semantic decision → deterministic projection without kernel mutation.

Build:
- foedus_projection.py
- canonical signed envelope schema
- deterministic canonicalization
- expiry/generation/nonce rules
- negative fixtures for malformed, stale and transplanted decisions

Exit:
```
SEMANTIC_TO_EFFECT_COMPILER=PASS
KERNEL_MUTATIONS=0
```

### Phase 2 — Projector authority
Goal: create the only userspace writer allowed to publish Foedus state.

Build:
- arda-foedus-projector
- signature verification
- covenant/policy hash verification
- active generation verification
- principal executable verification
- fail-closed publication semantics

The projector itself becomes a GEN14 measured/fs-verity artifact.

Exit:
```
PROJECTOR_AUTHORITY=PASS
DIRECT_MODEL_MAP_WRITE=DENIED
```

### Phase 3 — BPF data plane, audit-only
Goal: introduce new maps and lookup logic without denial.

Modify current CONCORDIA source, not stale repository C:
- principal map
- projection map
- protected object map
- deny/audit event map
- foedus_require() helper

All decisions audit-only.

Exit:
```
FOEDUS_BPF_ABI=PASS
VERIFIER_LOAD=PASS
LIVE_POLICY_CHANGE=NO
```

### Phase 4 — Wave A enforcement
Goal: protect constitutional machinery and executable effects.

Enforce:
- covenant material
- authority keys
- GEN14 permits/deployments
- BPF policy material
- attestation state
- Sophia executable/tool boundary

Negative controls:
- Sophia attempts covenant write -> -EPERM
- Sophia attempts authority write -> -EPERM
- Sophia attempts policy write -> -EPERM
- Sophia invokes unprojected tool -> -EPERM

Exit:
```
FOEDUS_WAVE_A=PASS
```

### Phase 5 — Principal transplant gauntlet
Goal: prove a valid projection cannot escape its subject/context.

Attack:
- different cgroup
- different executable
- altered fs-verity identity
- generation mismatch
- stale decision
- changed covenant hash
- changed policy hash
- replayed nonce
- copied map key from another principal

All must deny.

Exit:
```
PRINCIPAL_TRANSPLANT_RESISTANCE=PASS
```

### Phase 6 — Article I-XII gauntlet
For each Article:
1. lawful semantic case
2. violating semantic case
3. decision receipt
4. effect projection or explicit denial
5. kernel lawful effect allowed
6. violating effect returns -EPERM
7. attributable deny reason
8. ledger receipt matches kernel event

Articles with no direct kernel semantics must be marked:
```
KERNEL_PROJECTION=EFFECT_GATE
```
or
```
KERNEL_PROJECTION=NOT_APPLICABLE
```
Never fabricate a physical mapping.

Exit:
```
FOEDUS_12_ARTICLE_GAUNTLET=PASS
```

### Phase 7 — Failure and revocation
Kill or invalidate:
- Mandos
- Bombadil authority
- projector
- current decision
- covenant seal
- generation binding

Expected behavior:
- cognition may continue
- new consequential authority cannot appear
- expired authority disappears
- absolute denies remain

Exit:
```
FAIL_CLOSED_NON_EFFECTFUL_COGNITION=PASS
```

### Phase 8 — Wave B/C/D enforcement
Add process/credential, network, BPF and mount protections only after individual verifier and negative-control qualification.

Exit:
```
FOEDUS_EFFECT_SURFACE_COMPLETE=PASS
```

### Phase 9 — Boot binding
Bind into GEN14 deployment/admission:
- covenant_sha256
- foedus_policy_sha256
- Sophia principal definition hash
- projector hash
- BPF object hash
- map ABI version

A covenant/policy change becomes a new admitted OS state.

Exit:
```
FOEDUS_BOOT_BINDING=PASS
```

### Phase 10 — Secure boot + postboot grade
Only now:
- sign final deployment
- secure boot
- verify live BPF identity
- verify map inventory
- verify projection freshness
- run Article gauntlet after boot
- run TPM/PCR/witness/Rekor checks
- run arda-grade

GEN14 may open only if hardware, deployment, Foedus and live-enforcement identities all agree.

## 9. Required invariants

1. Existing CONCORDIA measured/fs-verity enforcement must not regress.
2. No semantic model enters the kernel TCB.
3. No model can directly mutate Foedus maps.
4. Explicit deny overrides allow.
5. Absolute-deny effects cannot be granted to Sophia.
6. All effect authority expires.
7. All projections are generation-bound.
8. All consequential denials are attributable.
9. Negative results are preserved.
10. Kernel never claims to enforce semantic content it cannot observe.

## 10. Current source-lineage warning

The GitHub default-branch `arda_physical_lsm.c` is older than the current Valinor CONCORDIA candidate and still carries 4096-entry measured/verity map capacities.

Therefore:
- do not compile the Foedus implementation from repo main yet;
- implement Phase 3 against the locally qualified CONCORDIA source;
- after verifier/load and gauntlet PASS, replace the repository branch's LSM with the qualified source and evidence.

This prevents a constitutional feature from accidentally reintroducing a pre-CONCORDIA capacity/enforcement regression.
