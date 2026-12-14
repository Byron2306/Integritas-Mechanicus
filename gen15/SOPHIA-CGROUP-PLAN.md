# Sophia dedicated cgroup — plan (gen15, FOEDUS principal 1)

Status: **plan only.** Nothing created, enrolled or projected. Byron accepted "Sophia gets a dedicated cgroup" (14 Dec).
Inputs: tests/FOEDUS-SOPHIA-PRINCIPAL-v1.json (principal_id 1, DEFINED_NOT_ADMITTED), tests/FOEDUS-PROJECTOR-R1 (P2.0,
QUALIFICATION_ONLY, fake backend), bpf/arda_physical_lsm.foedus-gen15.c (selector + checks), ARDA ring0 restore receipt.

## 1. The cgroup

| item | value |
| --- | --- |
| unit | arda-sophia.service in a dedicated slice arda-sophia.slice (systemd-managed, root-owned) |
| path | /sys/fs/cgroup/arda.slice/arda-sophia.slice/arda-sophia.service (exact path decided when the unit is written) |
| cgroup id | stat -c %i of that directory **at each start** — it is a new id every time the service restarts |
| user | dedicated system user sophia (no login, no sudo, not in adm/bpf groups) |
| unit hardening | NoNewPrivileges=yes, CapabilityBoundingSet= (empty), PrivateTmp, ProtectSystem=strict, ReadWritePaths=<state dir> only, no Delegate= (Sophia must not create sub-cgroups: a child cgroup has its own id and would escape the enrolment row) |
| never | 3260 / ring0, any user session scope, any cgroup shared with a human or with ARDA services |

Why a dedicated leaf: the FOEDUS selector, the ARDA generation pointer, the measured/verity rows and the projection are all
keyed by the **exact** cgroup id the exec runs in (bpf_get_current_cgroup_id). Anything else in that cgroup would be held to
Sophia's covenant, and Sophia in any other cgroup would fall back to gen14 semantics.

## 2. Rows, in write order (all written by root-side ARDA/FOEDUS writers; Sophia writes none)

Sophia's principal file forbids her writing FOEDUS, policy or generation maps (may_write_*: false). Every row below is
written before Sophia's first exec, by the writer named, for SOPHIA_CG = the service cgroup id of this start.

| # | map (pin under /sys/fs/bpf/arda) | key → value | writer | notes |
| --- | --- | --- | --- | --- |
| 0 | — | free rows | root: g15-10 --apply | active_generation_map is FULL today (postboot leak); a new key gets E2BIG |
| 1 | measured_exec_map (8192) | {SOPHIA_CG, G, inode, dev} → 1 | ARDA projection (projection_ctl / os_enforcement_service, measured manifest staged for Sophia's cgroup) | one row per exec'd file: the Sophia launcher binary and its interpreter (e.g. /usr/bin/python3.13); scripts read by an interpreter are not execs |
| 2 | verity_identity_map (8192) | {SOPHIA_CG, G, alg=sha256, size 32, digest} → 1 | same ARDA projection | **fs-verity must be enabled** on every exec'd file (fsverity enable; read-only after); FOEDUS cgroups get the CONCORDIA check (reasons 8/9/10) |
| 3 | active_generation_map (1024) | SOPHIA_CG → G | same ARDA projection, last of the ARDA rows | without it: FOEDUS reason 7 (enrolled outside ARDA scope) under scoped_strict |
| 4 | foedus_projection_map | {SOPHIA_CG, G, principal 1} (24 B) → 248 B value (abi 1, flags, effect masks incl. EXEC_TOOL, article bitmaps, expires_boottime_ns) | **FOEDUS projector** (root), from a verified decision (decision_sha256, nonce, issued/expires) | must exist for generation G **before** row 5, and be refreshed before expires_boottime_ns, or every exec fails closed (reasons 1/2/3/4) |
| 5 | foedus_enrolment_map (1024) | SOPHIA_CG → {abi_version 1, flags 1} | root admission step (projector or a dedicated enrol tool) — **this is the flip** | malformed ⇒ deny (reason 6); absent ⇒ plain gen14 decision |
| — | foedus_task_identity_map | per-task storage (192 B) | **the BPF program itself** at the first admitted exec | not written by userspace |

G = the generation of Sophia's own ARDA manifest. Recommended: a separate measured manifest generation 15 bound to Sophia's
cgroup (the way the gen12 ledger records were bound to user scopes), staged and activated through the released
projection_ctl path — **not** part of the ring0 gen15 admission request (that request is bound to scope_path arda-ring0.service).

Removal order is the reverse: 5 (un-enrol) → 4 → 3 → 2/1. Un-enrolling first returns the cgroup to gen14 semantics before
anything it depends on disappears.

## 3. Start sequence (per start, because the cgroup id changes)

1. root ExecStartPre=+/usr/lib/arda/releases/gen15-foedus-r1/... sophia-admit (runs inside the new service cgroup with full
   privileges, before Sophia's binary): read SOPHIA_CG = own cgroup id; verify fs-verity on the exec set; ARDA rows 1–3 via the
   released projection path; ask the projector for row 4; write row 5 last; write a receipt under /run/arda/sophia/.
2. ExecStart= Sophia's launcher (measured, fs-verity, EXEC_TOOL allowed by the projection).
3. ExecStopPost=+ sophia-retire: rows 5 → 1 for that cgroup id (so dead Sophia cgroups do not leak like the postboot gate).

## 4. Blockers (honest)

* **No production FOEDUS projector exists.** tests/FOEDUS-PROJECTOR-R1 (P2.0) is QUALIFICATION_ONLY with a fake backend; the
  crash/atomicity boundary between a projection write and its journal is not closed in production code. Row 4 has no
  reviewed writer yet.
* No sophia-admit / sophia-retire tool exists yet (design above).
* Sophia's exec set (binaries, interpreter) is not decided; each needs fs-verity enabled and a measured row.
* active_generation_map is full until g15-10 runs (and refills until the postboot gate is fixed).
* gen15 itself (cutover receipt + admission) must be live first: without the gen15 program, rows 4–5 have no effect.
* Admission of principal 1 needs policy_sha256 and boot_epoch binding (principal file "REQUIRED_AT_ADMISSION").

## 5. What Byron decides

The unit name/slice, Sophia's exec set, whether Sophia's ARDA manifest is generation 15 (recommended) and who signs it, and the
go for building the production projector backend. None of this is in the gen15 ring0 admission and none of it spends a CF leaf.
