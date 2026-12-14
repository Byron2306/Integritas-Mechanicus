# gen15/foedus — production FOEDUS projector + Sophia admit / retire (principal 1)

Built 14 Dec 2026 to SOPHIA-CGROUP-PLAN.md. **Offline-tested only; never run against live maps.** Root runs --apply
later, per ROOT-RUNBOOK-GEN15.md section (S).

| file | what |
| --- | --- |
| foedus_rows.py | the only place map rows are built: measured_exec (32 B key), verity_identity (88 B), active_generation (u64→u64), foedus_projection (24 B → 248 B, P1.3 ABI), foedus_enrolment (u64 → {abi 1, flags 1}); refusal policy (3260, 3303, 0, 1, ring0 / init.scope / user / session / non-dedicated paths, cgroups with children, malformed values, projections the kernel would deny) |
| sophia_foedus.py | CLI: admit / retire / project (refresh or --pre-flip) / flip / recover. --dry-run prints the exact bpftool map writes and never touches /sys/fs/bpf or the real replay ledger; --apply needs root and uses /usr/sbin/bpftool on /sys/fs/bpf/arda pins |
| test_sophia_foedus.py | 24 offline tests incl. the host decision model |
| ../../tests/gen15-model/rows_harness.c | the real gen15 BPF source compiled on the host (shim maps), fed the projector's rows; a row whose size differs from the compiled struct is a hard error |

Write order (admit): measured → verity → active_generation → projection (P2.1 TransactionalProjector: verify without
consuming → pack → journal PREPARED → map write → MAP_WRITTEN → ledger consume → COMMITTED) → enrolment (the flip).
Every row is built and checked before the first write; a failure rolls back this run's rows and leaves the cgroup
un-enrolled (gen14 semantics). Retire is the exact reverse, from the admit receipt (sha256-sealed), idempotent.
Flip A→B: rows for B and B's projection first, then active_generation A→B (compare-before-write), then A's rows retired.

Envelopes: arda.foedus.signed_projection.v1 (P1.2), Ed25519 over the canonical projection; the payload's cgroup_id and
generation must equal the target; projection_sha256 is recomputed. The QUALIFICATION-ONLY key is refused outside a dry run
with --qualification-key-ok. The production authority key does not exist yet (Byron decides who signs).

Model results (test_sophia_foedus.Model): admitted rows → exec admitted (task identity stored); no projection → FOEDUS 1;
no active_generation → 7; expired → 4; no EXEC_TOOL → 3; no enrolment → gen14 allow; wrong fs-verity digest or no measured
row → ARDA veto; after retire → unscoped allow; 3260 / 3303 / other cgroups unaffected; flip rows admit under the new
generation; projecting B before the flip leaves A's decision unchanged.

Not covered offline (NOT RUN): bpftool against the real pins, CLOCK_BOOTTIME on the live host, fs-verity measure of the real
exec set, the systemd unit (ExecStartPre=+ admit / ExecStopPost=+ retire), crash recovery against a live map.
