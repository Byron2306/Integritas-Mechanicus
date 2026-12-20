# ARDA GEN18 Wave 1 — Loss-Counted Audit RingBuf (P3) & Protected-Inode Unlink/Rename Guard (P5a)

## Overview

Wave 1 (`feat/gen18-wave1-ringbuf-inode-guard`, PR #16) adds two low-risk, additive kernel security upgrades on top of the Gen17 FOEDUS LSM (`bpf/arda_physical_lsm.foedus-gen17.c`) while preserving all 15 existing BPF maps, `lsm/bprm_check_security`, `lsm/file_open`, and `arda_last_deny_event_map` for 100% backward compatibility:

1. **P3 — Loss-Counted Audit RingBuf (`arda_audit_ringbuf`):** Replaces single-slot denial overwrites with a 16 MiB `BPF_MAP_TYPE_RINGBUF` carrying fixed 96-byte `struct arda_audit_event_v1` records, paired with per-CPU `arda_audit_seq` and `arda_audit_loss_counters` maps. If the ringbuf is ever full, `arda_emit_audit_event()` increments `arda_audit_loss_counters` and returns without blocking or failing open.
2. **P5a — Protected-Inode Unlink & Rename Guard (`lsm/inode_unlink`, `lsm/inode_rename`):** Reuses the reconciled `foedus_protected_inode_map` (256-slot HASH, 16-byte key `{inode, dev, pad}`). Scoped strictly to FOEDUS-enrolled cgroups (non-enrolled cgroups including `system.slice` exit on the first map lookup). Blocks unlinking a protected inode (`FOEDUS_DENY_UNLINK_PROTECTED = 11`), renaming a protected inode (`FOEDUS_DENY_RENAME_PROTECTED = 12`), or atomically overwriting a protected target via `rename(2)` (`new_dentry`).

## C & Python ABI Contract (`struct arda_audit_event_v1`, 96 bytes)

Little-endian, 8-byte aligned, zero implicit padding (`struct.Struct("<5Q10I16s")`, `_Static_assert(sizeof == 96)`):

| Offset | Size | Type | Field | Description |
|---:|---:|---|---|---|
| 0 | 8 | `__u64` | `ts_boottime_ns` | `bpf_ktime_get_boot_ns()` |
| 8 | 8 | `__u64` | `seq` | Per-CPU monotonic sequence (`arda_audit_seq`) |
| 16 | 8 | `__u64` | `cgroup_id` | `bpf_get_current_cgroup_id()` |
| 24 | 8 | `__u64` | `generation` | Active ARDA generation |
| 32 | 8 | `__u64` | `inode` | Target inode number |
| 40 | 4 | `__u32` | `dev` | Kernel `s_dev` |
| 44 | 4 | `__u32` | `cpu` | `bpf_get_smp_processor_id()` |
| 48 | 4 | `__u32` | `pid` | Lower 32 bits of `pid_tgid` |
| 52 | 4 | `__u32` | `tgid` | Upper 32 bits of `pid_tgid` |
| 56 | 4 | `__u32` | `uid` | Lower 32 bits of `uid_gid` |
| 60 | 4 | `__u32` | `hook_source` | `1=bprm`, `2=file_open`, `3=inode_unlink`, `4=inode_rename` |
| 64 | 4 | `__u32` | `enforcement_mode` | `ARDA_MODE_*` (`0..3`) |
| 68 | 4 | `__u32` | `deny_reason` | `ARDA_DENY_REASON_*` (`1..10`) or `FOEDUS_DENY_*` (`1..15`) |
| 72 | 4 | `__u32` | `abi_version` | `1` (`ARDA_AUDIT_ABI_VERSION`) |
| 76 | 4 | `__u32` | `flags` | Bit 0: `enforced (-EPERM)`, Bit 1: `foedus_enrolled` |
| 80 | 16 | `char[16]` | `comm` | `bpf_get_current_comm()` (NUL-padded) |

## 4-Way Audit Event Accounting

`gen18/audit-ringbuf/arda_ringbuf_consumer.py` reconciles four quantities on every batch/checkpoint and emits `arda.audit.accounting-receipt.v1`:

- **`produced`**: per-CPU `arda_audit_seq` sum delta (events emitted by kernel hooks)
- **`persisted`**: count of `arda.audit.ringbuf-event.v1` entries written to AETERNITAS
- **`lost`**: per-CPU `arda_audit_loss_counters` sum delta (ringbuf reserve failures; whenever `lost > 0`, an explicit `arda.audit.loss-receipt.v1` is also appended to the hash chain)
- **`pending`**: in-flight records still buffered in the ringbuf (`produced - persisted - lost`)

Accounting invariant: `produced >= 0`, `persisted >= 0`, `lost >= 0`, `pending >= 0`, and `produced == persisted + lost + pending`. Any negative `pending` (drift) or counter regression sets `invariant_ok: false` and raises `AccountingInvariantError` in strict mode.

## NT-03 Capacity Model (Segment Rotation & Archival Transitions)

When AETERNITAS rotates an active evidence segment (`segment-NNNNNN.jsonl`), writes its seal manifest (`segment-NNNNNN.seal.json`), and opens the next active segment (`segment-(N+1).jsonl`), or transitions legacy/archived segments before reconciliation evicts retired rows, `foedus_protected_inode_map` temporarily holds additional inodes above steady-state occupancy (default `DEFAULT_ROTATION_TRANSITION_HEADROOM = 3` rows).

`verify_soak.py` models both steady-state free rows (`max_entries - resident >= min_free_rows`) and peak rotation/archival transition free rows (`max_entries - (resident + rotation_transition_headroom) >= min_free_rows`) so capacity checks never assume a static inode count.

## Offline Build & Verification

```bash
make check18
python3 -m unittest discover -s gen18/audit-ringbuf/tests -v
python3 gen17/reproduction-and-soak/reproduce.py --mode offline
python3 gen16/attestation/tools/secret_scan.py bpf/arda_physical_lsm.foedus-gen18.c loader/foedus_gen18_loader.c gen18/audit-ringbuf/arda_ringbuf_consumer.py
```

## Post-Soak Live Rollout Checklist

- **Do NOT deploy to the live host until the AETERNITAS-specific 72-hour soak window clears: approximately Wednesday, 23 December 2026 at 15:59 SAST or later** (72 hours after the 20 Dec 2026 15:59 SAST AETERNITAS-FOEDUS live rollout; distinct from the earlier Gen17 baseline soak window at 09:00 SAST).
- Snapshot `/usr/local/libexec/arda/foedus`, BPF map dumps, and systemd units with `SHA256SUMS` and `ROLLBACK-STAMP` (`gen18/rollout/g18-10-wave1-rollout.sh --apply`).
- Verify `foedus_protected_inode_map` stays bounded with full rotation headroom, confirm zero silent audit loss (`verify_ringbuf_zero_silent_loss`), and run a synthetic unlink/rename negative test from a non-system FOEDUS-enrolled cgroup.
