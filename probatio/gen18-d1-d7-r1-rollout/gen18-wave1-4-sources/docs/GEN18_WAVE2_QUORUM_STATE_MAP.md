# ARDA GEN18 Wave 2 — Shared Quorum State Map (`arda_quorum_state_map`)

## Overview

Wave 2 (`feat/gen18-wave2-quorum-state-map`, PR #17) extends the Gen18 BPF LSM (`bpf/arda_physical_lsm.foedus-gen18.c`) and loader (`loader/foedus_gen18_loader.c`) with a 1-slot pinned `arda_quorum_state_map` (`BPF_MAP_TYPE_ARRAY`, 56-byte `struct arda_quorum_state_v1`) and `FOEDUS_EFFECT_NET_EGRESS_MODEL` (bit 18, non-colliding with `FOEDUS_ABSOLUTE_DENY_MASK` `0x2f800`).

Paired with `EdgeK-BEAST` (`feat/wave2-xdp-arda-quorum-gate`), BEAST X6 reads `/sys/fs/bpf/arda/arda_quorum_state_map` read-only and fails open to `XDP_PASS` (normal kernel stack) on any missing, stale, contested, or mismatched quorum state.

## 56-Byte ABI Contract (`struct arda_quorum_state_v1`, `<5Q4I`)

| Offset | Size | Type | Field | Description |
|---:|---:|---|---|---|
| 0 | 8 | `__u64` | `updated_boottime_ns` | Monotonic timestamp of last quorum round |
| 8 | 8 | `__u64` | `expires_boottime_ns` | Fail-closed deadline if verifier stale |
| 16 | 8 | `__u64` | `active_generation` | Bound ARDA active generation |
| 24 | 8 | `__u64` | `boot_id_lo` | Lower 64 bits of kernel `boot_id` UUID |
| 32 | 8 | `__u64` | `boot_id_hi` | Upper 64 bits of kernel `boot_id` UUID |
| 40 | 4 | `__u32` | `abi_version` | `1` (`ARDA_QUORUM_ABI_VERSION`) |
| 44 | 4 | `__u32` | `quorum_ok` | `1` = green (>=2 distinct domains), `0` = degraded/contested |
| 48 | 4 | `__u32` | `approvals_count` | Distinct domain approvals counted |
| 52 | 4 | `__u32` | `max_vote_age_s` | Freshness bound in seconds (default `300`) |

## Amendment #3 Invariants (Freshness, `boot_id`, `active_generation`)

`gen18/quorum-state/arda_quorum_state_writer.py` requires ALL of the following before setting `quorum_ok = 1`:
- `quorum_ok == true` and `decision == "allow"`
- `len(distinct_domains) >= 2` (e.g. `cloud-hf` + `lan-acer`)
- `oldest_counted_vote_age_s <= max_vote_age_s` and `now_boottime_ns < expires_boottime_ns`
- `boot_id` matches the active host `boot_id` UUID
- `active_generation` matches the active ARDA generation (`> 0`)

## Post-Soak Rollout Gate

- **Do NOT deploy to the live host until the AETERNITAS-specific 72-hour soak clears: approximately Wednesday, 23 December 2026 at 15:59 SAST or later** (72 hours after the 20 Dec 2026 15:59 SAST AETERNITAS-FOEDUS rollout).
