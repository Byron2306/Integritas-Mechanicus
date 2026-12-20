# ARDA GEN18 Wave 3 — `lsm/mmap_file` + `lsm/bpf` Hardening (P5b) & Linux 6.12 IPE Floor (P4)

## Overview

Wave 3 (`feat/gen18-wave3-mmap-bpf-ipe-floor`, PR #18) hardens the Gen18 BPF LSM to a **6-hook, 21-map** topology and introduces a narrow ARDA-scoped Linux 6.12 IPE policy floor:

- **`lsm/mmap_file` (`foedus_mmap_file_guard`):** Checks ONLY file-backed `PROT_EXEC` mappings (`file != NULL && (prot & PROT_EXEC)`) for FOEDUS-enrolled cgroups against `arda_verity_identity_map`. Anonymous `PROT_EXEC` JIT mappings (`file == NULL`, Python/V8/CUDA/PyTorch) return immediately before any map lookup (`NT-06`). Defaults to audit mode (`arda_mmap_enforce_mode[0] == 0`).
- **`lsm/bpf` (`foedus_bpf_map_guard`):** Blocks mutating `bpf()` commands (`BPF_MAP_UPDATE_ELEM`, `BPF_MAP_DELETE_ELEM`, batch updates/deletes, `BPF_MAP_FREEZE`, `BPF_PROG_LOAD`, `BPF_LINK_CREATE/UPDATE`) and `BPF_MAP_GET_FD_BY_ID` targeting `arda_protected_map_ids` from FOEDUS-enrolled cgroups, emitting 96B `arda_audit_event_v1` (`FOEDUS_DENY_BPF_MAP_MUTATION = 15`). Non-enrolled cgroups (`system.slice`, operator `bpftool`) exit immediately.
- **`NET_EGRESS_MODEL` (Bit 18):** Added to `tests/FOEDUS-PROJECTION-R1/foedus_projection.py` (`EFFECT_BITS`), verified non-colliding with `FOEDUS_ABSOLUTE_DENY_MASK` (`0x2f800`).
- **Linux 6.12 IPE Floor (`gen18/ipe-floor/arda-ipe-policy.txt`):** Narrow ARDA-scoped policy with GRUB fallback (`ipe.enforce=0`) and permissive rollout script (`gen18/rollout/g18-30-wave3-ipe-permissive.sh`).

## Post-Soak Rollout Gate

- **Do NOT deploy to the live host until the AETERNITAS-specific 72-hour soak clears: approximately Wednesday, 23 December 2026 at 15:59 SAST or later** (72 hours after the 20 Dec 2026 15:59 SAST AETERNITAS-FOEDUS rollout).
