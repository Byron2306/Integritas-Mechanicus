# ARDA Gen18 Phase 2 Live-Activation Plan (Waves 1-4 + CUSTODIA + Crystal Compute R24C)

Package directory: `/data/byron/PROBATIO-GEN18-ROLLOUT-PREP/phase2/`
Prerequisite: Phase 1 staged via `sudo bash /data/byron/PROBATIO-GEN18-ROLLOUT-PREP/gen18_rollout_stage.sh --apply`.

## 1. Verified Live Valinor Capabilities (21 Dec 2026, Read-Only Inspection)
- **Kernel & LSM:** `6.12.111-valinor` with active LSM stack `lockdown,capability,landlock,yama,apparmor,tomoyo,bpf,ipe,ima,evm`.
- **IPE SecurityFS (Wave 3):** `/sys/kernel/security/ipe/{enforce,new_policy,policies,success_audit}` is mounted and live (`policies/` currently empty). Phase 2 keeps IPE strictly permissive (`enforce=0`) and handles PKCS#7 signature enforcement honestly without touching GRUB/MOK.
- **BPF FS (Wave 1):** `/sys/fs/bpf` is mounted (`1700 root:root`). `arda-audit-ringbuf.service` uses `ConditionPathExists=/sys/fs/bpf/arda/arda_audit_ringbuf`; Phase 2 ensures `/var/lib/arda/foedus/archive` (`0750`), enables the unit, and reports exact runtime status (`ENABLED_STARTED` vs `ENABLED_CONDITION_UNMET_NO_BPF_RINGBUF`).
- **Routine Quorum & CUSTODIA (Wave 2):** `arda-quorum-routine.service` runs `/usr/local/libexec/arda/quorum-live/q-30-collect-routine-quorum.py --apply` using `/etc/arda/quorum/collector.json`, currently reading `/home/byron/.config/arda/hf-client.token` and `/home/byron/.cache/huggingface/token`. Phase 2 copies both to `/etc/arda/credentials/` (`0600 root:root`, originals untouched, contents never printed), updates `collector.json` atomically, attaches `gen18_quorum_state_hook.py` via systemd drop-in, and **auto-rolls back if live 2/2 quorum drops**.
- **Portable Proofs (Wave 4):** Installs `arda-gen18-portable-proofs.{service,timer}` (hourly, offline, 0 CF/Rekor spend) to export and clean-room verify RATS/RFC 9711 EAT (+ C2SP tlog-tiles when archive has records) into `/var/lib/arda/gen18/portable-proofs/`.
- **BEAST Crystal Compute / R24C (`--beast-r24c`):** Installs `beast_crystal_r24c.py` + `split.bin` into `/usr/local/libexec/arda/foedus/gen18/r24/`, writes `/etc/arda/gen18/crystal-r24c.env`, wires a `.pth` file into `EdgeK-BEAST/.venv` (zero git working-tree dirt), and runs the native `libgraph_r24.so` + `libarda_gen18_abi.so` + `R24CEnvelope` self-test.

## 2. Execution Order
1. Verify seals & dry-run (non-root, 0 writes):
   ```bash
   cd /data/byron/PROBATIO-GEN18-ROLLOUT-PREP && sha256sum -c SHA256SUMS && bash gen18_rollout_stage.sh --dry-run
   cd /data/byron/PROBATIO-GEN18-ROLLOUT-PREP/phase2 && sha256sum -c SHA256SUMS && bash gen18_phase2_activate.sh --dry-run
   ```
2. Apply Phase 1 (staged files, 0 restarts):
   ```bash
   sudo bash /data/byron/PROBATIO-GEN18-ROLLOUT-PREP/gen18_rollout_stage.sh --apply
   ```
3. Apply Phase 2 (live activation, snapshotted, auto-rollback on Wave 2 quorum drop):
   ```bash
   sudo bash /data/byron/PROBATIO-GEN18-ROLLOUT-PREP/phase2/gen18_phase2_activate.sh --apply --all
   ```
   (Granular flags also supported: `--wave1`, `--wave2-custodia`, `--wave3-ipe`, `--wave4-proofs`, `--beast-r24c`.)
4. Verify all components & print Gen18 R1 72-hour epoch policy:
   ```bash
   sudo bash /data/byron/PROBATIO-GEN18-ROLLOUT-PREP/phase2/gen18_phase2_verify.sh
   ```

## 3. One-Command Rollback
- Roll back Phase 2 only: `sudo bash /data/byron/PROBATIO-GEN18-ROLLOUT-PREP/phase2/gen18_phase2_rollback.sh --apply`
- Roll back Phase 1 as well: `sudo bash /data/byron/PROBATIO-GEN18-ROLLOUT-PREP/gen18_rollback.sh --apply`
