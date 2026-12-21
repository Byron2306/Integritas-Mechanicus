# ARDA Gen18 Staged Rollout Plan (Option B + AETERNITAS Requalification R1)

## Overview
Following Byron's **Option B** decision (21 Dec 2026 09:03 SAST), this package:
1. Formally records the Gen17 soak waiver (`GEN17_SOAK_WAIVER.json` / `GEN17_SOAK_WAIVER.md`) while preserving the complete original soak ledger and hash chain untouched.
2. Installs **AETERNITAS Requalification R1** (`verify_soak_r1.py`) alongside the legacy verifier (`verify_soak_legacy_ref.py`).
3. Stages the verified Gen18 runtime modules (`CUSTODIA CREDENTIALIUM`, Waves 1–4, `HeadAuth`, `R24C`) with full pre-write snapshotting, checksums, logging, and one-command rollback.

## Exact Files Staged by `gen18_rollout_stage.sh --apply`

| Category | Source (on Lenovo) | Target Path | Mode |
|---|---|---|---|
| R1 Verifier | `PROBATIO-GEN18-ROLLOUT-PREP/verify_soak_r1.py` | `/usr/local/libexec/arda/qualification/verify_soak_r1.py` | `0755` |
| Gen17 Waiver | `PROBATIO-GEN18-ROLLOUT-PREP/GEN17_SOAK_WAIVER.{json,md}` | `/var/lib/arda/qualification/GEN17_SOAK_WAIVER.{json,md}` | `0640` |
| CUSTODIA & HeadAuth | `PROBATIO-R24-GEN18-BIND/{custodia_credentialium,gen18_wave1_4_headauth_bind}.py` | `/usr/local/libexec/arda/foedus/gen18/` | `0755` |
| Wave 1 (RingBuf) | `PROBATIO-R24-GEN18-BIND/integritas-src/gen18/audit-ringbuf/arda_ringbuf_consumer.py` | `/usr/local/libexec/arda/foedus/gen18/arda_ringbuf_consumer.py` | `0755` |
| Wave 1 Unit (disabled) | `PROBATIO-R24-GEN18-BIND/integritas-src/gen18/audit-ringbuf/arda-audit-ringbuf.service` | `/etc/systemd/system/arda-audit-ringbuf.service` | `0644` |
| Wave 2 (Quorum State) | `PROBATIO-R24-GEN18-BIND/integritas-src/gen18/quorum-state/arda_quorum_state_writer.py` | `/usr/local/libexec/arda/foedus/gen18/arda_quorum_state_writer.py` | `0755` |
| Wave 3 (IPE Policy) | `PROBATIO-R24-GEN18-BIND/integritas-src/gen18/ipe-floor/arda-ipe-policy.txt` | `/usr/local/libexec/arda/foedus/gen18/arda-ipe-policy.txt` | `0644` |
| Wave 4 (Portable Proofs) | `PROBATIO-R24-GEN18-BIND/integritas-src/gen18/portable-proofs/{arda_rats_eat_export,arda_tlog_tiles_export,verify_portable_proofs}.py` | `/usr/local/libexec/arda/foedus/gen18/` | `0755` |
| R24C & ABI Native Libs | `PROBATIO-R24-QUAL/track_{a,b}/lib*.so` + `PROBATIO-R24C-SRC/*.py` | `/usr/local/libexec/arda/foedus/gen18/r24/` | `0755` |
| Credential Root | *(created if absent)* | `/etc/arda/credentials` | `0700` |

## Safety Guarantees
- **Pre-write snapshot:** Copies `/usr/local/libexec/arda/qualification`, `/usr/local/libexec/arda/foedus`, `/var/lib/arda/qualification` (including `soak-history.jsonl`), `/etc/arda/quorum`, `/etc/arda/foedus`, and all `arda-*.{service,timer}` units into `/var/backups/arda-gen18-rollout-<STAMP>/snapshot/`, seals `SNAPSHOT_SHA256SUMS`, and saves the stamp to `/var/backups/arda-gen18-rollout-LATEST.stamp`.
- **Root Gen17 Waiver Capture:** Automatically runs `verify_soak_legacy_ref.py --live` and `verify_soak_r1.py --live` as root *before* modifying any file and saves both JSON receipts in `pre-rollout-receipts/`.
- **Zero disruption:** Runs `systemctl daemon-reload` only; restarts 0 services; leaves `arda-audit-ringbuf.service` disabled; never touches GRUB, boot, MOK, kernel, or BPF LSM maps; spends 0 CF leaves / 0 Rekor entries.

## Pre-Flight Git Status
- `Byron2306/Integritas-Mechanicus` currently has **0 open PRs**.
- Local branch `feat/gen18-custodia-credentialium-wave1-4-bind` in `/data/byron/PROBATIO-R24-GEN18-BIND/pr-clone` holds the Gen18 CUSTODIA + Wave 1–4 bind commits if you want to push/open a PR and merge into `foedus-gen16-sophia-enrolment` / `main` after reviewing.

## Copy-Paste Execution Commands (on Lenovo)

```bash
# 1. Verify package seal & dry-run (non-root, 0 writes)
cd /data/byron/PROBATIO-GEN18-ROLLOUT-PREP
sha256sum -c SHA256SUMS
bash gen18_rollout_stage.sh --dry-run

# 2. Execute snapshotted, logged, rollback-stamped rollout (root)
sudo bash /data/byron/PROBATIO-GEN18-ROLLOUT-PREP/gen18_rollout_stage.sh --apply

# 3. Verify post-rollout health & print Gen18 R1 72h epoch policy template
sudo bash /data/byron/PROBATIO-GEN18-ROLLOUT-PREP/gen18_post_rollout_check.sh

# 4. (If ever needed) One-command rollback to exact pre-rollout snapshot
sudo bash /data/byron/PROBATIO-GEN18-ROLLOUT-PREP/gen18_rollback.sh --apply
```
