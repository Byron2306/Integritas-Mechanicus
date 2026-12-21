# ARDA Gen17 AETERNITAS Soak Waiver Record (Option B)

- **Waiver ID:** `ARDA-GEN17-WAIVER-OPTION-B-20261221`
- **Decision:** `OPTION_B_WAIVE_REMAINING_GEN17_SOAK_AND_SOAK_GEN18_UNDER_R1`
- **Authorized By:** Byron Bunt (`2026-12-21T09:03:00+02:00` / `2026-12-21T07:03:00Z`)
- **Captured At:** `2026-12-21T09:09:57+02:00` (`2026-12-21T07:09:57Z`)
- **Host:** `debian` (Valinor / Lenovo)

## 1. Evidence Preservation Guarantee
- Original soak ledger `/var/lib/arda/qualification/soak-history.jsonl` is **untouched** and its complete SHA-256 hash chain from genesis is preserved intact.
- Original `verify_soak.py` (SHA-256 `9df7c6291e38e61064450ede36af338673464223c5fdc6192ebfc0a91bca0376`) is preserved alongside the new `verify_soak_r1.py` for side-by-side comparison.

## 2. Directly Verified Read-Only Live State (Non-Root, 0 `sudo`)
- **Active `boot_id`:** `82ca22e1-f55d-47fd-9453-5b3adf60b1c6`
- **Multi-boot continuity (`verify_soak.py --live`):** **PASS** — 5 total boots, 3 Rekor-anchored boots (`319617239`, `321731643`, `323164322`), pinned manifest `measured-6524e9b6e6264525a57af8a4636cdda9`, pinned manifest digest `sha256:bb449535afa0cf7a1633f82088f684b51b3b769234395a2d4bc07362784356fe`, pinned PCR11 `7c4919b6e8951898640fd7ec46fb2726fbeed3d0ef0b341a4cb8603fe3f15863`.
- **Service stability (`verify_soak.py --live`):** **PASS** — 10/10 checked ARDA units active (`NRestarts == 0` across all 8 services; `arda-soak-recorder.timer` and `arda-quorum-routine.timer` active/waiting).
- **Quorum enforcement (`/etc/arda/quorum/enforcement.json`):** `mode=mandatory`, `fail_closed=true`, `min_approvals=2`, `min_distinct_domains=2`, `max_vote_age_s=600`, `pinned_policy_id=arda-gen16-quorum-routine-v2-acer0502`, `pinned_policy_sha256=8daeb859375a105b36423ab4b152c03a84fa54ece65ab14239445c19b54ddeff`.
- **Sophia profile (`/etc/arda/foedus/sophia-effects.json`):** `gen17`.
- **AETERNITAS rollout boundary (`/var/log/arda/aeternitas-foedus-rollout-20261220T135822Z/reconcile-receipt.json`):** Completed `2026-12-20 15:59:15 SAST` (`2026-12-20T13:59:15Z`), `foedus_protected_inode_map` `resident_after=13`, `free_rows=243/256` (`minimum_free_rows=64`), `ok=true`.
- **Live ledger access:** `/var/lib/arda/qualification/` is `0750 root:root` (`permission_denied_no_sudo`). Per standing non-root prep rules, no `sudo` was executed; `gen18_rollout_stage.sh` Phase 1 automatically captures and seals the exact root-verified ledger record count, hash-chain status, and tail SHA-256 into the rollback bundle before staging any Gen18 file.

## 3. Historical Ledger Transitions & Post-Recovery Baseline
*(From prior root MidSoak inspection; pending root capture in `gen18_rollout_stage.sh` Phase 1)*

| Seq | Event | Timestamp (SAST) | Timestamp (UTC) |
|---:|---|---|---|
| 12 | Entered degraded state | 2026-12-20 08:34:00 SAST | 2026-12-20T06:34:00Z |
| 14 | Recovered | 2026-12-20 08:54:00 SAST | 2026-12-20T06:54:00Z |
| 64 | Entered insufficient quorum (INCIDENTIA I) | 2026-12-20 17:18:00 SAST | 2026-12-20T15:18:00Z |
| 67 | Recovered to 2/2 green quorum | 2026-12-20 17:48:56 SAST | 2026-12-20T15:48:56Z |

- **Continuous post-recovery green streak:** `15.351 hours` (from `2026-12-20 17:48:56 SAST` to `2026-12-21T09:09:57+02:00`, 0 post-recovery drift).

## 4. Waiver Rationale
1. **Non-expiring historical drift:** `verify_soak.py` rejects any ledger with `drift_count > 0` (`unexpected_drift:4`), so waiting until Wednesday 23 Dec 2026 alone would still fail automatically.
2. **Closed qualification loopholes:** `verify_soak_r1.py` (AETERNITAS Requalification R1) closes both loopholes found in `verify_soak.py` (2-sample 7d pass without sampling cadence/max-gap checks, and unpinned `active_generation`/`quorum.mode`).
3. **Direct Gen18 72-hour R1 soak:** Rolling Gen18 (`CUSTODIA CREDENTIALIUM`, Waves 1–4, `HeadAuth`, `R24C`) requires live qualification against its actual deployed identities and runtime state anyway. Waiving the remaining Gen17 soak after `15.351h` of clean post-recovery operation avoids double-soaking while applying the stricter 72-hour R1 bar directly to Gen18.
