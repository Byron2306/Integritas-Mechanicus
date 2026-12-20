# ARDA Gen17 Independent Reproduction & Sustained Operational Qualification Guide

This directory (`gen17/reproduction-and-soak/`) provides a self-contained, zero-spend reproduction runner (`reproduce.py`) and sustained operational / soak verifier (`verify_soak.py`) so any independent third party can reproduce and audit ARDA's qualification stack from a fresh clone.

## Hard Guarantees

- **0 Cloudflare HSS leaves spent**
- **0 Sigstore Rekor entries written**
- **0 `sudo` required** for offline reproduction or read-only live continuity verification
- **0 network calls** in `--mode offline`
- **Honest soak accounting**: `verify_soak.py` separates *already verified* operational continuity (multi-boot cold persistence, systemd service stability with `NRestarts=0`, hash-chain ledger integrity) from the *sustained multi-day soak window* (exact observed hours vs 72h / 7d targets) and never fabricates or exaggerates soak hours.

## Prerequisites

- Python 3.10+ (standard library only for `verify_soak.py` and `reproduce.py`)
- Optional: `node` 18+ for Cloudflare witness deterministic unit tests (`gen16/quorum/witnesses/cloudflare/quorum-vote.test.mjs`)
- Optional: `cryptography` (for `gen17/crypto-validation/` once PR #12 is merged, and `gen16/quorum/tests/`)
- Optional: OpenSSL >= 3.5 + `gcc` + `libssl-dev` only if running `--include-slow-admission-matrix` (23-case live-key SLH-DSA-SHA2-192s + Cisco `hash-sigs` matrix)

## 1. Independent Third-Party Offline Reproduction (Fresh Clone)

From the repository root:

```bash
python3 gen17/reproduction-and-soak/reproduce.py --mode offline --out-dir /tmp/arda-repro
```

This runs:
1. Clean-room cryptographic & attestation validation (`gen17/crypto-validation/verify_all.py` + unittest suite, automatically discovered when present on the branch).
2. Quorum & admission drill unit tests (`test_verdict_quorum.py`, `test_witness_core.py`, `test_q35_admission_drill.py`, `test_quorum_shadow.py` -- 60 tests).
3. Cloudflare witness deterministic Node.js tests (`quorum-vote.test.mjs` -- 8 tests).
4. Multi-boot continuity, service stability, and hash-chained soak ledger verification (`verify_soak.py --snapshot fixtures/operational_snapshot.json`).
5. Public repository secret scan (`gen16/attestation/tools/secret_scan.py`).

Outputs written to `--out-dir`:
- `reproduction-report.json`: deterministic canonical JSON with self-verifying `report_sha256`, exact git commit, check outcomes, and SHA-256 manifest of all files under `gen17/reproduction-and-soak/`.
- `reproduction-report.md`: human-readable summary.

Run the Qualification #5 unit & tamper test suite:

```bash
python3 -m unittest discover -s gen17/reproduction-and-soak/tests -v
```

## 2. Read-Only Live Host Verification (0 Spend, 0 `sudo`)

On a live ARDA host:

```bash
python3 gen17/reproduction-and-soak/reproduce.py --mode live --out-dir /tmp/arda-repro-live
```

This inspects world-readable `/var/lib/arda/transparency/boot-*.json`, `/proc/sys/kernel/random/boot_id`, `journalctl --list-boots`, and `systemctl show` for all core ARDA services and timers (`NRestarts=0`, active state). If `/var/lib/arda/qualification/soak-history.jsonl` is root-only (`0640 root:root`), the verifier reports `ledger_status: "permission_denied_no_sudo"` rather than failing or guessing.

## 3. Verifying the Live `q-40` Sustained Soak Ledger (72h / 7d Gate)

On the live ARDA host, `arda-soak-recorder.timer` runs `/usr/local/libexec/arda/qualification/q-40-soak-recorder.py` every 10 minutes (2 minutes after `arda-quorum-routine.timer`), appending deduplicated, SHA-256 hash-chained `arda.qualification.soak_record.v1` records to `/var/lib/arda/qualification/soak-history.jsonl` with 0 spend.

To grade the live ledger against the 72-hour (or 168-hour / 7-day) sustained soak gate:

```bash
sudo python3 gen17/reproduction-and-soak/verify_soak.py \
  --live \
  --ledger /var/lib/arda/qualification/soak-history.jsonl \
  --min-soak-hours 72 \
  --require-soak-target
```

## 4. Honest Qualification Accounting (2026-12-20 Snapshot)

| Dimension | Status | Evidence |
|---|---|---|
| Multi-boot cold persistence | **Verified** | 5 consecutive cold boots (`c936fe08`, `b5238f33`, `9e545504`, `f75ccee0`, `82ca22e1`); 3 Rekor-anchored (`319617239`, `321731643`, `323164322`) with identical pinned `manifest_id`, `manifest_digest`, and `pcr11` |
| Core service & timer stability | **Verified** | All 8 core ARDA services active with `NRestarts=0`; `arda-soak-recorder.timer` and `arda-quorum-routine.timer` active/waiting (every 10 min) |
| Append-only hash-chained soak ledger format & verifier | **Verified** | Compatible with live `q-40-soak-recorder.py` (`arda.qualification.soak_record.v1`), verified by positive + negative tamper tests |
| Sustained 72h / 7d multi-day soak window | **Accumulating** | Live `arda-soak-recorder.timer` is actively recording every 10 minutes; 72h / 168h gate passes automatically once wall-clock duration reaches target with zero drift |
