# ARDA Gen17 — Mandatory Production Quorum Enforcement

Promotes ARDA routine quorum evaluation from advisory shadow/live reporting (`never_alters_verdict: true`) to **mandatory fail-closed enforcement** across both:

1. **`arda-grade` (`valinor_os_grade_live.py` -> `quorum_shadow.py` v3 -> `quorum_enforcement.py`)**: fails closed (`ok: false`, `hardware_rooted_os_grade: false`, `altered_verdict: true`, `failures += ["quorum:<reason>"]`, non-zero exit code) whenever routine quorum is not verified green, fresh, policy-pinned, and bound to the live kernel `boot_id`.
2. **`arda-sophia-foedus-refresh.service` (`30-gen17-mandatory-quorum-gate.conf` -> `foedus_quorum_gate.py`)**: `ExecStartPre=` pre-flight gate refuses to renew Sophia's FOEDUS projection unless routine quorum is verified green for the current boot.

## Enforcement Config (`arda.quorum.enforcement_config.v1`)

Installed at `/etc/arda/quorum/enforcement.json`:

- `mode`: `"mandatory"` or `"shadow"` (corrupt/unparseable/invalid config fails closed).
- `fail_closed`: `true` (required when `mode == "mandatory"`).
- `enforce_on_grade`: `true`
- `enforce_on_foedus_refresh`: `true`
- `required_tier`: `"routine"`
- `pinned_policy_id`: `"arda-gen16-quorum-routine-v2-acer0502"`
- `pinned_policy_sha256`: `"8daeb859375a105b36423ab4b152c03a84fa54ece65ab14239445c19b54ddeff"`
- `max_vote_age_s`: `900` (matches routine vote TTL)
- `require_boot_id_match`: `true`
- `min_approvals`: `2`
- `min_distinct_domains`: `2`

## Offline Verification (0 Spend, 0 Root Writes)

```bash
python3 gen17/quorum-enforcement/prove_mandatory_enforcement.py
python3 -m unittest discover -s gen17/quorum-enforcement -p "test_*.py" -v
```

## Operator Installation on Lenovo (Snapshotted + Logged + Rollback-Stamped)

```bash
# 1. Dry-run (default, read-only):
bash gen17/quorum-enforcement/q-50-install-mandatory-quorum.sh --dry-run

# 2. Apply (snapshots all touched paths into /home/byron/gen17-mandatory-quorum-install-<UTC_TS>/):
sudo bash gen17/quorum-enforcement/q-50-install-mandatory-quorum.sh --apply

# 3. Rollback (if ever needed):
sudo bash gen17/quorum-enforcement/q-50-install-mandatory-quorum.sh --rollback /home/byron/gen17-mandatory-quorum-install-<UTC_TS>
```
