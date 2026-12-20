# AETERNITAS-FOEDUS: Three-Lifecycle Bounded Evidence & Reconciling BPF Map Renewal

## Problem Statement

Under GEN17 `lsm/file_open` enforcement, `foedus_protected_inode_map` is a fixed-capacity BPF hash map (`max_entries = 256`, keyed by `(inode, kernel_dev)`). Prior to this change:

1. Every 30-minute Sophia projection refresh created a new per-event JSON file under `/var/lib/arda/foedus/events/` and replaced `sophia-current.json` via atomic rename (creating a new inode each cycle).
2. `populate-protected-inodes.py` walked all regular files under `/var/lib/arda/foedus` and only added rows (`BPF_MAP_UPDATE_ELEM`); it never evicted dead/orphan inodes.
3. The systemd refresh drop-in invoked re-pin with `-` and `--no-block`, causing capacity exhaustion (`too_many_protected_inodes` or `E2BIG`) to fail open silently.

## AETERNITAS Three-Lifecycle Model for FOEDUS

Inheriting the `arda-renovatio-II` continuity conventions (`minimum_free_rows`, `SHA256SUMS`, structured JSON receipts), FOEDUS protected files are separated into three distinct lifecycles:

| Lifecycle | Files | Inode Budget | Update Semantics |
| --- | --- | --- | --- |
| **1. Constitutional Authority** | `/etc/arda/foedus/authority.key`, active signed deployment envelope | Fixed **2** | Immutable across refreshes; changes only on governed deployment renewal |
| **2. Operational Authorization** | `sophia-current.json`, active Sophia receipt, `sophia/journal.sqlite`, `sophia/replay.sqlite` | Bounded **~4** | Updated **in-place** (`flock` + `lseek(0)` + write + `ftruncate` + `fsync`) so `st_ino` never churns |
| **3. Historical Evidence** | `archive/segment-NNNNNN.jsonl`, `archive/segment-NNNNNN.seal.json` | Bounded **1 to few** | Hash-chained append-only JSONL segments with bounded rotation & cryptographic sealing |

Because historical evidence stays inside `archive/` and is explicitly pinned by `populate-protected-inodes.py`, FOEDUS-enrolled cgroups (including Sophia) remain blocked from reading or tampering with historical evidence.

## Schemas

### `arda.foedus.evidence-segment.v1` (`gen16/foedus-sophia/foedus_evidence_archive.py`)

Each line in `archive/segment-NNNNNN.jsonl` is canonical JSON (`sort_keys=True, separators=(",", ":")`):

- `schema`: `"arda.foedus.evidence-segment.v1"`
- `segment_id`: integer segment index (`0` for compacted legacy Segment 0, `1+` for live segments)
- `seq`: strictly contiguous 0-based sequence number across the entire archive
- `ts_utc`: ISO-8601 UTC timestamp
- `prev_sha256`: previous entry `entry_sha256` (`"0"*64` for genesis)
- `event`: full lifecycle receipt payload
- `entry_sha256`: SHA-256 over canonical JSON of all fields excluding `entry_sha256`

### `arda.foedus.evidence-segment-seal.v1`

Written to `archive/segment-NNNNNN.seal.json` on segment rotation (`max_entries=1024` or `max_bytes=4 MiB`) or explicit `seal`:

- `segment_id`, `segment_file`, `first_seq`, `last_seq`, `entry_count`
- `prev_segment_sha256`, `first_prev_sha256`, `last_entry_sha256`, `segment_sha256`
- `sealed_at_utc`, `seal_sha256`

### `arda.foedus.reconcile-receipt.v1` (`gen17/rollout/populate-protected-inodes.py --reconcile`)

Emitted after every `--reconcile` pass:

- `schema`: `"arda.foedus.reconcile-receipt.v1"`
- `ts_utc`, `map_name`, `pin`, `max_entries`, `expected_count`
- `resident_before`, `resident_after`, `added`, `evicted`, `free_rows`, `minimum_free_rows`
- `lifecycle_counts`: `{"constitutional": ..., "operational": ..., "historical": ...}`
- `errors`, `ok`

Reconciliation evicts non-live/orphan keys (`BPF_MAP_GET_NEXT_KEY` + `BPF_MAP_DELETE_ELEM`) **before** inserting new keys so orphans cannot trigger `E2BIG`, then verifies readback and enforces `free_rows >= minimum_free_rows` (default `64`).

## Fail-Loud Refresh Hooks & Soak Guard

- `arda-foedus-protected-inodes-refresh.service` runs `populate-protected-inodes.py --reconcile --min-free-rows 64`.
- The systemd drop-ins on `arda-sophia-foedus-refresh.service` and `arda-sophia-retire.service` invoke `systemctl start arda-foedus-protected-inodes-refresh.service` **without** the silent `-` prefix or `--no-block`, surfacing any reconcile or capacity failure immediately.
- `gen17/reproduction-and-soak/verify_soak.py` supports `--map-snapshot <path>`, `--min-free-rows <N>`, `--require-bpf-capacity`, and `--skip-bpf-capacity` to verify map headroom, zero orphans, and zero missing protected inodes.

## Safe Post-Soak Deployment & Rollback Procedure

> **IMPORTANT:** Do NOT deploy to a live host during an active 72-hour qualification soak. Updating `foedus_lifecycle.py`, `foedus_evidence_archive.py`, or `populate-protected-inodes.py` modifies measured/governed files and requires a planned re-admission window.

1. **Snapshot & Log Everything (Pre-Deploy):**
   - Capture a timestamped backup directory with `SHA256SUMS` of `/usr/local/libexec/arda/foedus/`, `/usr/local/libexec/arda/foedus/gen17/`, `/etc/systemd/system/arda-foedus-protected-inodes-refresh.service`, drop-ins, and `/var/lib/arda/foedus/`.
   - Record a rollback stamp (`ROLLBACK-STAMP`) pointing to the snapshot directory.
2. **Compact Legacy Events (Dry-Run First):**
   - `sudo python3 /usr/local/libexec/arda/foedus/foedus_evidence_archive.py compact --state-dir /var/lib/arda/foedus --dry-run`
   - `sudo python3 /usr/local/libexec/arda/foedus/foedus_evidence_archive.py compact --state-dir /var/lib/arda/foedus --archive-originals --backup-dir <SNAPSHOT_DIR>/legacy-events-backup`
   - `sudo python3 /usr/local/libexec/arda/foedus/foedus_evidence_archive.py verify --archive-dir /var/lib/arda/foedus/archive`
3. **Install Updated Modules & Fail-Loud Hooks:**
   - Install `foedus_evidence_archive.py`, updated `foedus_lifecycle.py`, updated `populate-protected-inodes.py`, and re-run `g17-72-install-repin-hooks.sh --apply` (which snapshots existing units and writes `g17-72.ROLLBACK-STAMP`).
   - Perform governed re-admission for any measured executable/script changes.
4. **Reconcile & Verify:**
   - `sudo python3 /usr/local/libexec/arda/foedus/gen17/populate-protected-inodes.py --reconcile --min-free-rows 64 --receipt-out /tmp/foedus-reconcile-receipt.json`
   - Verify `ok: true`, `evicted >= 0`, `orphans == 0`, `free_rows >= 64`.
   - Pass `--map-snapshot /tmp/foedus-reconcile-receipt.json` to `verify_soak.py`.
5. **Rollback (if needed):**
   - Run `sudo bash gen17/rollout/g17-72-install-repin-hooks.sh --rollback <LOGDIR>` and restore files from `<SNAPSHOT_DIR>` verified against `SHA256SUMS`.
