# ARDA Gen18 Wave 1 offline prep package (2026-12-21 SAST)

Status: PREPARED OFFLINE ONLY. Nothing installed, no BPF loaded, no service touched, no sudo used.
Live activation stays blocked until the Gen18 R1 72h soak ends: **Thu 24 Dec 2026 10:16:03 SAST (2026-12-24T08:16:03Z)**.
See WAVE1_DIAGNOSIS.md for the earlier read-only diagnosis.

## Contents
- arda_ringbuf_consumer.py: installed consumer (sha256 0403b03b...) patched:
  - foedus_evidence_archive import fixed: $ARDA_FOEDUS_LIB_DIR, then this file's dir and parents,
    then <repo>/gen16/foedus-sophia, then /usr/local/libexec/arda/foedus, then the historical path.
    Works with no PYTHONPATH (python3 -I tested).
  - NEW BUG FOUND AND FIXED: the installed /usr/local/libexec/arda/foedus/foedus_evidence_archive.py
    (sha256 6de49586...) lacks EvidenceArchive.append_audit_event (repo copy has it), so the installed
    consumer's ingest-fixture crashed with AttributeError even with PYTHONPATH set. The patched consumer
    provides an equivalent schema-validating append shim; the installed archive library is not modified.
  - New subcommand consume-stream: reads continuous framed 96-byte records from stdin (default),
    --input FILE, or --fd N; decodes with the existing decode_audit_event; appends fsync'd hash-chained
    entries through EvidenceArchive; batches (--batch-size 64, --flush-interval 1.0s); on SIGTERM/SIGINT/SIGHUP
    drains the pipe (bounded 5 s), flushes, appends an arda.audit.stream-receipt.v1 and exits.
    Loss tracking: per-CPU seq gaps (arda_audit_seq is per-CPU and increments for lost events too),
    first seq > 1 per CPU counted as lost (disable with --no-assume-start-at-one), duplicate seq and
    seq regressions counted, loss receipts + 4-way accounting receipts archived, JSON summary to stdout
    and optionally --summary-file (atomic). Events stamped with boot_id (--boot-id auto).
- arda_ringbuf_reader.c + offline-build/arda_ringbuf_reader: libbpf reader.
  Live: --map-path (default /sys/fs/bpf/arda/arda_audit_ringbuf) via bpf_obj_get + ring_buffer__new,
  poll --poll-ms (200), validates size == 96, writes raw records to stdout, SIGTERM/SIGINT/SIGHUP ->
  final ring_buffer__consume drain, exit 0; EPIPE from closed consumer -> clean exit.
  Offline: --self-test (size/align/16 offsets via _Static_assert, pipe round trip, wrong-size rejection),
  --fixture FILE (- = stdin). Optional --status-file, --max-records, --quiet. Never loads BPF or creates pins.
- arda_ringbuf_daemon.sh: pipeline wrapper. NOTE: bash closes coproc fds in background jobs, so the
  reader stdout reaches the consumer through a private FIFO in a mktemp dir (removed on exit).
  Forwards SIGTERM/SIGINT/SIGHUP to the reader; reader exits and closes the FIFO; consumer sees EOF and
  flushes. Exit status combines both sides (pipefail semantics); reader failure propagates.
  Test hook ARDA_RINGBUF_FIXTURE streams a fixture instead of the pin (never used by the unit).
- arda-audit-ringbuf.service: ConditionPathExists=/sys/fs/bpf/arda/arda_audit_ringbuf,
  ExecStart=.../arda_ringbuf_daemon.sh, PYTHONPATH=/usr/local/libexec/arda/foedus, KillMode=mixed,
  ProtectSystem=strict, ReadWritePaths=/var/lib/arda/foedus/archive (+ .ringbuf-state for status files).
- wave1_grade_check.py: fail-closed arda-grade gate (ok, 12/12 HW, 7/7 SW, 2/2 green enforcing quorum).
- wave1_post_soak_cutover.sh: dry-run by default; --apply refuses before soak end (exit 3) unless
  --force-override-soak; requires root; snapshots + logs to /var/backups/arda-gen18-wave1-cutover-<STAMP>/,
  writes ROLLBACK-STAMP; check-offline; pre-grade gate; install; loader cutover; start unit; archive verify;
  post-grade gate; automatic rollback on any failure after install.
- wave1_post_soak_rollback.sh: stop unit, verify + restore snapshot, remove new reader/daemon,
  unpin Gen18 link pins (detaches the stacked Gen18 LSM hooks) and Gen18-only audit map pins that were
  recorded absent before the cutover, daemon-reload, arda-grade gate.
- wave1_post_soak_verify.sh: read-only checks (seal, installed files, unit active, ringbuf pin,
  archive verify, arda-grade gate).
- test_wave1_pipeline.py: 20 offline tests.
- reference/: byte copy of the installed consumer + unified diff of the patch.

## Known limits
- Loss that happens after the last delivered record of a CPU is only visible when that CPU emits again;
  the kernel arda_audit_loss_counters map is not read by this reader (records only). Optional
  --loss-counter-file lets an external sampler record kernel loss_total in the summary.
- The rollback's link unpin relies on the pin being the last reference to the Gen18 links (true for the
  loader's disconnect-after-pin design); verify arda-grade and bpftool link list afterwards.
- The live reader path (--map-path) has not been exercised, because that would open /sys/fs/bpf.

## Post-soak commands (Lenovo, after Thu 24 Dec 2026 10:16:03 SAST)
    cd /data/byron/PROBATIO-GEN18-ROLLOUT-PREP/wave1 && sha256sum -c SHA256SUMS
    bash wave1_post_soak_cutover.sh --dry-run
    sudo bash wave1_post_soak_cutover.sh --apply
    sudo bash wave1_post_soak_verify.sh
    # rollback if needed:
    sudo bash wave1_post_soak_rollback.sh --apply
