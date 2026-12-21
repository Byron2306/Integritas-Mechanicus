# ARDA Gen18 Wave 1 (audit ringbuf): read-only diagnosis, 2026-12-21 SAST

Verdict: NOT safe to activate live during the 72h R1 soak. No standalone ringbuf pin exists; the ringbuf only comes from loading the Gen18 LSM object.

Evidence
- /etc/systemd/system/arda-audit-ringbuf.service: ConditionPathExists=/sys/fs/bpf/arda/arda_audit_ringbuf; ExecStart=... arda_ringbuf_consumer.py verify --archive-dir /var/lib/arda/foedus/archive. "verify" only checks the archive hash chain; the consumer has no live ring-buffer reader (subcommands: decode, ingest-fixture, reconcile, verify). State: enabled, inactive, ConditionResult=no.
- Installed consumer import is broken: arda_ringbuf_consumer.py:19-24 resolves REPO_ROOT/gen16/foedus-sophia = /usr/local/libexec/arda/gen16/foedus-sophia (missing). Running it gives ModuleNotFoundError: foedus_evidence_archive. It works only with PYTHONPATH=/usr/local/libexec/arda/foedus (tested against /tmp archive: ok=true).
- Ringbuf is a map inside the Gen18 LSM object: bpf/arda_physical_lsm.foedus-gen18.c:385-387 (plus arda_audit_seq, arda_audit_loss_counters). Only that object's LSM hooks call arda_emit_audit_event().
- Live kernel runs Gen17: pid 1157 foedus_gen17_loader .../gen17-foedus-r1/.../arda_physical_lsm.foedus-gen17.o. Gen17 has 15 maps and 2 LSM hooks (bprm_check_security, file_open); no ringbuf.
- loader/foedus_gen18_loader.c:2-5, boot mode refuses existing pins (lines 338-344); cutover mode (line 381+) loads the Gen18 object, reuses the live ARDA pins, and attaches/pins 4 LSM hooks (bprm, file_open, inode_unlink, inode_rename) stacked on Gen17. That is a live LSM change.
- gen18/rollout/g18-10-wave1-rollout.sh: "NEVER run during an active 72h soak"; it only stages the consumer and unit ("STAGED_READY_FOR_CUTOVER").
- docs/GEN18_WAVE1_RINGBUF_INODE_GUARD.md: do not deploy until the soak window clears.
- arda-grade map check is presence-based, not an exact count: os_enforcement_service.py:615-624 / 657-666 set all_required_present=false only when a required pin is missing; valinor_os_grade.py:119-124. Extra pins alone would not fail it.
- hooks=6 / maps=21 are hard-coded constants in phase2/gen18_export_portable_proofs.py:85-88 (Gen18 target topology, programs=6 maps=21 per loader check-offline), not live measurements. Live is 2 hooks / 15 maps.
- Measured manifest measured-6524e9b6... (137 entries) does not list the Gen17/Gen18 BPF .o or loaders, nor /usr/local/libexec/arda. PCR11 is enforced, but a runtime BPF load does not extend PCR11. The soak risk comes from changing live LSM enforcement and the arda-ring0 coordinated loader state, not from the manifest hash.

Offline checks (scratch copy /tmp/w1src)
- make gen18-bpf gen18-loader: rc=0; loader check-offline: GEN18_TOPOLOGY_CHECK=PASS programs=6 maps=21
- gen18/audit-ringbuf/tests: Ran 18 tests, OK
