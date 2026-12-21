"""ARDA R25E2 CONCORDIA SEMANTICA -- Qualification Suite (Gates E2.1-E2.6, E2.8, E2.9)."""

from __future__ import annotations

import hashlib
import os
import subprocess
import sys
from pathlib import Path

import pytest

SERVICES_DIR = Path(__file__).resolve().parents[1] / "services"
BPF_DIR = SERVICES_DIR / "bpf"
REPO_ROOT = Path(__file__).resolve().parents[3]
if str(SERVICES_DIR) not in sys.path:
    sys.path.insert(0, str(SERVICES_DIR))

from arda_audit_abi import (  # noqa: E402
    ARDA_AUDIT_ABI_VERSION,
    ARDA_AUDIT_FLAG_ENFORCED,
    ARDA_DENY_LABELS,
    AUDIT_EVENT_SIZE,
    AeternitasEvidenceArchive,
    AeternitasRingbufIngestor,
    AccountingInvariantError,
    ArchiveIntegrityError,
    AuditDecodeError,
    FOEDUS_DENY_LABELS,
    HOOK_SOURCE_LABELS,
    HeadAuthAdmissionInput,
    PerCpuSequenceReconciler,
    aggregate_percpu_counters,
    decode_audit_event,
    deny_label_for,
    encode_audit_event,
    evaluate_headauth_from_loss_counters,
    parse_c_abi_header,
    reconcile_audit_accounting,
    verify_abi_concordance,
    verify_aeternitas_archive,
)
from measured_boot_replay import parse_tcg2_event_log, replay_pcrs  # noqa: E402


C_PARITY_HARNESS = r'''
#include <stdio.h>
#include <string.h>
#include "arda_audit_abi_v1.h"

int main(void) {
    struct arda_audit_event_v1 ev;
    memset(&ev, 0, sizeof(ev));
    ev.ts_boottime_ns   = 0x0123456789ABCDEFULL;
    ev.seq              = 0x000000010000002AULL;
    ev.cgroup_id        = 0xFEDCBA9876543210ULL;
    ev.generation       = 18ULL;
    ev.inode            = 0x00000000CAFEBABEULL;
    ev.dev              = 0x00800002U;
    ev.cpu              = 11U;
    ev.pid              = 424242U;
    ev.tgid             = 424200U;
    ev.uid              = 1000U;
    ev.hook_source      = ARDA_AUDIT_SRC_SOCKET_CONNECT;
    ev.enforcement_mode = ARDA_MODE_FSVERITY_STRICT;
    ev.deny_reason      = ARDA_DENY_REASON_LOCKDOWN_CONNECT;
    ev.abi_version      = ARDA_AUDIT_ABI_VERSION;
    ev.flags            = ARDA_AUDIT_FLAG_ENFORCED;
    memcpy(ev.comm, "valinor-probe15", 15);
    ev.comm[15] = '\0';

    if (fwrite(&ev, 1, sizeof(ev), stdout) != 96) {
        return 2;
    }
    return 0;
}
'''


def _build_c_event_bytes(tmp_path: Path) -> bytes:
    src = tmp_path / "c_parity_harness.c"
    exe = tmp_path / "c_parity_harness"
    src.write_text(C_PARITY_HARNESS, encoding="utf-8")
    subprocess.run(
        ["gcc", "-O2", "-Wall", "-Wextra", "-Werror", f"-I{BPF_DIR}", str(src), "-o", str(exe)],
        check=True,
        capture_output=True,
        text=True,
    )
    out = subprocess.run([str(exe)], check=True, capture_output=True)
    return out.stdout


def test_e2_1_shared_abi_concordance():
    report = verify_abi_concordance()
    assert report["ok"] is True, f"ABI concordance errors: {report['errors']}"
    assert report["counts"]["arda_deny"] == 13
    assert report["counts"]["foedus_deny"] == 15
    assert report["counts"]["hook_sources"] == 7
    assert report["counts"]["enforcement_modes"] == 4
    bpf_src = (BPF_DIR / "arda_physical_lsm.c").read_text(encoding="utf-8")
    assert '#include "arda_audit_abi_v1.h"' in bpf_src


def test_e2_2_exact_96_byte_c_python_serialization_parity(tmp_path: Path):
    c_raw = _build_c_event_bytes(tmp_path)
    assert len(c_raw) == AUDIT_EVENT_SIZE == 96

    decoded = decode_audit_event(c_raw, ts_utc="2026-12-21T12:00:00Z")
    assert decoded["ts_boottime_ns"] == 0x0123456789ABCDEF
    assert decoded["seq"] == 0x000000010000002A
    assert decoded["cgroup_id"] == 0xFEDCBA9876543210
    assert decoded["generation"] == 18
    assert decoded["inode"] == 0x00000000CAFEBABE
    assert decoded["dev"] == 0x00800002
    assert decoded["cpu"] == 11
    assert decoded["pid"] == 424242
    assert decoded["tgid"] == 424200
    assert decoded["uid"] == 1000
    assert decoded["hook_source_id"] == 5
    assert decoded["hook_source"] == "socket_connect"
    assert decoded["enforcement_mode"] == 2
    assert decoded["enforcement_mode_label"] == "ARDA_MODE_FSVERITY_STRICT"
    assert decoded["deny_reason"] == 13
    assert decoded["deny_label"] == "ARDA_DENY_REASON_LOCKDOWN_CONNECT"
    assert decoded["abi_version"] == 1
    assert decoded["enforced"] is True
    assert decoded["foedus_enrolled"] is False
    assert decoded["comm"] == "valinor-probe15"

    py_raw = encode_audit_event(
        ts_boottime_ns=0x0123456789ABCDEF,
        seq=0x000000010000002A,
        cgroup_id=0xFEDCBA9876543210,
        generation=18,
        inode=0x00000000CAFEBABE,
        dev=0x00800002,
        cpu=11,
        pid=424242,
        tgid=424200,
        uid=1000,
        hook_source=5,
        enforcement_mode=2,
        deny_reason=13,
        abi_version=ARDA_AUDIT_ABI_VERSION,
        flags=ARDA_AUDIT_FLAG_ENFORCED,
        comm="valinor-probe15",
    )
    assert len(py_raw) == 96
    assert py_raw == c_raw
    assert hashlib.sha256(py_raw).hexdigest() == hashlib.sha256(c_raw).hexdigest()

    with pytest.raises(AuditDecodeError):
        decode_audit_event(c_raw[:48])
    bad_ver = encode_audit_event(
        ts_boottime_ns=1, seq=1, cgroup_id=1, generation=1, inode=1, dev=1,
        cpu=0, pid=1, tgid=1, uid=0, hook_source=1, enforcement_mode=0,
        deny_reason=1, abi_version=2,
    )
    with pytest.raises(AuditDecodeError):
        decode_audit_event(bad_ver)


def test_e2_3_exhaustive_denial_code_bijection():
    c_fam = parse_c_abi_header()
    assert len(set(c_fam["arda_deny"].values())) == len(c_fam["arda_deny"]) == len(ARDA_DENY_LABELS)
    assert len(set(c_fam["foedus_deny"].values())) == len(c_fam["foedus_deny"]) == len(FOEDUS_DENY_LABELS)

    assert ARDA_DENY_LABELS[8] == "ARDA_DENY_REASON_VERITY_UNAVAILABLE"
    assert ARDA_DENY_LABELS[9] == "ARDA_DENY_REASON_VERITY_DIGEST_MISS"
    assert ARDA_DENY_LABELS[10] == "ARDA_DENY_REASON_SELECTOR_CHANGED"
    assert ARDA_DENY_LABELS[11] == "ARDA_DENY_REASON_FSVERITY_NOT_ENABLED"
    assert ARDA_DENY_LABELS[12] == "ARDA_DENY_REASON_LOCKDOWN_WRITE"
    assert ARDA_DENY_LABELS[13] == "ARDA_DENY_REASON_LOCKDOWN_CONNECT"

    assert deny_label_for(2, 12, foedus_enrolled=False) == "ARDA_DENY_REASON_LOCKDOWN_WRITE"
    assert deny_label_for(5, 13, foedus_enrolled=False) == "ARDA_DENY_REASON_LOCKDOWN_CONNECT"

    for code, expected in ARDA_DENY_LABELS.items():
        for src in HOOK_SOURCE_LABELS:
            label = deny_label_for(src, code, foedus_enrolled=False)
            assert label == expected
            assert "UNKNOWN" not in label
    for code in FOEDUS_DENY_LABELS:
        for src in HOOK_SOURCE_LABELS:
            label = deny_label_for(src, code, foedus_enrolled=True)
            assert "UNKNOWN" not in label


def test_e2_4_per_cpu_sequence_reconciliation():
    rec = PerCpuSequenceReconciler()
    for cpu, seq in [(0, 1), (3, 1), (1, 1), (0, 2), (3, 2), (0, 3), (1, 2)]:
        rec.observe(cpu, seq)
    assert rec.ok is True
    assert rec.total_gap_events == 0
    assert rec.watermarks == {0: 3, 1: 2, 3: 2}

    rec_bad = PerCpuSequenceReconciler()
    rec_bad.observe(2, 1)
    rec_bad.observe(2, 4)
    rec_bad.observe(2, 4)
    rec_bad.observe(2, 2)
    assert rec_bad.ok is False
    assert len(rec_bad.gaps) == 1
    assert rec_bad.gaps[0].cpu == 2
    assert rec_bad.gaps[0].expected == 2
    assert rec_bad.gaps[0].observed == 4
    assert rec_bad.gaps[0].gap_count == 2
    assert [a.kind for a in rec_bad.anomalies] == ["duplicate", "regression"]


def test_e2_5_loss_counter_accounting():
    seq_zero = {0: 5, 1: 3, 2: 2}
    loss_zero = {0: 0, 1: 0, 2: 0}
    r0 = reconcile_audit_accounting(
        produced=aggregate_percpu_counters(seq_zero),
        persisted=8,
        lost=aggregate_percpu_counters(loss_zero),
        seq_prev=0,
        seq_curr=10,
        loss_prev=0,
        loss_curr=0,
    )
    assert r0["invariant_ok"] is True
    assert r0["pending"] == 2
    assert r0["produced"] == r0["persisted"] + r0["lost"] + r0["pending"]

    seq_loss = {0: 10, 1: 10, 3: 5}
    loss_obs = {0: 0, 1: 2, 3: 1}
    r1 = reconcile_audit_accounting(
        produced=aggregate_percpu_counters(seq_loss),
        persisted=22,
        lost=aggregate_percpu_counters(loss_obs),
        seq_prev=0,
        seq_curr=25,
        loss_prev=0,
        loss_curr=3,
    )
    assert r1["invariant_ok"] is True
    assert r1["lost"] == 3
    assert r1["pending"] == 0

    with pytest.raises(AccountingInvariantError):
        reconcile_audit_accounting(produced=10, persisted=9, lost=3, strict=True)
    with pytest.raises(AccountingInvariantError):
        reconcile_audit_accounting(produced=5, persisted=5, lost=0, seq_prev=10, seq_curr=8, strict=True)


def test_e2_6_real_tpm_pcr_comparison():
    log_path = Path("/sys/kernel/security/tpm0/binary_bios_measurements")
    pcr_dir = Path("/sys/class/tpm/tpm0/pcr-sha256")
    if not (log_path.exists() and os.access(log_path, os.R_OK) and pcr_dir.is_dir()):
        pytest.skip("Real TPM2 event log or pcr-sha256 sysfs not readable on this host")

    events = parse_tcg2_event_log(log_path.read_bytes())
    replayed = replay_pcrs(events)
    assert len(events) > 0
    assert len(replayed) > 0

    for idx, banks in sorted(replayed.items()):
        hw_val = (pcr_dir / str(idx)).read_text(encoding="utf-8").strip().lower()
        assert banks["sha256"].lower() == hw_val, f"PCR[{idx}] replay != hardware TPM2"


def test_e2_8_aeternitas_event_ingestion(tmp_path: Path):
    c_raw = _build_c_event_bytes(tmp_path)
    e2 = encode_audit_event(
        ts_boottime_ns=0x0123456789ABD000,
        seq=1,
        cgroup_id=0x1111222233334444,
        generation=18,
        inode=123456,
        dev=0x00800002,
        cpu=0,
        pid=9001,
        tgid=9001,
        uid=1000,
        hook_source=2,
        enforcement_mode=2,
        deny_reason=12,
        flags=ARDA_AUDIT_FLAG_ENFORCED,
        comm="aeternitas-tst",
    )
    e3 = encode_audit_event(
        ts_boottime_ns=0x0123456789ABD100,
        seq=2,
        cgroup_id=0x1111222233334444,
        generation=18,
        inode=123457,
        dev=0x00800002,
        cpu=0,
        pid=9002,
        tgid=9002,
        uid=1000,
        hook_source=1,
        enforcement_mode=2,
        deny_reason=11,
        flags=ARDA_AUDIT_FLAG_ENFORCED,
        comm="aeternitas-tst",
    )

    archive_dir = tmp_path / "aeternitas_archive"
    archive = AeternitasEvidenceArchive(archive_dir)
    ingestor = AeternitasRingbufIngestor(archive, boot_id="boot-valinor-r25e2")

    res = ingestor.ingest_raw_batch(
        [e2, e3, c_raw],
        percpu_seq={0: 2, 11: 1},
        percpu_loss={0: 0, 11: 0},
        ts_utc="2026-12-21T12:05:00Z",
    )
    assert res["persisted_in_batch"] == 3
    assert res["accounting"]["invariant_ok"] is True
    assert res["accounting"]["produced"] == 3
    assert res["accounting"]["persisted"] == 3
    assert res["accounting"]["lost"] == 0

    seal = archive.seal(ts_utc="2026-12-21T12:05:01Z")
    assert seal["entry_count"] == 4

    verified = verify_aeternitas_archive(archive_dir)
    assert verified["ok"] is True
    assert verified["total_entries"] == 4

    seg_text = archive.segment_path.read_text(encoding="utf-8")
    archive.segment_path.write_text(seg_text.replace("valinor-probe15", "tampered-probe!"), encoding="utf-8")
    with pytest.raises(ArchiveIntegrityError):
        verify_aeternitas_archive(archive_dir)


def test_e2_9_headauth_refusal_under_observed_telemetry_loss():
    base = HeadAuthAdmissionInput(
        abi_version=1,
        quorum_ok=True,
        distinct_domains=2,
        vote_age_s=10,
        max_vote_age_s=300,
        now_ns=1_000_000_000,
        expires_ns=2_000_000_000,
        boot_id="11111111-2222-3333-4444-555555555555",
        host_boot_id="11111111-2222-3333-4444-555555555555",
        active_gen=18,
        host_gen=18,
        seraph_non_expand=True,
        custodia_ok=True,
        nt03_lost=0,
        ticket_boot_id="11111111-2222-3333-4444-555555555555",
        ticket_generation=18,
        ticket_stage="Seed",
    )

    ok_res = evaluate_headauth_from_loss_counters(base, percpu_loss_counters={0: 0, 1: 0, 2: 0, 3: 0})
    assert ok_res["admitted"] is True
    assert ok_res["nt03_lost"] == 0
    assert ok_res["reasons"] == []

    deny_res = evaluate_headauth_from_loss_counters(base, percpu_loss_counters={0: 0, 1: 0, 2: 1, 3: 0})
    assert deny_res["admitted"] is False
    assert deny_res["nt03_lost"] == 1
    assert any("nt03_loss_nonzero:1" in r for r in deny_res["reasons"])

    coq_path = REPO_ROOT / "probatio" / "r24-gen18-head-auth" / "coq" / "HeadAuth.v"
    assert coq_path.exists()
    coq_text = coq_path.read_text(encoding="utf-8")
    assert "Nat.eqb (gh_nt03_lost h) 0" in coq_text
