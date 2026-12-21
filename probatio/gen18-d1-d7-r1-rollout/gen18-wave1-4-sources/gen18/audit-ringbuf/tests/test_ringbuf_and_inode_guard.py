#!/usr/bin/env python3
"""Offline unit & negative tests for ARDA GEN18 Wave 1 (P3 Audit RingBuf + P5a Inode Guard)."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "gen18" / "audit-ringbuf"))
sys.path.insert(0, str(REPO_ROOT / "gen16" / "foedus-sophia"))
sys.path.insert(0, str(REPO_ROOT / "gen17" / "reproduction-and-soak"))

import arda_ringbuf_consumer as consumer  # noqa: E402
from foedus_evidence_archive import ArchiveError, EvidenceArchive, verify_archive  # noqa: E402
import verify_soak  # noqa: E402


class TestGen18Wave1RingbufAndInodeGuard(unittest.TestCase):
    def test_bpf_compile_and_elf_sections(self) -> None:
        bpf_src = REPO_ROOT / "bpf" / "arda_physical_lsm.foedus-gen18.c"
        loader_src = REPO_ROOT / "loader" / "foedus_gen18_loader.c"
        self.assertTrue(bpf_src.is_file())
        self.assertTrue(loader_src.is_file())
        with tempfile.TemporaryDirectory() as td:
            out_obj = Path(td) / "arda_physical_lsm.foedus-gen18.o"
            out_loader = Path(td) / "foedus_gen18_loader"
            proc = subprocess.run(
                [
                    "clang", "-O2", "-g", "-target", "bpf", "-D__TARGET_ARCH_x86",
                    "-Wall", "-Werror", f"-I{REPO_ROOT / 'bpf'}",
                    "-c", str(bpf_src), "-o", str(out_obj),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"clang failed: {proc.stderr}")
            sec = subprocess.run(
                ["readelf", "-SW", str(out_obj)],
                capture_output=True,
                text=True,
                check=True,
            ).stdout
            for required in (
                "lsm/bprm_check_security",
                "lsm/file_open",
                "lsm/inode_unlink",
                "lsm/inode_rename",
                ".maps",
            ):
                self.assertIn(required, sec)

            # Compile loader and run offline check script
            pkg = subprocess.run(
                ["pkg-config", "--cflags", "--libs", "libbpf"],
                capture_output=True,
                text=True,
                check=True,
            ).stdout.split()
            lproc = subprocess.run(
                ["cc", "-O2", "-g", "-Wall", "-Wextra", "-Werror", "-o", str(out_loader), str(loader_src), *pkg],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(lproc.returncode, 0, f"cc failed: {lproc.stderr}")
            chk = subprocess.run(
                [str(REPO_ROOT / "tools" / "gen18_offline_check.sh"), str(out_obj), str(out_loader)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(chk.returncode, 0, f"offline check failed: {chk.stdout}\n{chk.stderr}")
            self.assertIn("GEN18_OFFLINE_CHECK=PASS", chk.stdout)

    def test_abi_parity_96_bytes(self) -> None:
        self.assertEqual(consumer.AUDIT_EVENT_STRUCT.size, 96)
        bpf_text = (REPO_ROOT / "bpf" / "arda_physical_lsm.foedus-gen18.c").read_text(encoding="utf-8")
        loader_text = (REPO_ROOT / "loader" / "foedus_gen18_loader.c").read_text(encoding="utf-8")
        self.assertIn("_Static_assert(sizeof(struct arda_audit_event_v1) == 96", bpf_text)
        self.assertIn("_Static_assert(sizeof(struct arda_audit_event_v1) == 96", loader_text)
        raw = consumer.encode_audit_event(
            ts_boottime_ns=25941022881920,
            seq=412,
            cgroup_id=6037,
            generation=16,
            inode=1849302,
            dev=271581186,
            cpu=3,
            pid=612404,
            tgid=612404,
            uid=1000,
            hook_source=3,
            enforcement_mode=3,
            deny_reason=11,
            comm="python3",
        )
        self.assertEqual(len(raw), 96)
        ev = consumer.decode_audit_event(raw, ts_utc="2026-12-23T16:15:02Z")
        self.assertEqual(ev["schema"], "arda.audit.ringbuf-event.v1")
        self.assertEqual(ev["hook_source"], "inode_unlink")
        self.assertEqual(ev["deny_reason"], 11)
        self.assertEqual(ev["deny_label"], "FOEDUS_DENY_UNLINK_PROTECTED")
        self.assertTrue(ev["enforced"])
        self.assertTrue(ev["foedus_enrolled"])
        self.assertEqual(ev["comm"], "python3")

    def test_decode_four_hooks_archive_and_tamper_detection(self) -> None:
        records = [
            consumer.encode_audit_event(
                ts_boottime_ns=1000, seq=1, cgroup_id=6037, generation=16, inode=101, dev=1,
                cpu=0, pid=10, tgid=10, uid=1000, hook_source=1, enforcement_mode=3, deny_reason=5,
                flags=consumer.ARDA_AUDIT_FLAG_ENFORCED, comm="sh",
            ),
            consumer.encode_audit_event(
                ts_boottime_ns=2000, seq=2, cgroup_id=6037, generation=16, inode=102, dev=1,
                cpu=1, pid=11, tgid=11, uid=1000, hook_source=2, enforcement_mode=3, deny_reason=8, comm="cat",
            ),
            consumer.encode_audit_event(
                ts_boottime_ns=3000, seq=3, cgroup_id=6037, generation=16, inode=103, dev=1,
                cpu=2, pid=12, tgid=12, uid=1000, hook_source=3, enforcement_mode=3, deny_reason=11, comm="rm",
            ),
            consumer.encode_audit_event(
                ts_boottime_ns=4000, seq=4, cgroup_id=6037, generation=16, inode=104, dev=1,
                cpu=3, pid=13, tgid=13, uid=1000, hook_source=4, enforcement_mode=3, deny_reason=12, comm="mv",
            ),
        ]
        with tempfile.TemporaryDirectory() as td:
            arch = EvidenceArchive(Path(td) / "archive")
            c = consumer.AuditRingbufConsumer(arch)
            res = c.ingest_batch(records, seq_total=4, loss_total=0)
            self.assertTrue(res["ok"])
            self.assertEqual(res["persisted_count"], 4)
            self.assertFalse(res["loss_receipt_emitted"])
            self.assertEqual(res["accounting"]["produced"], 4)
            self.assertEqual(res["accounting"]["persisted"], 4)
            self.assertEqual(res["accounting"]["lost"], 0)
            self.assertEqual(res["accounting"]["pending"], 0)
            self.assertTrue(res["accounting"]["invariant_ok"])

            ver = verify_archive(Path(td) / "archive")
            self.assertTrue(ver["ok"], f"archive verify failed: {ver}")
            self.assertEqual(ver["total_entries"], 5)  # 4 events + 1 accounting receipt

            # Single-byte tamper detection
            seg = Path(td) / "archive" / "segment-000001.jsonl"
            raw_bytes = bytearray(seg.read_bytes())
            idx = raw_bytes.index(b"inode_rename")
            raw_bytes[idx] = ord("X")
            seg.write_bytes(bytes(raw_bytes))
            tampered = verify_archive(Path(td) / "archive")
            self.assertFalse(tampered["ok"])
            self.assertTrue(len(tampered["errors"]) > 0)

    def test_4way_accounting_positive_loss_and_silent_loss_guard(self) -> None:
        records = [
            consumer.encode_audit_event(
                ts_boottime_ns=5000, seq=1, cgroup_id=6037, generation=16, inode=200, dev=1,
                cpu=0, pid=20, tgid=20, uid=1000, hook_source=3, enforcement_mode=3, deny_reason=11,
            ),
            consumer.encode_audit_event(
                ts_boottime_ns=6000, seq=2, cgroup_id=6037, generation=16, inode=201, dev=1,
                cpu=0, pid=21, tgid=21, uid=1000, hook_source=4, enforcement_mode=3, deny_reason=12,
            ),
        ]
        with tempfile.TemporaryDirectory() as td:
            arch = EvidenceArchive(Path(td) / "archive")
            c = consumer.AuditRingbufConsumer(arch)
            # 7 produced: 2 persisted + 5 lost + 0 pending
            res = c.ingest_batch(records, seq_total=7, loss_total=5)
            self.assertTrue(res["ok"])
            self.assertTrue(res["loss_receipt_emitted"])
            acc = res["accounting"]
            self.assertEqual((acc["produced"], acc["persisted"], acc["lost"], acc["pending"]), (7, 2, 5, 0))
            self.assertTrue(acc["invariant_ok"])

            # verify_soak: passes when loss is attested by loss receipt, fails if silent
            attested = verify_soak.verify_ringbuf_zero_silent_loss(acc, archive_loss_receipts=1)
            self.assertTrue(attested["ok"], attested)
            silent = verify_soak.verify_ringbuf_zero_silent_loss(acc, archive_loss_receipts=0)
            self.assertFalse(silent["ok"])
            self.assertIn("unattested_silent_loss:5", silent["reasons"])

    def test_4way_accounting_nonzero_pending_inflight(self) -> None:
        rec = consumer.reconcile_audit_accounting(produced=10, persisted=6, lost=1)
        self.assertTrue(rec["invariant_ok"])
        self.assertEqual(rec["pending"], 3)
        chk = verify_soak.verify_ringbuf_zero_silent_loss(rec, archive_loss_receipts=1)
        self.assertTrue(chk["ok"])

    def test_4way_accounting_negative_drift_violation(self) -> None:
        rec = consumer.reconcile_audit_accounting(produced=3, persisted=4, lost=1)
        self.assertFalse(rec["invariant_ok"])
        self.assertEqual(rec["pending"], -2)
        self.assertTrue(any("accounting_invariant_violation" in r for r in rec["reasons"]))
        chk = verify_soak.verify_ringbuf_zero_silent_loss(rec, archive_loss_receipts=1)
        self.assertFalse(chk["ok"])

        with tempfile.TemporaryDirectory() as td:
            arch = EvidenceArchive(Path(td) / "archive")
            c = consumer.AuditRingbufConsumer(arch)
            raw = consumer.encode_audit_event(
                ts_boottime_ns=1, seq=1, cgroup_id=1, generation=1, inode=1, dev=1,
                cpu=0, pid=1, tgid=1, uid=0, hook_source=3, enforcement_mode=3, deny_reason=11,
            )
            # seq_total=1, loss_total=1, persisted=1 -> pending = 1 - 1 - 1 = -1 -> violation!
            with self.assertRaises(consumer.AccountingInvariantError):
                c.ingest_batch([raw], seq_total=1, loss_total=1, strict=True)

    def test_negative_corrupt_truncated_and_unknown_version(self) -> None:
        with self.assertRaises(consumer.AuditDecodeError):
            consumer.decode_audit_event(b"\x00" * 95)
        with self.assertRaises(consumer.AuditDecodeError):
            consumer.decode_audit_event(b"\x00" * 97)
        bad_ver = consumer.encode_audit_event(
            ts_boottime_ns=1, seq=1, cgroup_id=1, generation=1, inode=1, dev=1,
            cpu=0, pid=1, tgid=1, uid=0, hook_source=3, enforcement_mode=3, deny_reason=11,
            abi_version=99,
        )
        with self.assertRaises(consumer.AuditDecodeError):
            consumer.decode_audit_event(bad_ver)
        bad_hook = consumer.encode_audit_event(
            ts_boottime_ns=1, seq=1, cgroup_id=1, generation=1, inode=1, dev=1,
            cpu=0, pid=1, tgid=1, uid=0, hook_source=99, enforcement_mode=3, deny_reason=11,
        )
        with self.assertRaises(consumer.AuditDecodeError):
            consumer.decode_audit_event(bad_hook)
        with tempfile.TemporaryDirectory() as td:
            arch = EvidenceArchive(Path(td) / "archive")
            with self.assertRaises(ArchiveError):
                arch.append_audit_event({"schema": "unknown.schema.v1"})

    def test_nt03_rotation_transition_headroom(self) -> None:
        # Steady-state live baseline (14/256) with 3-row rotation/archival transition headroom passes
        ok_res = verify_soak.verify_protected_inode_map_capacity(
            {"resident_after": 14, "expected_count": 14, "max_entries": 256, "missing": 0},
            min_free_rows=64,
            rotation_transition_headroom=verify_soak.DEFAULT_ROTATION_TRANSITION_HEADROOM,
        )
        self.assertTrue(ok_res["ok"], ok_res)
        self.assertEqual(ok_res["free_rows"], 242)
        self.assertEqual(ok_res["peak_free_rows_during_rotation"], 239)

        # Boundary case: resident=192 has free_rows=64 at rest, but drops to 61 (<64) during rotation!
        rot_fail = verify_soak.verify_protected_inode_map_capacity(
            {"resident_after": 192, "expected_count": 192, "max_entries": 256, "missing": 0},
            min_free_rows=64,
            rotation_transition_headroom=verify_soak.DEFAULT_ROTATION_TRANSITION_HEADROOM,
        )
        self.assertFalse(rot_fail["ok"])
        self.assertEqual(rot_fail["peak_free_rows_during_rotation"], 61)
        self.assertTrue(any("rotation_transition_free_rows_below_minimum" in r for r in rot_fail["reasons"]))

    def test_cli_and_rollout_dry_run(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fix = Path(td) / "events.bin"
            fix.write_bytes(
                consumer.encode_audit_event(
                    ts_boottime_ns=9999, seq=1, cgroup_id=6037, generation=16, inode=555, dev=7,
                    cpu=1, pid=42, tgid=42, uid=1000, hook_source=3, enforcement_mode=3, deny_reason=11,
                )
            )
            arch_dir = Path(td) / "archive"
            rc = consumer.main(["ingest-fixture", "--input", str(fix), "--archive-dir", str(arch_dir), "--seq-total", "1", "--loss-total", "0"])
            self.assertEqual(rc, 0)
            self.assertEqual(consumer.main(["verify", "--archive-dir", str(arch_dir)]), 0)
            self.assertEqual(consumer.main(["reconcile", "--produced", "5", "--persisted", "4", "--lost", "0"]), 0)
            self.assertEqual(consumer.main(["reconcile", "--produced", "2", "--persisted", "3", "--lost", "0"]), 1)
        dry = subprocess.run(
            ["bash", str(REPO_ROOT / "gen18" / "rollout" / "g18-10-wave1-rollout.sh"), "--dry-run"],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("GEN18_WAVE1_ROLLOUT=DRY_RUN", dry.stdout)
        self.assertIn("15:59 SAST", dry.stdout)


if __name__ == "__main__":
    unittest.main()
