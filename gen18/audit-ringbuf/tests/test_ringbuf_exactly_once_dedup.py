#!/usr/bin/env python3
"""Offline tests for exactly-once (boot_id, cpu, seq, ts_boottime_ns) deduplication in the GEN18 consumer."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "gen18" / "audit-ringbuf"))
sys.path.insert(0, str(REPO_ROOT / "gen16" / "foedus-sophia"))

import arda_ringbuf_consumer as consumer  # noqa: E402
from foedus_evidence_archive import EvidenceArchive, verify_archive  # noqa: E402

TS = "2026-12-20T00:00:00Z"
BOOT_A = "aaaaaaaa-0000-4000-8000-000000000001"
BOOT_B = "bbbbbbbb-0000-4000-8000-000000000002"


def rec(i: int, *, cpu: int | None = None, seq: int | None = None, ts_boot: int | None = None, inode: int | None = None) -> bytes:
    """Record i (1-based) on alternating CPUs with per-CPU seq, like the IGNIS-VII capture."""
    cpu = (i - 1) % 2 if cpu is None else cpu
    return consumer.encode_audit_event(
        ts_boottime_ns=(1000 * i) if ts_boot is None else ts_boot,
        seq=((i + 1) // 2) if seq is None else seq,
        cgroup_id=28, generation=16, inode=(100 + i) if inode is None else inode, dev=26,
        cpu=cpu, pid=100 + i, tgid=100 + i, uid=0, hook_source=3, enforcement_mode=3, deny_reason=11,
    )


def events_in(archive_dir: Path) -> list:
    out = []
    for p in sorted(archive_dir.glob("segment-*.jsonl")):
        for line in p.read_bytes().splitlines():
            ev = json.loads(line)["event"]
            if ev["schema"] == consumer.SCHEMA_RINGBUF_EVENT:
                out.append(ev)
    return out


def assert_balanced(tc: unittest.TestCase, res: dict) -> None:
    acc = res["accounting"]
    tc.assertTrue(acc["invariant_ok"], acc)
    tc.assertEqual(acc["produced"], acc["persisted"] + acc["lost"] + acc["pending"])


class TestExactlyOnceDedup(unittest.TestCase):
    def test_full_replay_appends_nothing_and_counts_duplicates(self) -> None:
        raw = [rec(i) for i in range(1, 8)]
        with tempfile.TemporaryDirectory() as td:
            d = Path(td) / "archive"
            r1 = consumer.AuditRingbufConsumer(EvidenceArchive(d, max_entries=3)).ingest_batch(raw, ts_utc=TS, seq_total=7, loss_total=0)
            self.assertEqual(r1["appended_count"], 7)
            self.assertEqual(r1["duplicates_skipped"], 0)
            before = events_in(d)
            # Fresh consumer instance, as after a crash/restart.
            c2 = consumer.AuditRingbufConsumer(EvidenceArchive(d, max_entries=3))
            r2 = c2.ingest_batch(raw, ts_utc="2026-12-20T00:05:00Z", seq_total=7, loss_total=0)
            self.assertTrue(r2["ok"])
            self.assertEqual(r2["persisted_count"], 7)
            self.assertEqual(r2["appended_count"], 0)
            self.assertEqual(r2["duplicates_skipped"], 7)
            self.assertEqual(c2.total_duplicates_skipped, 7)
            assert_balanced(self, r2)
            self.assertEqual(events_in(d), before)
            v = verify_archive(d)
            self.assertTrue(v["ok"], v)

    def test_replay_across_sealed_and_active_segments(self) -> None:
        raw = [rec(i) for i in range(1, 8)]
        with tempfile.TemporaryDirectory() as td:
            d = Path(td) / "archive"
            a = EvidenceArchive(d, max_entries=3)
            consumer.AuditRingbufConsumer(a).ingest_batch(raw[:5], ts_utc=TS, seq_total=5, loss_total=0)
            a.seal(sealed_at_utc=TS)  # seal whatever is open; remaining entries land in a new active segment
            consumer.AuditRingbufConsumer(EvidenceArchive(d, max_entries=3)).ingest_batch(raw[5:], ts_utc=TS, seq_total=7, loss_total=0)
            sealed = list(d.glob("segment-*.seal.json"))
            active = [p for p in d.glob("segment-*.jsonl") if not (d / (p.stem + ".seal.json")).exists()]
            self.assertTrue(sealed)
            self.assertTrue(active, "expected an unsealed active segment")
            before = events_in(d)
            self.assertEqual(len(before), 7)
            r = consumer.AuditRingbufConsumer(EvidenceArchive(d, max_entries=3)).ingest_batch(raw, ts_utc=TS, seq_total=7, loss_total=0)
            self.assertEqual(r["duplicates_skipped"], 7)
            self.assertEqual(r["appended_count"], 0)
            self.assertEqual(events_in(d), before)
            self.assertTrue(verify_archive(d)["ok"])

    def test_partial_overlap_appends_only_new_events(self) -> None:
        raw = [rec(i) for i in range(1, 9)]
        with tempfile.TemporaryDirectory() as td:
            d = Path(td) / "archive"
            consumer.AuditRingbufConsumer(EvidenceArchive(d, max_entries=3)).ingest_batch(raw[:5], ts_utc=TS, seq_total=5, loss_total=0)
            r = consumer.AuditRingbufConsumer(EvidenceArchive(d, max_entries=3)).ingest_batch(raw[2:], ts_utc=TS, seq_total=6, loss_total=0)
            self.assertEqual(r["duplicates_skipped"], 3)  # events 3..5
            self.assertEqual(r["appended_count"], 3)  # events 6..8
            assert_balanced(self, r)
            got = events_in(d)
            self.assertEqual(len(got), 8)
            keys = [consumer.event_identity(e) for e in got]
            self.assertEqual(len(keys), len(set(keys)))
            self.assertEqual([e["inode"] for e in got], [101 + i for i in range(8)])
            self.assertTrue(verify_archive(d)["ok"])

    def test_duplicates_within_one_batch(self) -> None:
        raw = [rec(1), rec(2), rec(1)]
        with tempfile.TemporaryDirectory() as td:
            d = Path(td) / "archive"
            r = consumer.AuditRingbufConsumer(EvidenceArchive(d)).ingest_batch(raw, ts_utc=TS, seq_total=3, loss_total=0)
            self.assertEqual(r["appended_count"], 2)
            self.assertEqual(r["duplicates_skipped"], 1)
            self.assertEqual(len(events_in(d)), 2)

    def test_different_boot_id_cold_reboot_seq_reset_is_accepted(self) -> None:
        # Same cpu/seq/ts_boottime_ns on both boots: only boot_id separates them.
        boot_a = [rec(1, cpu=0, seq=1, ts_boot=500, inode=11), rec(2, cpu=1, seq=1, ts_boot=600, inode=12)]
        boot_b = [rec(1, cpu=0, seq=1, ts_boot=500, inode=21), rec(2, cpu=1, seq=1, ts_boot=600, inode=22)]
        with tempfile.TemporaryDirectory() as td:
            d = Path(td) / "archive"
            consumer.AuditRingbufConsumer(EvidenceArchive(d), boot_id=BOOT_A).ingest_batch(boot_a, ts_utc=TS, seq_total=2, loss_total=0)
            c = consumer.AuditRingbufConsumer(EvidenceArchive(d))
            r = c.ingest_batch(boot_b, ts_utc=TS, seq_total=2, loss_total=0, boot_id=BOOT_B)
            self.assertEqual(r["appended_count"], 2)
            self.assertEqual(r["duplicates_skipped"], 0)
            # Replaying boot B again is still deduplicated.
            r2 = consumer.AuditRingbufConsumer(EvidenceArchive(d), boot_id=BOOT_B).ingest_batch(boot_b, ts_utc=TS, seq_total=2, loss_total=0)
            self.assertEqual(r2["appended_count"], 0)
            self.assertEqual(r2["duplicates_skipped"], 2)
            evs = events_in(d)
            self.assertEqual([e["boot_id"] for e in evs], [BOOT_A, BOOT_A, BOOT_B, BOOT_B])
            self.assertTrue(verify_archive(d)["ok"])

    def test_seq_reset_same_boot_without_boot_id_is_accepted(self) -> None:
        first = [rec(1, cpu=0, seq=1, ts_boot=500, inode=11)]
        reset = [rec(1, cpu=0, seq=1, ts_boot=9000, inode=31)]
        with tempfile.TemporaryDirectory() as td:
            d = Path(td) / "archive"
            consumer.AuditRingbufConsumer(EvidenceArchive(d)).ingest_batch(first, ts_utc=TS, seq_total=1, loss_total=0)
            r = consumer.AuditRingbufConsumer(EvidenceArchive(d)).ingest_batch(reset, ts_utc=TS, seq_total=1, loss_total=0)
            self.assertEqual(r["appended_count"], 1)
            self.assertEqual(r["duplicates_skipped"], 0)

    def test_identity_conflict_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td) / "archive"
            consumer.AuditRingbufConsumer(EvidenceArchive(d)).ingest_batch([rec(1, inode=11)], ts_utc=TS, seq_total=1, loss_total=0)
            before = events_in(d)
            with self.assertRaises(consumer.DuplicateConflictError):
                consumer.AuditRingbufConsumer(EvidenceArchive(d)).ingest_batch([rec(1, inode=99)], ts_utc=TS, seq_total=1, loss_total=0)
            self.assertEqual(events_in(d), before)

    def test_torn_archive_tail_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td) / "archive"
            consumer.AuditRingbufConsumer(EvidenceArchive(d)).ingest_batch([rec(1), rec(2)], ts_utc=TS, seq_total=2, loss_total=0)
            seg = sorted(d.glob("segment-*.jsonl"))[-1]
            data = seg.read_bytes()
            seg.write_bytes(data[:-10])  # torn tail
            with self.assertRaises(consumer.DedupHydrationError):
                consumer.AuditRingbufConsumer(EvidenceArchive(d))

    def test_opt_out_preserves_legacy_behaviour(self) -> None:
        raw = [rec(1), rec(2)]
        with tempfile.TemporaryDirectory() as td:
            d = Path(td) / "archive"
            consumer.AuditRingbufConsumer(EvidenceArchive(d), deduplicate=False).ingest_batch(raw, ts_utc=TS, seq_total=2, loss_total=0)
            r = consumer.AuditRingbufConsumer(EvidenceArchive(d), deduplicate=False).ingest_batch(raw, ts_utc=TS, seq_total=2, loss_total=0)
            self.assertEqual(r["appended_count"], 2)
            self.assertEqual(len(events_in(d)), 4)


if __name__ == "__main__":
    unittest.main()
