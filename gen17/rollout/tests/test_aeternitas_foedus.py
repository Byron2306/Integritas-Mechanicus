#!/usr/bin/env python3
"""Offline unit tests for AETERNITAS-FOEDUS three-lifecycle bounded evidence & reconciling BPF map renewal."""
from __future__ import annotations

import importlib.util
import json
import os
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Dict, List, Optional

REPO = Path(__file__).resolve().parents[3]
for _p in (
    REPO / "gen16" / "foedus-sophia",
    REPO / "gen17" / "file-open",
    REPO / "gen17" / "reproduction-and-soak",
    REPO / "gen15" / "foedus",
):
    if _p.is_dir() and str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import foedus_evidence_archive as EA  # noqa: E402
import foedus_lifecycle as LC  # noqa: E402
import verify_soak as VS  # noqa: E402

_pop_spec = importlib.util.spec_from_file_location(
    "populate_protected_inodes",
    REPO / "gen17" / "rollout" / "populate-protected-inodes.py",
)
POP = importlib.util.module_from_spec(_pop_spec)
_pop_spec.loader.exec_module(POP)


class _FakeBpfMap:
    """In-memory fake foedus_protected_inode_map with strict max_entries E2BIG enforcement."""

    def __init__(self, max_entries: int = 256) -> None:
        self.max_entries = max_entries
        self.store: Dict[bytes, bytes] = {}

    def update(self, key: bytes, val: bytes) -> None:
        if key not in self.store and len(self.store) >= self.max_entries:
            raise POP.PopulatorError("protected_map_update_failed errno=7")
        self.store[bytes(key)] = bytes(val)

    def lookup(self, key: bytes) -> Optional[bytes]:
        return self.store.get(bytes(key))

    def delete(self, key: bytes) -> None:
        self.store.pop(bytes(key), None)

    def iter_keys(self) -> List[bytes]:
        return list(self.store.keys())

    def close(self) -> None:
        pass


class TestAeternitasFoedusArchiveAndLifecycle(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="aeternitas-foedus-")
        self.root = Path(self._td.name)
        self.auth_key = self.root / "authority.key"
        self.auth_key.write_text("dummy-test-key-not-real\n", encoding="utf-8")
        self.envelope = self.root / "deployment.signed.json"
        self.envelope.write_text("{}\n", encoding="utf-8")
        self.state_dir = self.root / "foedus-state"
        (self.state_dir / "sophia").mkdir(parents=True)
        (self.state_dir / "sophia" / "journal.sqlite").write_bytes(b"sqlite-j")
        (self.state_dir / "sophia" / "replay.sqlite").write_bytes(b"sqlite-r")

    def tearDown(self) -> None:
        self._td.cleanup()

    def test_100_renewals_flat_inodes_and_intact_chain(self) -> None:
        current = self.state_dir / "sophia-current.json"
        first_ino: Optional[int] = None
        row_counts: List[int] = []

        for i in range(100):
            payload = {
                "schema": LC.SCHEMA_LIFECYCLE_RECEIPT,
                "action": "refresh",
                "cgroup_id": 6037,
                "generation": 16,
                "enrolled": True,
                "cycle": i,
                "timestamp_utc": f"2026-12-20T{i // 60:02d}:{i % 60:02d}:00Z",
            }
            LC._write_lifecycle_receipt(self.state_dir, payload, apply=True)
            ino = current.stat().st_ino
            if first_ino is None:
                first_ino = ino
            else:
                self.assertEqual(ino, first_ino, f"sophia-current.json inode changed on cycle {i}")
            if i in (0, 49, 99):
                plan = POP.collect_rows(
                    authority_key=str(self.auth_key),
                    state_dir=str(self.state_dir),
                    envelope=str(self.envelope),
                    allowlist_only=True,
                )
                self.assertTrue(plan["ok"], plan["errors"])
                row_counts.append(plan["row_count"])

        self.assertFalse((self.state_dir / "events").exists(), "legacy events/ dir must not be created")
        self.assertEqual(row_counts, [6, 6, 6], f"protected inode count must stay flat: {row_counts}")
        self.assertLessEqual(row_counts[-1], 10)

        vres = EA.verify_archive(self.state_dir / "archive")
        self.assertTrue(vres["ok"], vres["errors"])
        self.assertEqual(vres["total_entries"], 100)
        self.assertEqual(vres["segments"], 1)

    def test_single_byte_tamper_caught(self) -> None:
        arch = EA.EvidenceArchive(self.state_dir / "archive", max_entries=10)
        for i in range(6):
            arch.append({"action": "refresh", "cycle": i}, ts_utc=f"2026-12-20T00:0{i}:00Z")
        arch.seal()
        self.assertTrue(EA.verify_archive(self.state_dir / "archive")["ok"])

        # Tamper 1 byte in segment-000001.jsonl
        seg = self.state_dir / "archive" / "segment-000001.jsonl"
        raw = bytearray(seg.read_bytes())
        idx = raw.index(b"refresh")
        raw[idx] = ord("R")
        seg.write_bytes(bytes(raw))
        vres = EA.verify_archive(self.state_dir / "archive")
        self.assertFalse(vres["ok"])
        self.assertTrue(any("entry_sha256_tampered" in e for e in vres["errors"]), vres["errors"])
        self.assertTrue(any("seal_segment_sha256_mismatch" in e for e in vres["errors"]), vres["errors"])

    def test_segment_rotation_and_cross_segment_chain(self) -> None:
        arch = EA.EvidenceArchive(self.state_dir / "archive", max_entries=5)
        for i in range(13):
            arch.append({"action": "refresh", "cycle": i}, ts_utc=f"2026-12-20T00:{i:02d}:00Z")

        vres = EA.verify_archive(self.state_dir / "archive")
        self.assertTrue(vres["ok"], vres["errors"])
        self.assertEqual(vres["segments"], 3)
        self.assertEqual(vres["sealed_segments"], 2)
        self.assertEqual(vres["total_entries"], 13)

        s1 = json.loads((self.state_dir / "archive" / "segment-000001.seal.json").read_text(encoding="utf-8"))
        s2 = json.loads((self.state_dir / "archive" / "segment-000002.seal.json").read_text(encoding="utf-8"))
        self.assertEqual(s2["prev_segment_sha256"], s1["segment_sha256"])

        # Tamper with seal manifest
        s2["entry_count"] = 999
        (self.state_dir / "archive" / "segment-000002.seal.json").write_text(json.dumps(s2), encoding="utf-8")
        vres2 = EA.verify_archive(self.state_dir / "archive")
        self.assertFalse(vres2["ok"])
        self.assertTrue(any("seal_sha256_tampered" in e for e in vres2["errors"]), vres2["errors"])

    def test_legacy_compaction_dry_run_idempotent_and_backup(self) -> None:
        events_dir = self.state_dir / "events"
        events_dir.mkdir()
        for i in range(5):
            (events_dir / f"refresh-6037-20261220T0{i}0000Z.json").write_text(
                json.dumps({"action": "refresh", "cycle": i, "timestamp_utc": f"2026-12-20T0{i}:00:00Z"}),
                encoding="utf-8",
            )
        # 2 retired receipts + 1 active receipt
        (self.state_dir / "sophia-1001-g16.json").write_text(json.dumps({"cgroup_id": 1001, "timestamp_utc": "2026-12-19T10:00:00Z"}), encoding="utf-8")
        (self.state_dir / "sophia-1002-g16.json").write_text(json.dumps({"cgroup_id": 1002, "timestamp_utc": "2026-12-19T11:00:00Z"}), encoding="utf-8")
        active_rec = self.state_dir / "sophia-6037-g16.json"
        active_rec.write_text(json.dumps({"cgroup_id": 6037, "timestamp_utc": "2026-12-20T09:00:00Z"}), encoding="utf-8")
        (self.state_dir / "sophia-current.json").write_text(
            json.dumps({"cgroup_id": 6037, "sophia_receipt_path": str(active_rec)}),
            encoding="utf-8",
        )

        # Dry-run writes nothing
        dr = EA.compact_legacy_events(self.state_dir, dry_run=True)
        self.assertTrue(dr["ok"])
        self.assertEqual(dr["legacy_file_count"], 7)
        self.assertFalse((self.state_dir / "archive").exists())

        # Refuses archive_originals without backup_dir
        with self.assertRaises(EA.ArchiveError):
            EA.compact_legacy_events(self.state_dir, archive_originals=True)

        # Compact + backup originals with SHA256SUMS
        bdir = self.root / "legacy-backup"
        res = EA.compact_legacy_events(self.state_dir, archive_originals=True, backup_dir=bdir)
        self.assertEqual(res["status"], "compacted")
        self.assertEqual(res["legacy_file_count"], 7)
        self.assertEqual(res["archived_originals"], 7)
        self.assertTrue((bdir / "SHA256SUMS").is_file())
        self.assertTrue(active_rec.is_file(), "active receipt must NOT be compacted/removed")
        self.assertTrue((self.state_dir / "sophia-current.json").is_file())

        # Idempotent second run
        res2 = EA.compact_legacy_events(self.state_dir)
        self.assertEqual(res2["status"], "already_compacted")

        # New appends chain seamlessly after segment-000000
        arch = EA.EvidenceArchive(self.state_dir / "archive")
        for i in range(3):
            e = arch.append({"action": "refresh", "post_compact": i})
            self.assertEqual(e["segment_id"], 1)
            self.assertEqual(e["seq"], 7 + i)

        vres = EA.verify_archive(self.state_dir / "archive")
        self.assertTrue(vres["ok"], vres["errors"])
        self.assertEqual(vres["segments"], 2)
        self.assertEqual(vres["sealed_segments"], 1)
        self.assertEqual(vres["total_entries"], 10)


class TestReconcilerAndSoakCapacity(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="aeternitas-reconcile-")
        self.root = Path(self._td.name)
        self.auth_key = self.root / "authority.key"
        self.auth_key.write_text("dummy-test-key-not-real\n", encoding="utf-8")
        self.envelope = self.root / "deployment.signed.json"
        self.envelope.write_text("{}\n", encoding="utf-8")
        self.state_dir = self.root / "foedus-state"
        (self.state_dir / "sophia").mkdir(parents=True)
        (self.state_dir / "sophia" / "journal.sqlite").write_bytes(b"j")
        (self.state_dir / "sophia" / "replay.sqlite").write_bytes(b"r")
        (self.state_dir / "sophia-current.json").write_text("{}\n", encoding="utf-8")
        (self.state_dir / "stray-untracked.tmp").write_text("noise\n", encoding="utf-8")
        EA.EvidenceArchive(self.state_dir / "archive").append({"action": "admit"})

    def tearDown(self) -> None:
        self._td.cleanup()

    def test_allowlist_only_ignores_stray_files_and_classifies_lifecycles(self) -> None:
        plan = POP.collect_rows(
            authority_key=str(self.auth_key),
            state_dir=str(self.state_dir),
            envelope=str(self.envelope),
            allowlist_only=True,
        )
        self.assertTrue(plan["ok"], plan["errors"])
        notes = [r["note"] for r in plan["rows"]]
        self.assertFalse(any("stray-untracked.tmp" in n for n in notes))
        self.assertEqual(plan["lifecycle_counts"]["constitutional"], 2)
        self.assertEqual(plan["lifecycle_counts"]["operational"], 3)
        self.assertEqual(plan["lifecycle_counts"]["historical"], 1)

    def test_reconcile_evicts_orphans_before_add_and_emits_receipt(self) -> None:
        plan = POP.collect_rows(
            authority_key=str(self.auth_key),
            state_dir=str(self.state_dir),
            envelope=str(self.envelope),
            allowlist_only=True,
        )
        fake = _FakeBpfMap(max_entries=256)
        # Fill map to 254/256 with 251 orphan keys + 3 of the 6 live keys
        for i in range(251):
            k = struct.pack("<QII", 9_000_000 + i, 12345, 0)
            fake.update(k, struct.pack("<I", 1))
        for r in plan["rows"][:3]:
            fake.update(bytes.fromhex(r["key_hex"]), bytes.fromhex(r["value_hex"]))
        self.assertEqual(len(fake.store), 254)

        # Adding 3 missing keys without eviction would hit E2BIG (254+3=257>256)
        receipt = POP.reconcile_rows(plan, fake, min_free_rows=64)
        self.assertTrue(receipt["ok"], receipt["errors"])
        self.assertEqual(receipt["schema"], "arda.foedus.reconcile-receipt.v1")
        self.assertEqual(receipt["resident_before"], 254)
        self.assertEqual(receipt["resident_after"], 6)
        self.assertEqual(receipt["evicted"], 251)
        self.assertEqual(receipt["added"], 3)
        self.assertEqual(receipt["free_rows"], 250)
        self.assertEqual(receipt["minimum_free_rows"], 64)
        self.assertEqual(POP.verify_rows(plan, fake), [])

    def test_reconcile_fails_loud_when_min_free_rows_breached(self) -> None:
        plan = POP.collect_rows(
            authority_key=str(self.auth_key),
            state_dir=str(self.state_dir),
            envelope=str(self.envelope),
            allowlist_only=True,
        )
        fake = _FakeBpfMap(max_entries=256)
        receipt = POP.reconcile_rows(plan, fake, min_free_rows=251)
        self.assertFalse(receipt["ok"])
        self.assertTrue(any("free_rows_below_minimum:250<251" in e for e in receipt["errors"]), receipt["errors"])

    def test_verify_soak_map_capacity_pass_and_fail(self) -> None:
        ok_receipt = {
            "schema": "arda.foedus.reconcile-receipt.v1",
            "map_name": "foedus_protected_inode_map",
            "max_entries": 256,
            "expected_count": 8,
            "resident_after": 8,
            "free_rows": 248,
            "ok": True,
        }
        r_ok = VS.verify_protected_inode_map_capacity(ok_receipt, min_free_rows=64)
        self.assertTrue(r_ok["ok"], r_ok["reasons"])
        self.assertEqual(r_ok["free_rows"], 248)

        # Low headroom fails
        r_low = VS.verify_protected_inode_map_capacity(
            {"resident": 200, "expected": 200, "orphans": 0, "missing": 0, "max_entries": 256},
            min_free_rows=64,
        )
        self.assertFalse(r_low["ok"])
        self.assertTrue(any("free_rows_below_minimum:56<64" in x for x in r_low["reasons"]))

        # Orphans fail
        r_orph = VS.verify_protected_inode_map_capacity(
            {"resident": 50, "expected": 44, "orphans": 6, "missing": 0, "max_entries": 256},
            min_free_rows=64,
        )
        self.assertFalse(r_orph["ok"])
        self.assertTrue(any("orphan_protected_inodes:6" in x for x in r_orph["reasons"]))

        # Missing protected inodes fail
        r_miss = VS.verify_protected_inode_map_capacity(
            {"resident": 8, "expected": 10, "orphans": 0, "missing": 2, "max_entries": 256},
            min_free_rows=64,
        )
        self.assertFalse(r_miss["ok"])
        self.assertTrue(any("missing_protected_inodes:2" in x for x in r_miss["reasons"]))

        # End-to-end snapshot integration
        snap_path = REPO / "gen17" / "reproduction-and-soak" / "fixtures" / "operational_snapshot.json"
        snap = json.loads(snap_path.read_text(encoding="utf-8"))
        rep_pass = VS.verify_snapshot(snap, base_dir=snap_path.parent, map_snapshot=ok_receipt)
        self.assertTrue(rep_pass["overall_ok"])
        self.assertTrue(rep_pass["already_verified"]["bpf_map_capacity_ok"])

        rep_fail = VS.verify_snapshot(
            snap,
            base_dir=snap_path.parent,
            map_snapshot={"resident": 210, "expected": 210, "orphans": 0, "missing": 0, "max_entries": 256},
        )
        self.assertFalse(rep_fail["overall_ok"])
        self.assertFalse(rep_fail["already_verified"]["bpf_map_capacity_ok"])

        rep_skip = VS.verify_snapshot(
            snap,
            base_dir=snap_path.parent,
            map_snapshot={"resident": 256, "expected": 256, "orphans": 0, "missing": 0, "max_entries": 256},
            skip_bpf_capacity=True,
        )
        self.assertTrue(rep_skip["overall_ok"])

        rep_req = VS.verify_snapshot(snap, base_dir=snap_path.parent, require_bpf_capacity=True)
        self.assertFalse(rep_req["overall_ok"])


if __name__ == "__main__":
    unittest.main()
