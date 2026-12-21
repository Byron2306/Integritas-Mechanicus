#!/usr/bin/env python3
"""Offline test suite for beast_crystal_r24c.py against compiled R24 .so libraries."""

from __future__ import annotations

import dataclasses
import json
import random
import sys
import unittest
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import beast_crystal_r24c as br  # noqa: E402


class TestBeastCrystalR24C(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.paths = br.resolve_r24_paths()
        cls.engine = br.CrystalGraphEngine(cls.paths["graph_so"], cls.paths["split_bin"])
        cls.abi = br.QuorumStateABI(cls.paths["abi_so"])
        cls.boot_id = str(uuid.uuid4())
        cls.now_ns = 500_000_000_000

    def _valid_quorum(self, **overrides) -> br.QuorumStateV1:
        base = dict(
            updated_boottime_ns=self.now_ns - 10_000_000_000,
            expires_boottime_ns=self.now_ns + 600_000_000_000,
            active_generation=18,
            boot_id=self.boot_id,
            abi_version=1,
            quorum_ok=1,
            approvals_count=2,
            max_vote_age_s=15,
        )
        base.update(overrides)
        return br.QuorumStateV1(**base)

    def test_01_exhaustive_sweep_modes_0_1_2(self) -> None:
        ref = bytes(255 ^ (a & b) for a in range(256) for b in range(256))
        for mode in (0, 1, 2):
            self.assertEqual(self.engine.sweep(mode), ref)
        with self.assertRaises(br.CrystalR24CError):
            self.engine.sweep(3)

    def test_02_selective_vs_dense_randomized_edits(self) -> None:
        rng = random.Random(20261221)
        n = 64
        parents = [-1, -1, -1, -1, -1, -1]
        for i in range(3, n):
            parents.extend([rng.randrange(0, i), rng.randrange(0, i)])
        enabled = [1] * n
        inputs = [0x12, 0x34, 0x56]
        with (
            self.engine.create_graph(n, parents, enabled, inputs, select=1, mode=2) as g_sel,
            self.engine.create_graph(n, parents, enabled, inputs, select=0, mode=0) as g_den,
        ):
            self.assertEqual(g_sel.snapshot(), g_den.snapshot())
            for _ in range(40):
                i_rew = rng.randrange(3, n)
                ops = [
                    (0, rng.randrange(0, 3), rng.randrange(0, 256), 0),
                    (1, rng.randrange(3, n), rng.randrange(0, 2), 0),
                    (2, i_rew, rng.randrange(-1, i_rew), rng.randrange(-1, i_rew)),
                ]
                d_sel, _, _ = g_sel.apply_batch(ops)
                d_den, _, _ = g_den.apply_batch(ops)
                self.assertGreaterEqual(d_sel, 0)
                self.assertEqual(d_den, n)
                self.assertEqual(g_sel.snapshot_root(), g_den.snapshot_root())
            self.assertEqual(g_sel.snapshot(), g_den.snapshot())

    def test_03_graph_bounds_cycle_and_oob_fail_closed(self) -> None:
        with self.assertRaises(br.CrystalR24CError):
            self.engine.create_graph(2, [-1, -1, -1, -1], [1, 1], [0, 0, 0])
        parents = [-1, -1, -1, -1, -1, -1, 0, 1, 2, 3]
        with self.engine.create_graph(5, parents, [1, 1, 1, 1, 1], [1, 2, 3]) as g:
            with self.assertRaisesRegex(br.CrystalR24CError, "rc=-2"):
                g.apply_batch([(1, 99, 1, 0)])  # OOB node
            with self.assertRaisesRegex(br.CrystalR24CError, "rc=-3"):
                g.apply_batch([(2, 4, 4, 1)])  # cycle attempt a >= i
            with self.assertRaisesRegex(br.CrystalR24CError, "rc=-3"):
                g.apply_batch([(0, 0, 300, 0)])  # out-of-range byte

    def test_04_quorum_abi_56b_pass(self) -> None:
        raw = self._valid_quorum().to_bytes()
        self.assertEqual(len(raw), 56)
        ok, rc, reason = self.abi.verify_bytes(
            raw,
            now_ns=self.now_ns,
            expected_generation=18,
            expected_boot_id=self.boot_id,
        )
        self.assertTrue(ok)
        self.assertEqual(rc, 0)
        self.assertEqual(reason, "OK")

    def test_05_quorum_abi_rejects_bad_length(self) -> None:
        ok, rc, _ = self.abi.verify_bytes(
            b"\x00" * 55,
            now_ns=self.now_ns,
            expected_generation=18,
            expected_boot_id=self.boot_id,
        )
        self.assertFalse(ok)
        self.assertEqual(rc, -1)

    def test_06_quorum_abi_rejects_wrong_version(self) -> None:
        raw = self._valid_quorum(abi_version=2).to_bytes()
        ok, rc, _ = self.abi.verify_bytes(
            raw, now_ns=self.now_ns, expected_generation=18, expected_boot_id=self.boot_id
        )
        self.assertFalse(ok)
        self.assertEqual(rc, -2)

    def test_07_quorum_abi_rejects_quorum_not_ok(self) -> None:
        raw = self._valid_quorum(quorum_ok=0).to_bytes()
        ok, rc, _ = self.abi.verify_bytes(
            raw, now_ns=self.now_ns, expected_generation=18, expected_boot_id=self.boot_id
        )
        self.assertFalse(ok)
        self.assertEqual(rc, -3)

    def test_08_quorum_abi_rejects_insufficient_approvals(self) -> None:
        raw = self._valid_quorum(approvals_count=1).to_bytes()
        ok, rc, _ = self.abi.verify_bytes(
            raw, now_ns=self.now_ns, expected_generation=18, expected_boot_id=self.boot_id
        )
        self.assertFalse(ok)
        self.assertEqual(rc, -4)

    def test_09_quorum_abi_rejects_generation_mismatch(self) -> None:
        raw = self._valid_quorum(active_generation=17).to_bytes()
        ok, rc, _ = self.abi.verify_bytes(
            raw, now_ns=self.now_ns, expected_generation=18, expected_boot_id=self.boot_id
        )
        self.assertFalse(ok)
        self.assertEqual(rc, -5)

    def test_10_quorum_abi_rejects_boot_id_mismatch(self) -> None:
        raw = self._valid_quorum(boot_id=str(uuid.uuid4())).to_bytes()
        ok, rc, _ = self.abi.verify_bytes(
            raw, now_ns=self.now_ns, expected_generation=18, expected_boot_id=self.boot_id
        )
        self.assertFalse(ok)
        self.assertEqual(rc, -6)

    def test_11_quorum_abi_rejects_expired_and_future(self) -> None:
        raw_exp = self._valid_quorum(expires_boottime_ns=self.now_ns).to_bytes()
        ok, rc, _ = self.abi.verify_bytes(
            raw_exp, now_ns=self.now_ns, expected_generation=18, expected_boot_id=self.boot_id
        )
        self.assertFalse(ok)
        self.assertEqual(rc, -7)

        raw_fut = self._valid_quorum(updated_boottime_ns=self.now_ns + 1).to_bytes()
        ok2, rc2, _ = self.abi.verify_bytes(
            raw_fut, now_ns=self.now_ns, expected_generation=18, expected_boot_id=self.boot_id
        )
        self.assertFalse(ok2)
        self.assertEqual(rc2, -7)

    def test_12_r24c_envelope_bind_verify_and_tamper_fail_closed(self) -> None:
        raw = self._valid_quorum().to_bytes()
        root = "a" * 64
        env = br.bind_r24c_envelope(
            abi=self.abi,
            lane="r24c_1rtt_unified",
            graph_root_sha256=root,
            quorum_state_bytes=raw,
            expected_boot_id=self.boot_id,
            expected_generation=18,
            now_ns=self.now_ns,
        )
        ok, reason = br.verify_r24c_envelope(
            env,
            abi=self.abi,
            expected_boot_id=self.boot_id,
            expected_generation=18,
            now_ns=self.now_ns,
        )
        self.assertTrue(ok, reason)

        tampered = dataclasses.replace(env, graph_root_sha256="b" * 64)
        ok_t, reason_t = br.verify_r24c_envelope(
            tampered,
            abi=self.abi,
            expected_boot_id=self.boot_id,
            expected_generation=18,
            now_ns=self.now_ns,
        )
        self.assertFalse(ok_t)
        self.assertEqual(reason_t, "COMMITMENT_TAMPERED")

        ok_exp, reason_exp = br.verify_r24c_envelope(
            env,
            abi=self.abi,
            expected_boot_id=self.boot_id,
            expected_generation=18,
            now_ns=env.expires_at_ns + 1,
        )
        self.assertFalse(ok_exp)
        self.assertEqual(reason_exp, "ENVELOPE_EXPIRED_OR_FUTURE")

    def test_13_self_test_receipt(self) -> None:
        receipt = br.self_test()
        self.assertTrue(receipt["ok"])
        self.assertEqual(receipt["checks"]["sweep_65536_modes_0_1_2"], "PASS")
        self.assertEqual(receipt["checks"]["selective_vs_dense_parity"], "PASS")
        self.assertEqual(receipt["checks"]["quorum_abi_56b_verify"], "PASS")
        self.assertEqual(receipt["checks"]["r24c_envelope_bind_verify"], "PASS")


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestBeastCrystalR24C)
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    report = {
        "schema": "arda.beast.crystal_r24c_bridge_report.v1",
        "tests_run": result.testsRun,
        "failures": len(result.failures),
        "errors": len(result.errors),
        "passed": result.wasSuccessful(),
        "self_test": br.self_test() if result.wasSuccessful() else None,
    }
    (HERE / "BEAST_R24C_BRIDGE_REPORT.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8"
    )
    raise SystemExit(0 if result.wasSuccessful() else 1)
