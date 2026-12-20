#!/usr/bin/env python3
"""Offline unit & negative tests for ARDA GEN18 Wave 2 (arda_quorum_state_map & Amendment #3)."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "gen18" / "quorum-state"))

import arda_quorum_state_writer as qw  # noqa: E402

BOOT_ID_A = "82ca22e1-f55d-47fd-9453-5b3adf60b1c6"
_DELETE = object()
BOOT_ID_B = "11111111-2222-3333-4444-555555555555"


def _green_gate(**overrides):
    base = {
        "quorum_ok": True,
        "decision": "allow",
        "distinct_domains": ["cloud-hf", "lan-acer"],
        "oldest_counted_vote_age_s": 120,
        "boot_id": BOOT_ID_A,
        "active_generation": 16,
        "round_id": "r16-20261223T160500Z-9a1c02e4b711",
        "policy_id": "arda-gen16-quorum-routine-v2-acer0502",
    }
    base.update(overrides)
    return base


class TestGen18Wave2QuorumStateMap(unittest.TestCase):
    def test_make_check18_19_maps_and_abi_assert(self) -> None:
        bpf_text = (REPO_ROOT / "bpf" / "arda_physical_lsm.foedus-gen18.c").read_text(encoding="utf-8")
        ldr_text = (REPO_ROOT / "loader" / "foedus_gen18_loader.c").read_text(encoding="utf-8")
        self.assertIn("_Static_assert(sizeof(struct arda_quorum_state_v1) == 56", bpf_text)
        self.assertIn("_Static_assert(sizeof(struct arda_quorum_state_v1) == 56", ldr_text)
        self.assertIn("FOEDUS_EFFECT_NET_EGRESS_MODEL", bpf_text)
        self.assertEqual(qw.QUORUM_STATE_STRUCT.size, 56)

        proc = subprocess.run(
            ["make", "-C", str(REPO_ROOT), "check18"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"make check18 failed:\n{proc.stdout}\n{proc.stderr}")
        self.assertIn("GEN18_TOPOLOGY_CHECK=PASS", proc.stdout)
        self.assertIn("ELF map symbol present: arda_quorum_state_map", proc.stdout)
        self.assertIn("GEN18_OFFLINE_CHECK=PASS", proc.stdout)

    def test_abi_roundtrip_56_bytes(self) -> None:
        raw = qw.pack_quorum_state_v1(
            updated_boottime_ns=10_000_000_000,
            expires_boottime_ns=310_000_000_000,
            active_generation=16,
            boot_id=BOOT_ID_A,
            quorum_ok=True,
            approvals_count=2,
            max_vote_age_s=300,
        )
        self.assertEqual(len(raw), 56)
        dec = qw.unpack_quorum_state_v1(raw)
        self.assertEqual(dec["boot_id"], BOOT_ID_A)
        self.assertEqual(dec["active_generation"], 16)
        self.assertTrue(dec["quorum_ok"])
        self.assertEqual(dec["approvals_count"], 2)
        self.assertEqual(dec["max_vote_age_s"], 300)

    def test_fresh_green_quorum_admitted(self) -> None:
        res = qw.evaluate_quorum_admission(
            _green_gate(),
            expected_boot_id=BOOT_ID_A,
            expected_generation=16,
            now_boottime_ns=20_000_000_000,
            updated_boottime_ns=10_000_000_000,
            expires_boottime_ns=310_000_000_000,
            max_vote_age_s=300,
        )
        self.assertTrue(res["admitted"], res)
        self.assertTrue(res["quorum_ok"])
        self.assertEqual(res["reasons"], [])
        self.assertEqual(res["payload_bytes"], 56)
        unpacked = qw.unpack_quorum_state_v1(bytes.fromhex(res["payload_hex"]))
        self.assertTrue(unpacked["quorum_ok"])

    def test_negative_stale_vote_rejected(self) -> None:
        res = qw.evaluate_quorum_admission(
            _green_gate(oldest_counted_vote_age_s=301),
            expected_boot_id=BOOT_ID_A,
            expected_generation=16,
            now_boottime_ns=20_000_000_000,
            updated_boottime_ns=10_000_000_000,
            expires_boottime_ns=310_000_000_000,
            max_vote_age_s=300,
        )
        self.assertFalse(res["admitted"])
        self.assertFalse(res["quorum_ok"])
        self.assertTrue(any("stale_vote_age" in r for r in res["reasons"]))

    def test_negative_boot_id_mismatch_rejected(self) -> None:
        res = qw.evaluate_quorum_admission(
            _green_gate(boot_id=BOOT_ID_B),
            expected_boot_id=BOOT_ID_A,
            expected_generation=16,
            now_boottime_ns=20_000_000_000,
            updated_boottime_ns=10_000_000_000,
            expires_boottime_ns=310_000_000_000,
        )
        self.assertFalse(res["admitted"])
        self.assertTrue(any("boot_id_mismatch" in r for r in res["reasons"]))

    def test_negative_active_generation_mismatch_rejected(self) -> None:
        res = qw.evaluate_quorum_admission(
            _green_gate(active_generation=15),
            expected_boot_id=BOOT_ID_A,
            expected_generation=16,
            now_boottime_ns=20_000_000_000,
            updated_boottime_ns=10_000_000_000,
            expires_boottime_ns=310_000_000_000,
        )
        self.assertFalse(res["admitted"])
        self.assertTrue(any("active_generation_mismatch" in r for r in res["reasons"]))

    def test_negative_single_domain_and_degraded_rejected(self) -> None:
        single = qw.evaluate_quorum_admission(
            _green_gate(distinct_domains=["cloud-hf"]),
            expected_boot_id=BOOT_ID_A,
            expected_generation=16,
            now_boottime_ns=20_000_000_000,
            updated_boottime_ns=10_000_000_000,
            expires_boottime_ns=310_000_000_000,
        )
        self.assertFalse(single["admitted"])
        self.assertTrue(any("insufficient_distinct_domains" in r for r in single["reasons"]))

        degraded = qw.evaluate_quorum_admission(
            _green_gate(quorum_ok=False, decision="deny"),
            expected_boot_id=BOOT_ID_A,
            expected_generation=16,
            now_boottime_ns=20_000_000_000,
            updated_boottime_ns=10_000_000_000,
            expires_boottime_ns=310_000_000_000,
        )
        self.assertFalse(degraded["admitted"])
        self.assertTrue(any("quorum_not_green" in r for r in degraded["reasons"]))

    def test_negative_corrupt_binary_and_cli(self) -> None:
        with self.assertRaises(qw.QuorumStateError):
            qw.unpack_quorum_state_v1(b"\x00" * 55)
        bad_ver = qw.pack_quorum_state_v1(
            updated_boottime_ns=1, expires_boottime_ns=2, active_generation=16,
            boot_id=BOOT_ID_A, quorum_ok=True, approvals_count=2, abi_version=99,
        )
        with self.assertRaises(qw.QuorumStateError):
            qw.unpack_quorum_state_v1(bad_ver)
        with tempfile.TemporaryDirectory() as td:
            gp = Path(td) / "gate.json"
            gp.write_text(json.dumps(_green_gate()), encoding="utf-8")
            rc = qw.main([
                "evaluate", "--gate-json", str(gp),
                "--expected-boot-id", BOOT_ID_A, "--expected-generation", "16",
                "--now-ns", "20000000000", "--updated-ns", "10000000000", "--expires-ns", "310000000000",
            ])
            self.assertEqual(rc, 0)


    # ---- Live foedus_quorum_gate.py schema (arda.foedus.quorum_gate.v1) has no generation key ----

    LIVE_GATE_KEYS = (
        "allowed", "approvals_count", "boot_id", "decision", "distinct_domains", "enforced",
        "enforcement_mode", "evaluated_at", "oldest_counted_vote_age_s", "policy_id",
        "policy_sha256", "quorum_ok", "reason", "reasons", "round_id", "schema",
    )

    def _live_gate(self, **overrides):
        """Mirror of the live gate JSON captured on Lenovo (keys exactly as emitted)."""
        base = {
            "allowed": True,
            "approvals_count": 2,
            "boot_id": BOOT_ID_A,
            "decision": "allow",
            "distinct_domains": ["cloud-hf", "lan-acer"],
            "enforced": True,
            "enforcement_mode": "mandatory",
            "evaluated_at": "2026-12-20T15:30:13Z",
            "oldest_counted_vote_age_s": 99,
            "policy_id": "arda-gen16-quorum-routine-v2-acer0502",
            "policy_sha256": "8daeb859375a105b36423ab4b152c03a84fa54ece65ab14239445c19b54ddeff",
            "quorum_ok": True,
            "reason": "ok",
            "reasons": [],
            "round_id": "r16-20261220T152833Z-ea6cbc9b6888",
            "schema": "arda.foedus.quorum_gate.v1",
        }
        base.update(overrides)
        for k, v in list(overrides.items()):
            if v is _DELETE:
                base.pop(k, None)
        return base

    def _eval(self, gate, expected_generation=16):
        return qw.evaluate_quorum_admission(
            gate,
            expected_boot_id=BOOT_ID_A,
            expected_generation=expected_generation,
            now_boottime_ns=20_000_000_000,
            updated_boottime_ns=10_000_000_000,
            expires_boottime_ns=310_000_000_000,
            max_vote_age_s=600,
        )

    def test_live_gate_schema_round_id_generation_resolves(self) -> None:
        gate = self._live_gate()
        self.assertEqual(tuple(sorted(gate)), tuple(sorted(self.LIVE_GATE_KEYS)))
        self.assertNotIn("active_generation", gate)
        self.assertEqual(qw.resolve_gate_generation(gate), (16, "round_id", []))
        res = self._eval(gate)
        self.assertTrue(res["admitted"], res)
        self.assertEqual(res["reasons"], [])
        self.assertEqual(res["gate_generation"], 16)
        self.assertEqual(res["gate_generation_source"], "round_id")
        self.assertFalse(any("invalid_gate_generation" in r for r in res["reasons"]))

    def test_live_gate_captured_refusal_no_invalid_generation(self) -> None:
        # Exact live refusal from round r16-20261220T152833Z-ea6cbc9b6888 (only lan-acer counted).
        gate = self._live_gate(
            allowed=False, approvals_count=1, decision="refuse", distinct_domains=["lan-acer"],
            quorum_ok=False, reason="insufficient", reasons=["approvals 1 < k 2"],
        )
        res = self._eval(gate)
        self.assertFalse(res["admitted"])
        self.assertIn("quorum_not_green:quorum_ok=False,decision='refuse'", res["reasons"])
        self.assertIn("insufficient_distinct_domains:1<2", res["reasons"])
        self.assertFalse(any("generation" in r for r in res["reasons"]), res["reasons"])

    def test_live_gate_round_id_generation_mismatch_fails_closed(self) -> None:
        res = self._eval(self._live_gate(round_id="r15-20261220T152833Z-ea6cbc9b6888"), expected_generation=16)
        self.assertFalse(res["admitted"])
        self.assertFalse(res["quorum_ok"])
        self.assertIn("active_generation_mismatch:15!=16", res["reasons"])

    def test_live_gate_missing_generation_and_round_prefix_fails_closed(self) -> None:
        for rid in ("", None, "round-16-abc", "rXX-20261220T152833Z", "xr16-abc", "r0-20261220T152833Z"):
            gate = self._live_gate(round_id=rid)
            if rid is None:
                gate.pop("round_id")
            res = self._eval(gate)
            self.assertFalse(res["admitted"], rid)
            self.assertTrue(any(r.startswith("invalid_gate_generation") for r in res["reasons"]), (rid, res["reasons"]))

    def test_gate_generation_explicit_and_nested_sources(self) -> None:
        self.assertEqual(qw.resolve_gate_generation({"generation": 16})[0], 16)
        self.assertEqual(qw.resolve_gate_generation({"quorum": {"active_generation": 16}})[:2], (16, "quorum.active_generation"))
        self.assertEqual(qw.resolve_gate_generation({"round": {"generation": 16}})[:2], (16, "round.generation"))
        # Explicit key wins over round_id and is still cross-checked.
        res = self._eval(self._live_gate(active_generation=15))
        self.assertFalse(res["admitted"])
        self.assertIn("active_generation_mismatch:15!=16", res["reasons"])
        # Present-but-invalid explicit key does not silently fall back to round_id.
        for bad in (True, "sixteen", -1, 0, 16.0):
            res = self._eval(self._live_gate(active_generation=bad))
            self.assertFalse(res["admitted"], bad)
            self.assertTrue(any(r.startswith("invalid_gate_generation") for r in res["reasons"]), (bad, res["reasons"]))
        # Conflicting explicit sources fail closed.
        res = self._eval(self._live_gate(active_generation=16, generation=15))
        self.assertFalse(res["admitted"])
        self.assertTrue(any(r.startswith("gate_generation_conflict") for r in res["reasons"]), res["reasons"])

    def test_live_gate_cli_round_id_generation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            gp = Path(td) / "gate.json"
            gp.write_text(json.dumps(self._live_gate()), encoding="utf-8")
            rc = qw.main([
                "evaluate", "--gate-json", str(gp),
                "--expected-boot-id", BOOT_ID_A, "--expected-generation", "16",
                "--now-ns", "20000000000", "--updated-ns", "10000000000", "--expires-ns", "310000000000",
                "--max-vote-age-s", "600",
            ])
            self.assertEqual(rc, 0)


if __name__ == "__main__":
    unittest.main()
