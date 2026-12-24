#!/usr/bin/env python3
"""Offline tests for the Gen 18 quorum BPF map publisher (publish --apply) and the hook wiring.

No real bpffs access: bpftool is replaced by a mock script, and the "pinned map" is a
regular file in a temporary directory.
"""

from __future__ import annotations

import json
import os
import stat
import struct
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

QS_DIR = Path(__file__).resolve().parents[1]
ROLLOUT_ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(QS_DIR))

import arda_quorum_state_writer as qw  # noqa: E402

WRITER = QS_DIR / "arda_quorum_state_writer.py"
HOOK = ROLLOUT_ROOT / "gen18-rollout-prep" / "phase2" / "gen18_quorum_state_hook.py"
BOOT_ID = "65b11d83-27c5-49bc-98e8-445b7e7e685b"

MOCK_BPFTOOL = r'''#!/usr/bin/env python3
import json, os, sys
args = sys.argv[1:]
log = os.environ.get("MOCK_BPFTOOL_LOG")
if log:
    with open(log, "a") as fh:
        fh.write(json.dumps(args) + "\n")
mode = os.environ.get("MOCK_BPFTOOL_MODE", "ok")
state = os.environ["MOCK_BPFTOOL_STATE"]
if mode == "sleep":
    import time; time.sleep(5)
j = False
if args and args[0] == "-j":
    j = True; args = args[1:]
if args[:2] == ["map", "show"]:
    info = {"id": 207, "type": "array", "name": "arda_quorum_sta", "key_size": 4,
            "value_size": 56, "max_entries": 1}
    if mode == "abi_mismatch":
        info["value_size"] = 48
    print(json.dumps(info)); sys.exit(0)
if args[:2] == ["map", "update"]:
    if mode == "update_fail":
        sys.stderr.write("Error: can't update map: Operation not permitted\n"); sys.exit(255)
    vi = args.index("value")
    data = bytes(int(x, 16) for x in args[vi + 2:])
    with open(state, "wb") as fh:
        fh.write(data)
    sys.exit(0)
if args[:2] == ["map", "lookup"]:
    if mode == "lookup_fail":
        sys.stderr.write("lookup failed\n"); sys.exit(1)
    data = open(state, "rb").read() if os.path.exists(state) else bytes(56)
    if mode == "readback_mismatch":
        data = bytes([data[0] ^ 0xFF]) + data[1:]
    print(json.dumps({"key": ["0x00", "0x00", "0x00", "0x00"],
                      "value": ["0x%02x" % b for b in data]}))
    sys.exit(0)
sys.stderr.write("unknown\n"); sys.exit(2)
'''


def payload(quorum_ok=True, approvals=2, gen=18, max_age=300):
    return qw.pack_quorum_state_v1(
        updated_boottime_ns=10_000_000_000,
        expires_boottime_ns=910_000_000_000,
        active_generation=gen,
        boot_id=BOOT_ID,
        quorum_ok=quorum_ok,
        approvals_count=approvals,
        max_vote_age_s=max_age,
    )


class PublisherTestBase(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.td = Path(self._td.name)
        self.bin = self.td / "quorum_state_v1.bin"
        self.bin.write_bytes(payload())
        self.pin = self.td / "bpf" / "arda_quorum_state_map"
        self.pin.parent.mkdir()
        self.mock = self.td / "mock_bpftool"
        self.mock.write_text(MOCK_BPFTOOL)
        self.mock.chmod(self.mock.stat().st_mode | stat.S_IXUSR)
        self.log = self.td / "bpftool.log"
        self.state = self.td / "map_state.bin"

    def tearDown(self):
        self._td.cleanup()

    def run_publish(self, *extra, mode="ok", bin_path=None):
        env = dict(os.environ, MOCK_BPFTOOL_LOG=str(self.log), MOCK_BPFTOOL_STATE=str(self.state),
                   MOCK_BPFTOOL_MODE=mode)
        cmd = [sys.executable, "-B", str(WRITER), "publish", "--bin", str(bin_path or self.bin),
               "--map-pin", str(self.pin), "--bpftool", str(self.mock), *extra]
        pr = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=30)
        try:
            out = json.loads(pr.stdout)
        except json.JSONDecodeError:
            out = {"raw": pr.stdout, "err": pr.stderr}
        return pr.returncode, out

    def calls(self):
        if not self.log.exists():
            return []
        return [json.loads(l) for l in self.log.read_text().splitlines()]


class TestEncoding(PublisherTestBase):
    def test_payload_is_56_bytes_little_endian_5q4i(self):
        raw = payload()
        self.assertEqual(len(raw), 56)
        fields = struct.unpack("<5Q4I", raw)
        self.assertEqual(fields[2], 18)
        self.assertEqual(fields[5:], (1, 1, 2, 300))
        lo, hi = struct.unpack("<QQ", __import__("uuid").UUID(BOOT_ID).bytes)
        self.assertEqual((fields[3], fields[4]), (lo, hi))

    def test_hex_tokens_and_key(self):
        raw = payload()
        argv = qw.build_bpftool_update_argv("/usr/sbin/bpftool", "/sys/fs/bpf/arda/arda_quorum_state_map", raw)
        self.assertEqual(argv[:9], ["/usr/sbin/bpftool", "map", "update", "pinned",
                                    "/sys/fs/bpf/arda/arda_quorum_state_map", "key", "hex", "00", "00"])
        self.assertEqual(argv[9:11], ["00", "00"])
        self.assertEqual(argv[11:13], ["value", "hex"])
        self.assertEqual(len(argv[13:]), 56)
        self.assertEqual(bytes(int(x, 16) for x in argv[13:]), raw)
        self.assertTrue(all(len(x) == 2 for x in argv[13:]))

    def test_update_argv_rejects_wrong_length(self):
        with self.assertRaises(qw.QuorumStateError):
            qw.build_bpftool_update_argv("bpftool", "/x", b"\x00" * 55)

    def test_offline_publish_validates_and_does_not_touch_bpftool(self):
        rc, out = self.run_publish()
        self.assertEqual(rc, 0)
        self.assertEqual(out["mode"], "offline")
        self.assertEqual(out["payload_bytes"], 56)
        self.assertEqual(out["reason"], "offline_no_map_access")
        self.assertFalse(out["map_updated"])
        self.assertEqual(self.calls(), [])

    def test_out_dir_writes_bin_and_json(self):
        od = self.td / "out"
        rc, out = self.run_publish("--out-dir", str(od))
        self.assertEqual(rc, 0)
        self.assertEqual((od / "quorum_state_v1.bin").read_bytes(), payload())
        self.assertEqual(json.loads((od / "quorum_state_v1.publish.json").read_text())["payload_bytes"], 56)

    def test_hex_source(self):
        env = dict(os.environ)
        pr = subprocess.run([sys.executable, "-B", str(WRITER), "publish", "--hex", payload().hex()],
                            capture_output=True, text=True, env=env)
        self.assertEqual(pr.returncode, 0)
        self.assertEqual(json.loads(pr.stdout)["payload_hex"], payload().hex())

    def test_invalid_payloads_rejected(self):
        bad = self.td / "bad.bin"
        bad.write_bytes(payload()[:55])
        rc, out = self.run_publish("--apply", bin_path=bad)
        self.assertEqual(rc, qw.RC_INVALID_PAYLOAD)
        self.assertIn("invalid_quorum_state_size:55!=56", out["reason"])
        wrong_abi = bytearray(payload())
        struct.pack_into("<I", wrong_abi, 40, 7)
        bad.write_bytes(bytes(wrong_abi))
        rc, out = self.run_publish("--apply", bin_path=bad)
        self.assertEqual(rc, qw.RC_INVALID_PAYLOAD)
        self.assertIn("unsupported_abi_version:7", out["reason"])
        rc, out = self.run_publish("--apply", bin_path=self.td / "nope.bin")
        self.assertEqual(rc, qw.RC_INVALID_PAYLOAD)
        self.assertEqual(self.calls(), [])


class TestMissingPin(PublisherTestBase):
    def test_apply_missing_pin_is_non_fatal(self):
        rc, out = self.run_publish("--apply")
        self.assertEqual(rc, 0)
        self.assertEqual(out["reason"], "map_pin_missing")
        self.assertEqual(out["pin_state"], "missing")
        self.assertFalse(out["map_updated"])
        self.assertEqual(out["map_pin"], str(self.pin))
        self.assertEqual(self.calls(), [])

    def test_apply_missing_pin_require_pin_fails(self):
        rc, out = self.run_publish("--apply", "--require-pin")
        self.assertEqual(rc, qw.RC_PIN_REQUIRED_MISSING)
        self.assertEqual(out["reason"], "map_pin_missing")

    def test_dry_run_missing_pin(self):
        rc, out = self.run_publish("--dry-run")
        self.assertEqual(rc, 0)
        self.assertEqual(out["reason"], "map_pin_missing")
        rc, out = self.run_publish("--dry-run", "--require-pin")
        self.assertEqual(rc, qw.RC_PIN_REQUIRED_MISSING)

    @unittest.skipIf(os.geteuid() == 0, "root ignores directory permissions")
    def test_unreadable_pin_dir_reported_not_missing(self):
        self.pin.write_bytes(b"")
        self.pin.parent.chmod(0)
        try:
            rc, out = self.run_publish("--apply")
        finally:
            self.pin.parent.chmod(0o700)
        self.assertEqual(rc, 0)
        self.assertEqual(out["reason"], "map_pin_unreadable")

    def test_apply_and_dry_run_exclusive(self):
        rc, out = self.run_publish("--apply", "--dry-run")
        self.assertEqual(rc, 2)


class TestPinnedMap(PublisherTestBase):
    def setUp(self):
        super().setUp()
        self.pin.write_bytes(b"")  # stand-in for the bpffs pin

    def test_dry_run_checks_abi_without_update(self):
        rc, out = self.run_publish("--dry-run")
        self.assertEqual(rc, 0)
        self.assertEqual(out["reason"], "dry_run_pin_present_abi_ok")
        self.assertEqual(out["map_info"]["value_size"], 56)
        self.assertFalse(out["map_updated"])
        self.assertEqual([c[:3] for c in self.calls()], [["-j", "map", "show"]])
        self.assertFalse(self.state.exists())

    def test_apply_success_updates_key0_and_verifies_readback(self):
        rc, out = self.run_publish("--apply")
        self.assertEqual(rc, 0, out)
        self.assertTrue(out["map_updated"])
        self.assertTrue(out["readback_match"])
        self.assertEqual(out["reason"], "map_updated_readback_verified")
        self.assertEqual(self.state.read_bytes(), payload())
        calls = self.calls()
        self.assertEqual([c[:3] for c in calls], [["-j", "map", "show"], ["map", "update", "pinned"], ["-j", "map", "lookup"]])
        upd = calls[1]
        self.assertEqual(upd[:10], ["map", "update", "pinned", str(self.pin), "key", "hex", "00", "00", "00", "00"])
        self.assertEqual(upd[10:12], ["value", "hex"])
        self.assertEqual(len(upd[12:]), 56)
        self.assertEqual(bytes(int(x, 16) for x in upd[12:]), payload())

    def test_apply_no_readback(self):
        rc, out = self.run_publish("--apply", "--no-readback")
        self.assertEqual(rc, 0)
        self.assertEqual(out["reason"], "map_updated")
        self.assertIsNone(out["readback_match"])

    def test_apply_update_failure(self):
        rc, out = self.run_publish("--apply", mode="update_fail")
        self.assertEqual(rc, qw.RC_PUBLISH_FAILED)
        self.assertFalse(out["map_updated"])
        self.assertEqual(out["reason"], "bpftool_update_failed:rc=255")
        self.assertIn("Operation not permitted", out["bpftool_stderr"])

    def test_apply_readback_mismatch(self):
        rc, out = self.run_publish("--apply", mode="readback_mismatch")
        self.assertEqual(rc, qw.RC_PUBLISH_FAILED)
        self.assertTrue(out["map_updated"])
        self.assertFalse(out["readback_match"])
        self.assertEqual(out["reason"], "map_updated_readback_mismatch")

    def test_apply_readback_lookup_failure(self):
        rc, out = self.run_publish("--apply", mode="lookup_fail")
        self.assertEqual(rc, qw.RC_PUBLISH_FAILED)
        self.assertTrue(out["reason"].startswith("map_updated_readback_failed"))

    def test_apply_refuses_abi_mismatch(self):
        rc, out = self.run_publish("--apply", mode="abi_mismatch")
        self.assertEqual(rc, qw.RC_PUBLISH_FAILED)
        self.assertIn("map_abi_mismatch:value_size=48", out["reason"])
        self.assertFalse(self.state.exists())

    def test_apply_bpftool_missing(self):
        pr = subprocess.run([sys.executable, "-B", str(WRITER), "publish", "--bin", str(self.bin), "--apply",
                             "--map-pin", str(self.pin), "--bpftool", str(self.td / "no_such_bpftool")],
                            capture_output=True, text=True)
        self.assertEqual(pr.returncode, qw.RC_PUBLISH_FAILED)
        self.assertEqual(json.loads(pr.stdout)["reason"], "bpftool_not_found")

    def test_apply_bpftool_timeout(self):
        rc, out = self.run_publish("--apply", "--timeout-s", "0.5", mode="sleep")
        self.assertEqual(rc, qw.RC_PUBLISH_FAILED)
        self.assertTrue(out["reason"].startswith("bpftool_timeout"))

    def test_lookup_parser_variants(self):
        raw = payload()
        self.assertEqual(qw.parse_bpftool_lookup_value(json.dumps({"value": ["0x%02x" % b for b in raw]})), raw)
        self.assertEqual(qw.parse_bpftool_lookup_value(json.dumps({"value": list(raw)})), raw)
        self.assertEqual(qw.parse_bpftool_lookup_value(json.dumps([{"value": raw.hex()}])), raw)
        self.assertIsNone(qw.parse_bpftool_lookup_value("not json"))


MOCK_GRADE = r'''#!/usr/bin/env python3
import json
print(json.dumps({"active_generation": 18, "active_manifest_id": "m",
  "quorum_shadow": {"outcome": "green", "approvals": ["acer:debian-1", "hf:Byron230686"], "max_vote_age_s": 300}}))
'''


@unittest.skipUnless(HOOK.is_file(), "hook source not present")
class TestHookPublishes(unittest.TestCase):
    """Run the real hook in a sandbox: fake arda-grade on PATH, temp state dir, mock bpftool."""

    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.td = Path(self._td.name)
        self.state_dir = self.td / "state"
        bindir = self.td / "bin"
        bindir.mkdir()
        g = bindir / "arda-grade"
        g.write_text(MOCK_GRADE)
        g.chmod(0o755)
        self.bindir = bindir
        # Sandbox copy of the installed layout.
        self.gen18 = self.td / "gen18"
        self.gen18.mkdir()
        (self.gen18 / "arda_quorum_state_writer.py").write_bytes(WRITER.read_bytes())
        src = HOOK.read_text().replace(
            'WRITER = Path("/usr/local/libexec/arda/foedus/gen18/arda_quorum_state_writer.py")',
            f'WRITER = Path("{self.gen18 / "arda_quorum_state_writer.py"}")').replace(
            'BRIDGE_DIR = Path("/usr/local/libexec/arda/foedus/gen18/r24")',
            f'BRIDGE_DIR = Path("{self.gen18 / "r24"}")')
        self.hook = self.td / "hook.py"
        self.hook.write_text(src)
        self.mock = self.td / "mock_bpftool"
        self.mock.write_text(MOCK_BPFTOOL)
        self.mock.chmod(0o755)
        self.pin = self.td / "arda_quorum_state_map"
        self.map_state = self.td / "map_state.bin"
        self.log = self.td / "bpftool.log"

    def tearDown(self):
        self._td.cleanup()

    def run_hook(self, mode="ok"):
        env = dict(os.environ,
                   PATH=f"{self.bindir}:{os.environ.get('PATH', '')}",
                   ARDA_GEN18_STATE_DIR=str(self.state_dir),
                   ARDA_GEN18_QUORUM_MAP_PIN=str(self.pin),
                   ARDA_GEN18_BPFTOOL=str(self.mock),
                   MOCK_BPFTOOL_LOG=str(self.log), MOCK_BPFTOOL_STATE=str(self.map_state),
                   MOCK_BPFTOOL_MODE=mode)
        return subprocess.run([sys.executable, "-B", str(self.hook)], capture_output=True, text=True,
                              env=env, timeout=60)

    def receipt(self):
        return json.loads((self.state_dir / "quorum_state_v1.json").read_text())

    def test_hook_without_pin_writes_state_and_reports_missing(self):
        pr = self.run_hook()
        self.assertEqual(pr.returncode, 0, pr.stderr)
        b = (self.state_dir / "quorum_state_v1.bin").read_bytes()
        self.assertEqual(len(b), 56)
        d = qw.unpack_quorum_state_v1(b)
        self.assertTrue(d["quorum_ok"])
        self.assertEqual(d["approvals_count"], 2)
        r = self.receipt()
        self.assertEqual(r["payload_source"], "writer_packer")
        self.assertEqual(r["map_publish"]["reason"], "map_pin_missing")
        self.assertEqual(r["map_publish"]["publish_rc"], 0)

    def test_hook_with_pin_publishes_exact_bin_bytes(self):
        self.pin.write_bytes(b"")
        pr = self.run_hook()
        self.assertEqual(pr.returncode, 0, pr.stderr)
        b = (self.state_dir / "quorum_state_v1.bin").read_bytes()
        self.assertEqual(self.map_state.read_bytes(), b)
        r = self.receipt()
        self.assertTrue(r["map_publish"]["map_updated"])
        self.assertEqual(r["map_publish"]["reason"], "map_updated_readback_verified")
        upd = [json.loads(l) for l in self.log.read_text().splitlines() if '"update"' in l][0]
        self.assertEqual(upd[4:9], ["key", "hex", "00", "00", "00"])
        self.assertEqual(upd[9], "00")

    def test_hook_publish_failure_does_not_fail_hook(self):
        self.pin.write_bytes(b"")
        pr = self.run_hook(mode="update_fail")
        self.assertEqual(pr.returncode, 0, pr.stderr)
        r = self.receipt()
        self.assertFalse(r["map_publish"]["map_updated"])
        self.assertEqual(r["map_publish"]["publish_rc"], qw.RC_PUBLISH_FAILED)


class TestHookSourceContract(unittest.TestCase):
    def test_hook_passes_apply_without_require_pin(self):
        src = HOOK.read_text()
        self.assertIn('"publish"', src)
        self.assertIn('"--apply"', src)
        self.assertNotIn('"--require-pin"', src)


if __name__ == "__main__":
    unittest.main()
