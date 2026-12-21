#!/usr/bin/env python3
"""Offline test suite for the ARDA GEN18 Wave 1 prep package.

Everything runs in a temporary directory. Never uses sudo, never loads BPF, never opens
/sys/fs/bpf, never touches services or system paths. Run:
    PYTHONDONTWRITEBYTECODE=1 python3 -B test_wave1_pipeline.py -v
"""
from __future__ import annotations

import json
import os
import py_compile
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

W1 = Path(__file__).resolve().parent
READER = W1 / "offline-build" / "arda_ringbuf_reader"
CONSUMER = W1 / "arda_ringbuf_consumer.py"
DAEMON = W1 / "arda_ringbuf_daemon.sh"
INSTALLED_LIB = Path("/usr/local/libexec/arda/foedus")
REPO_LIB = Path("/data/byron/PROBATIO-R24-GEN18-BIND/pr-clone/gen16/foedus-sophia")
REC = struct.Struct("<5Q10I16s")
assert REC.size == 96

OFFSETS = {
    "ts_boottime_ns": 0, "seq": 8, "cgroup_id": 16, "generation": 24, "inode": 32, "dev": 40,
    "cpu": 44, "pid": 48, "tgid": 52, "uid": 56, "hook_source": 60, "enforcement_mode": 64,
    "deny_reason": 68, "abi_version": 72, "flags": 76, "comm": 80,
}


def clean_env(**extra: str) -> dict:
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "ARDA_FOEDUS_LIB_DIR")}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env.update(extra)
    return env


def rec(seq: int, cpu: int = 0, ts: int | None = None, hook: int = 2, abi: int = 1) -> bytes:
    return REC.pack(ts if ts is not None else 1_000_000 + seq * 1000 + cpu, seq, 1, 16, 42, 0x0801,
                    cpu, 10, 10, 1000, hook, 3, 0, abi, 3, b"python3\x00".ljust(16, b"\x00"))


def archive_events(adir: Path) -> list:
    out = []
    for seg in sorted(adir.glob("segment-*.jsonl")):
        for line in seg.read_bytes().splitlines():
            if line.strip():
                out.append(json.loads(line)["event"])
    return out


class Wave1PipelineTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="wave1-test-"))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def consumer(self, *args: str, stdin: bytes | None = None, env: dict | None = None, script: Path = CONSUMER):
        return subprocess.run([sys.executable, "-I", "-B", str(script), *args], input=stdin,
                              capture_output=True, env=env or clean_env(), timeout=60)

    # ---- syntax -------------------------------------------------------------------------------
    def test_01_bash_syntax_all_scripts(self) -> None:
        scripts = sorted(W1.glob("*.sh"))
        self.assertGreaterEqual(len(scripts), 4)
        for s in scripts:
            r = subprocess.run(["bash", "-n", str(s)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, f"{s.name}: {r.stderr}")

    def test_02_py_compile_all_python(self) -> None:
        files = sorted(W1.glob("*.py"))
        self.assertGreaterEqual(len(files), 3)
        for f in files:
            py_compile.compile(str(f), cfile=str(self.tmp / (f.name + "c")), doraise=True)

    # ---- import path fix ----------------------------------------------------------------------
    def test_03_import_without_pythonpath_installed_layout(self) -> None:
        r = self.consumer("verify", "--archive-dir", str(self.tmp / "none"))
        self.assertNotIn(b"ModuleNotFoundError", r.stderr)
        d = json.loads(r.stdout)
        self.assertIn("archive_dir_missing", json.dumps(d))

    def test_04_import_resolution_reports_installed_foedus_dir(self) -> None:
        code = ("import sys; sys.path.insert(0, sys.argv[1]); import arda_ringbuf_consumer as c; "
                "print(c.FOEDUS_LIB_DIR); print(c._fea.__file__)")
        r = subprocess.run([sys.executable, "-I", "-B", "-c", code, str(W1)], capture_output=True, text=True,
                           env=clean_env())
        self.assertEqual(r.returncode, 0, r.stderr)
        lib, mod = r.stdout.split()
        self.assertEqual(Path(mod).resolve(), (INSTALLED_LIB / "foedus_evidence_archive.py").resolve())
        self.assertEqual(Path(lib), INSTALLED_LIB)

    def test_05_env_override_arda_foedus_lib_dir(self) -> None:
        if not (REPO_LIB / "foedus_evidence_archive.py").is_file():
            self.skipTest("repo foedus lib not present")
        code = "import sys; sys.path.insert(0, sys.argv[1]); import arda_ringbuf_consumer as c; print(c._fea.__file__)"
        r = subprocess.run([sys.executable, "-I", "-B", "-c", code, str(W1)], capture_output=True, text=True,
                           env=clean_env(ARDA_FOEDUS_LIB_DIR=str(REPO_LIB)))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(Path(r.stdout.strip()).resolve(), (REPO_LIB / "foedus_evidence_archive.py").resolve())

    def test_06_legacy_commands_still_work_and_append(self) -> None:
        fx = self.tmp / "fx.bin"
        fx.write_bytes(b"".join(rec(s) for s in (1, 2, 3)))
        r = self.consumer("decode", "--input", str(fx))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout)["count"], 3)
        adir = self.tmp / "arch"
        # Regression: installed archive lacks append_audit_event; ingest used to raise AttributeError.
        r = self.consumer("ingest-fixture", "--input", str(fx), "--archive-dir", str(adir))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout)["appended_count"], 3)
        r = self.consumer("verify", "--archive-dir", str(adir))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(json.loads(r.stdout)["ok"])
        r = self.consumer("reconcile", "--produced", "3", "--persisted", "3", "--lost", "0")
        self.assertEqual(r.returncode, 0, r.stderr)

    # ---- reader -------------------------------------------------------------------------------
    def test_07_reader_self_test(self) -> None:
        r = subprocess.run([str(READER), "--self-test"], capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        d = json.loads(r.stdout)
        self.assertTrue(d["ok"])
        self.assertEqual(d["sizeof_arda_audit_event_v1"], 96)
        self.assertEqual(d["offsets"], OFFSETS)
        self.assertFalse(d["touches_sys_fs_bpf"])
        self.assertTrue(d["wrong_size_rejected"])

    def test_08_reader_fixture_passthrough_and_truncated_tail(self) -> None:
        data = b"".join(rec(s, cpu=s % 2) for s in range(1, 11))
        fx = self.tmp / "fx.bin"
        fx.write_bytes(data)
        r = subprocess.run([str(READER), "--fixture", str(fx)], capture_output=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout, data)
        bad = self.tmp / "bad.bin"
        bad.write_bytes(data + b"\x00" * 10)
        r = subprocess.run([str(READER), "--fixture", str(bad)], capture_output=True, timeout=30)
        self.assertEqual(r.returncode, 4)
        self.assertEqual(r.stdout, data)

    # ---- end-to-end pipeline ------------------------------------------------------------------
    def run_pipeline(self, data: bytes, adir: Path) -> tuple[dict, subprocess.CompletedProcess]:
        fx = self.tmp / f"fx-{adir.name}.bin"
        fx.write_bytes(data)
        rd = subprocess.Popen([str(READER), "--fixture", str(fx)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        summary = self.tmp / f"sum-{adir.name}.json"
        cp = subprocess.run([sys.executable, "-u", "-I", "-B", str(CONSUMER), "consume-stream", "--archive-dir",
                             str(adir), "--summary-file", str(summary)], stdin=rd.stdout, capture_output=True,
                            env=clean_env(), timeout=60)
        rd.stdout.close()
        rd.wait(timeout=30)
        rd.stderr.close()
        self.assertEqual(rd.returncode, 0)
        return json.loads(summary.read_text()), cp

    def test_09_e2e_contiguous_stream(self) -> None:
        # 3 CPUs, per-CPU seq 1..n contiguous
        data = b"".join(rec((i // 3) + 1, cpu=i % 3, ts=5_000_000 + i) for i in range(30))
        adir = self.tmp / "e2e"
        summ, cp = self.run_pipeline(data, adir)
        self.assertEqual(cp.returncode, 0, cp.stderr)
        self.assertEqual(summ["records_received"], 30)
        self.assertEqual(summ["records_archived"], 30)
        self.assertEqual(summ["seq_gap_lost_total"], 0)
        self.assertEqual(summ["per_cpu_last_seq"], {"0": 10, "1": 10, "2": 10})
        v = self.consumer("verify", "--archive-dir", str(adir))
        self.assertEqual(v.returncode, 0, v.stderr)
        self.assertTrue(json.loads(v.stdout)["ok"])
        evs = [e for e in archive_events(adir) if e.get("schema") == "arda.audit.ringbuf-event.v1"]
        self.assertEqual(len(evs), 30)
        self.assertEqual(sorted((e["cpu"], e["seq"]) for e in evs), sorted((i % 3, (i // 3) + 1) for i in range(30)))
        self.assertTrue(all("boot_id" in e for e in evs))
        receipts = [e for e in archive_events(adir) if e.get("schema") == "arda.audit.stream-receipt.v1"]
        self.assertEqual(len(receipts), 1)

    def test_10_e2e_sequence_gap_loss_detection(self) -> None:
        seqs = {0: [1, 2, 3, 6, 7], 1: [1, 2, 4], 2: [3, 4]}  # cpu0 lost 2, cpu1 lost 1, cpu2 lost 2 at start
        data = b""
        t = 0
        idx = {0: 0, 1: 0, 2: 0}
        while any(idx[c] < len(seqs[c]) for c in seqs):
            for c in seqs:
                if idx[c] < len(seqs[c]):
                    t += 1
                    data += rec(seqs[c][idx[c]], cpu=c, ts=9_000_000 + t)
                    idx[c] += 1
        adir = self.tmp / "gaps"
        summ, cp = self.run_pipeline(data, adir)
        self.assertEqual(cp.returncode, 0, cp.stderr)
        self.assertEqual(summ["records_received"], 10)
        self.assertEqual(summ["records_archived"], 10)
        self.assertEqual(summ["seq_gap_lost_total"], 5)
        self.assertEqual(summ["per_cpu_seq_gap_lost"], {"0": 2, "1": 1, "2": 2})
        evs = archive_events(adir)
        loss = [e for e in evs if e.get("schema") == "arda.audit.loss-receipt.v1"]
        self.assertEqual(sum(e["loss_delta"] for e in loss), 5)
        acct = [e for e in evs if e.get("schema") == "arda.audit.accounting-receipt.v1"]
        self.assertTrue(acct and all(a["invariant_ok"] for a in acct))
        v = self.consumer("verify", "--archive-dir", str(adir))
        self.assertTrue(json.loads(v.stdout)["ok"])

    def test_11_stream_sigterm_flushes_cleanly(self) -> None:
        adir = self.tmp / "sig"
        fifo = self.tmp / "in.fifo"
        os.mkfifo(fifo)
        wfd = os.open(fifo, os.O_RDWR)  # keep writer open so consumer blocks waiting
        summary = self.tmp / "sig-summary.json"
        p = subprocess.Popen([sys.executable, "-u", "-I", "-B", str(CONSUMER), "consume-stream", "--archive-dir",
                              str(adir), "--input", str(fifo), "--summary-file", str(summary)],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=clean_env())
        os.write(wfd, b"".join(rec(s) for s in range(1, 8)) + b"\x00" * 20)  # 7 records + partial tail
        time.sleep(1.5)
        p.send_signal(signal.SIGTERM)
        _, err = p.communicate(timeout=30)
        os.close(wfd)
        self.assertEqual(p.returncode, 1, err)  # partial tail is reported
        summ = json.loads(summary.read_text())
        self.assertEqual(summ["stop_reason"], "signal")
        self.assertEqual(summ["stop_signal"], "SIGTERM")
        self.assertEqual(summ["records_archived"], 7)
        self.assertEqual(summ["trailing_partial_bytes"], 20)
        v = self.consumer("verify", "--archive-dir", str(adir))
        self.assertTrue(json.loads(v.stdout)["ok"])

    def test_12_stream_sigterm_clean_no_partial(self) -> None:
        adir = self.tmp / "sig2"
        fifo = self.tmp / "in2.fifo"
        os.mkfifo(fifo)
        wfd = os.open(fifo, os.O_RDWR)
        p = subprocess.Popen([sys.executable, "-u", "-I", "-B", str(CONSUMER), "consume-stream", "--archive-dir",
                              str(adir), "--input", str(fifo)], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             env=clean_env())
        os.write(wfd, b"".join(rec(s) for s in range(1, 5)))
        time.sleep(1.0)  # let the consumer install its SIGTERM handler
        p.terminate()
        out, err = p.communicate(timeout=30)
        os.close(wfd)
        self.assertEqual(p.returncode, 0, err)
        d = json.loads(out)
        self.assertEqual(d["stop_reason"], "signal")
        self.assertEqual(d["records_archived"], 4)

    def test_13_daemon_fixture_pipeline_and_sigterm(self) -> None:
        fx = self.tmp / "fx.bin"
        fx.write_bytes(b"".join(rec((i // 2) + 1, cpu=i % 2, ts=7_000_000 + i) for i in range(40)))
        adir = self.tmp / "darch"
        state = self.tmp / "dstate"
        env = clean_env(ARDA_WAVE1_LIBEXEC=str(W1), ARDA_RINGBUF_READER=str(READER),
                        ARDA_RINGBUF_FIXTURE=str(fx), ARDA_AUDIT_ARCHIVE_DIR=str(adir),
                        ARDA_RINGBUF_STATE_DIR=str(state))
        r = subprocess.run(["bash", str(DAEMON)], capture_output=True, env=env, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        summ = json.loads((state / "consumer-summary.json").read_text())
        self.assertEqual(summ["records_archived"], 40)
        self.assertEqual(summ["seq_gap_lost_total"], 0)

        # Live-style: reader blocks on a FIFO fixture fed slowly; SIGTERM to daemon => clean exit 0.
        fifo = self.tmp / "feed.fifo"
        os.mkfifo(fifo)
        wfd = os.open(fifo, os.O_RDWR)
        adir2 = self.tmp / "darch2"
        state2 = self.tmp / "dstate2"
        env.update(ARDA_RINGBUF_FIXTURE=str(fifo), ARDA_AUDIT_ARCHIVE_DIR=str(adir2),
                   ARDA_RINGBUF_STATE_DIR=str(state2))
        p = subprocess.Popen(["bash", str(DAEMON)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
        os.write(wfd, b"".join(rec(s) for s in range(1, 6)))
        time.sleep(1.5)
        p.send_signal(signal.SIGTERM)
        os.write(wfd, b"".join(rec(s) for s in range(6, 9)))  # written around shutdown; must not be lost if read
        _, err = p.communicate(timeout=30)
        os.close(wfd)
        self.assertEqual(p.returncode, 0, err)
        summ2 = json.loads((state2 / "consumer-summary.json").read_text())
        self.assertGreaterEqual(summ2["records_archived"], 5)
        self.assertLessEqual(summ2["records_archived"], 8)
        self.assertEqual(summ2["exit_code"], 0)
        v = self.consumer("verify", "--archive-dir", str(adir2))
        self.assertTrue(json.loads(v.stdout)["ok"])

    def test_14_daemon_propagates_reader_failure(self) -> None:
        env = clean_env(ARDA_WAVE1_LIBEXEC=str(W1), ARDA_RINGBUF_READER=str(READER),
                        ARDA_RINGBUF_FIXTURE=str(self.tmp / "missing.bin"),
                        ARDA_AUDIT_ARCHIVE_DIR=str(self.tmp / "farch"))
        r = subprocess.run(["bash", str(DAEMON)], capture_output=True, env=env, timeout=60)
        self.assertEqual(r.returncode, 5, r.stderr)

    # ---- unit ---------------------------------------------------------------------------------
    def test_15_unit_file(self) -> None:
        u = (W1 / "arda-audit-ringbuf.service").read_text()
        self.assertIn("ConditionPathExists=/sys/fs/bpf/arda/arda_audit_ringbuf", u)
        self.assertIn("ExecStart=/usr/local/libexec/arda/foedus/gen18/arda_ringbuf_daemon.sh", u)
        self.assertIn("Environment=PYTHONPATH=/usr/local/libexec/arda/foedus", u)
        d = DAEMON.read_text()
        self.assertIn("--map-path", d)
        self.assertIn("consume-stream --archive-dir", d)
        self.assertIn("set -uo pipefail", d)

    # ---- cutover guards -----------------------------------------------------------------------
    def test_16_cutover_dry_run(self) -> None:
        r = subprocess.run(["bash", str(W1 / "wave1_post_soak_cutover.sh"), "--dry-run"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("WAVE1_CUTOVER=DRY_RUN", r.stdout)
        self.assertIn("DRY_RUN_STATUS=PASS", r.stdout)
        r = subprocess.run(["bash", str(W1 / "wave1_post_soak_cutover.sh")], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("WAVE1_CUTOVER=DRY_RUN", r.stdout)

    def test_17_cutover_soak_guard_refuses_apply_before_soak_end(self) -> None:
        now = time.time()
        soak_end = 1798098963  # 2026-12-24T08:16:03Z
        r = subprocess.run(["bash", str(W1 / "wave1_post_soak_cutover.sh"), "--apply"], capture_output=True, text=True)
        if now < soak_end:
            self.assertEqual(r.returncode, 3, r.stdout + r.stderr)
            self.assertIn("REFUSE: Gen18 R1 72h soak is still running", r.stderr)
        self.assertFalse(Path("/var/backups/arda-gen18-wave1-cutover-LATEST.stamp").exists())
        if os.geteuid() != 0:
            r = subprocess.run(["bash", str(W1 / "wave1_post_soak_cutover.sh"), "--apply", "--force-override-soak"],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 1)
            self.assertIn("requires root", r.stderr)

    def test_18_rollback_dry_run(self) -> None:
        r = subprocess.run(["bash", str(W1 / "wave1_post_soak_rollback.sh"), "--dry-run"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("WAVE1_ROLLBACK=DRY_RUN", r.stdout)

    def test_19_grade_gate(self) -> None:
        good = {"ok": True, "hardware_rooted_os_grade": True, "software_os_grade": True,
                "hardware_checks": {f"h{i}": True for i in range(12)},
                "software_checks": {f"s{i}": True for i in range(7)},
                "quorum_shadow": {"outcome": "green", "quorum_ok": True, "approvals_count": 2,
                                  "mode": "enforce", "enforcement_mode": "mandatory"}}
        g = self.tmp / "good.json"
        g.write_text(json.dumps(good))
        r = subprocess.run([sys.executable, "-B", str(W1 / "wave1_grade_check.py"), "--file", str(g)],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout)
        bad = json.loads(json.dumps(good))
        bad["hardware_checks"]["h0"] = False
        b = self.tmp / "bad.json"
        b.write_text(json.dumps(bad))
        r = subprocess.run([sys.executable, "-B", str(W1 / "wave1_grade_check.py"), "--file", str(b)],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 1)
        bad2 = json.loads(json.dumps(good))
        bad2["quorum_shadow"]["approvals_count"] = 1
        b.write_text(json.dumps(bad2))
        r = subprocess.run([sys.executable, "-B", str(W1 / "wave1_grade_check.py"), "--file", str(b)],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 1)
        r = subprocess.run([sys.executable, "-B", str(W1 / "wave1_grade_check.py")], input="not json",
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 1)

    def test_20_package_has_no_sudo_and_scripts_are_guarded(self) -> None:
        for s in W1.glob("*.sh"):
            for line in s.read_text().splitlines():
                stripped = line.strip()
                if stripped.startswith("#") or "rollback_cmd" in stripped or "sudo bash" in stripped and "echo" in stripped:
                    continue
                self.assertFalse(stripped.startswith("sudo "), f"{s.name}: {stripped}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
