#!/usr/bin/env python3
"""Offline unit tests for gen16/foedus-sophia (sentinel, lifecycle wrappers, grade reader, systemd units).

Zero spend, no root, no /sys/fs/bpf access, no network.
"""
from __future__ import annotations

import contextlib
import datetime as dt
import io
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
PKG = HERE.parent
REPO = PKG.parents[1]
sys.path.insert(0, str(PKG))

import foedus_grade_reader as GR  # noqa: E402
import foedus_lifecycle as LC  # noqa: E402
import foedus_rows as R  # noqa: E402
import sophia_foedus as S  # noqa: E402

NOW = dt.datetime(2026, 12, 20, 5, 0, 0, tzinfo=dt.timezone.utc)
BOOT_NS = 10_000_000_000
INO, DEV = 5151, 0x10300005
DIG = bytes(range(0x10, 0x30))


class TestSophiaSentinel(unittest.TestCase):
    def test_compile_and_probe(self):
        src = PKG / "runtime/sophia-sentinel.c"
        self.assertTrue(src.is_file())
        with tempfile.TemporaryDirectory(prefix="sentinel-test-") as td:
            out_bin = Path(td) / "sophia-sentinel"
            subprocess.run(
                ["gcc", "-O2", "-Wall", "-Wextra", "-Werror", "-o", str(out_bin), str(src)],
                check=True,
                capture_output=True,
                text=True,
            )
            proc = subprocess.run([str(out_bin), "--probe"], check=True, capture_output=True, text=True)
            data = json.loads(proc.stdout)
            self.assertEqual(data["schema"], "arda.foedus.sophia_sentinel.v1")
            self.assertEqual(data["principal"], "sophia")
            self.assertEqual(data["principal_id"], 1)
            self.assertEqual(data["status"], "admitted")
            self.assertEqual(data["mode"], "probe")


class TestSystemdUnits(unittest.TestCase):
    def test_service_hardening_and_hooks(self):
        svc = (PKG / "systemd/arda-sophia.service").read_text(encoding="utf-8")
        for line in (
            "Slice=arda-sophia.slice",
            "User=sophia",
            "Group=sophia",
            "NoNewPrivileges=yes",
            "CapabilityBoundingSet=",
            "AmbientCapabilities=",
            "ExecStartPre=+/usr/local/libexec/arda/foedus/sophia-admit --apply --from-systemd",
            "ExecStart=/usr/local/libexec/arda/sophia/sophia-sentinel --daemon --heartbeat /run/arda-sophia/heartbeat.json --interval 30",
        ):
            self.assertIn(line, svc, f"missing expected directive: {line}")
        self.assertEqual([l for l in svc.splitlines() if not l.lstrip().startswith("#") and "Delegate=" in l], [], "Sophia service must NOT enable Delegate=")

    def test_refresh_timer_within_ttl(self):
        tmr = (PKG / "systemd/arda-sophia-foedus-refresh.timer").read_text(encoding="utf-8")
        self.assertIn("OnUnitActiveSec=30min", tmr)
        self.assertIn("Unit=arda-sophia-foedus-refresh.service", tmr)


class TestLifecycleWrappers(unittest.TestCase):
    def setUp(self):
        self.t = Path(tempfile.mkdtemp(prefix="foedus-lc-test-"))
        self.addCleanup(shutil.rmtree, self.t, True)
        self.cg_root = self.t / "cgroup"
        self.leaf = self.cg_root / "arda.slice/arda-sophia.slice/arda-sophia.service"
        self.leaf.mkdir(parents=True)
        (self.cg_root / "system.slice/arda-ring0.service").mkdir(parents=True)
        (self.cg_root / "user.slice/user-1000.slice/session-1.scope").mkdir(parents=True)
        (self.cg_root / "init.scope").mkdir(parents=True)
        self.cg_id = os.stat(self.leaf).st_ino

        self.state = self.t / "state"
        self.receipt_dir = self.t / "receipts"
        self.receipt_dir.mkdir(parents=True)

        self.key = self.t / "authority.key"
        self.pub = self.t / "authority.pub.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "Ed25519", "-out", str(self.key)], check=True, capture_output=True)
        os.chmod(self.key, 0o400)
        subprocess.run(["openssl", "pkey", "-in", str(self.key), "-pubout", "-out", str(self.pub)], check=True, capture_output=True)

        self.manifest = self.t / "exec-manifest.json"
        self.restore = self.t / "ring0-restore.json"
        self.restore.write_text(json.dumps({"generation": 15, "active_generation": {"generation": 15}}), encoding="utf-8")
        self.manifest.write_text(
            json.dumps({
                "schema": S.MANIFEST_SCHEMA,
                "generation": 15,
                "files": [
                    {
                        "path": "/usr/local/libexec/arda/sophia/sophia-sentinel",
                        "inode": INO,
                        "dev": DEV,
                        "verity_alg": 1,
                        "verity_digest": DIG.hex(),
                    }
                ],
            }),
            encoding="utf-8",
        )

    def _run(self, argv):
        argv = list(argv)
        if argv and argv[0] in ("admit", "refresh") and "--ring0-restore" not in argv:
            argv += ["--ring0-restore", str(self.restore)]
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
            rec = LC.main([str(x) for x in argv])
        return rec, buf.getvalue()

    def test_admit_dry_run_and_receipt(self):
        out_rec = self.t / "admit-receipt.json"
        rec, out = self._run([
            "admit", "--dry-run",
            "--state-dir", self.state,
            "--receipt-dir", self.receipt_dir,
            "--receipt-out", out_rec,
            "--cgroup-root", self.cg_root,
            "--cgroup-path", self.leaf,
            "--exec-manifest", self.manifest,
            "--offline-manifest",
            "--authority-key", self.key,
            "--authority-pub", self.pub,
            "--ttl-seconds", "3600",
            "--now", NOW.isoformat(),
            "--boottime-ns", str(BOOT_NS),
        ])
        self.assertIn("SOPHIA_ADMIT_OK", out)
        self.assertTrue(rec["enrolled"])
        self.assertEqual(rec["cgroup_id"], self.cg_id)
        self.assertEqual(rec["generation"], 15)
        self.assertEqual(rec["expires_at"], "2026-12-20T06:00:00+00:00")
        self.assertTrue(out_rec.is_file())
        self.assertFalse(self.state.exists(), "dry-run must never touch real state dir")

    def test_refresh_dry_run(self):
        # Seed active_generation + foedus_enrolment rows as if Sophia is already admitted
        seed = [
            R.active_generation_row(self.cg_id, 15).as_dict(),
            R.enrolment_row(self.cg_id).as_dict(),
        ]
        seed_file = self.t / "seed.json"
        seed_file.write_text(json.dumps(seed), encoding="utf-8")
        out_rec = self.t / "refresh-receipt.json"
        rec, out = self._run([
            "refresh", "--dry-run",
            "--state-dir", self.state,
            "--receipt-dir", self.receipt_dir,
            "--receipt-out", out_rec,
            "--cgroup-root", self.cg_root,
            "--cgroup-path", self.leaf,
            "--exec-manifest", self.manifest,
            "--authority-key", self.key,
            "--authority-pub", self.pub,
            "--ttl-seconds", "1800",
            "--assume-rows", seed_file,
            "--now", NOW.isoformat(),
            "--boottime-ns", str(BOOT_NS),
        ])
        self.assertIn("SOPHIA_REFRESH_OK", out)
        self.assertEqual(rec["action"], "refresh")
        self.assertEqual(rec["expires_at"], "2026-12-20T05:30:00+00:00")
        self.assertTrue(out_rec.is_file())

    def test_refresh_refuses_mismatched_receipt_cgroup(self):
        (self.receipt_dir / "sophia-current.json").write_text(
            json.dumps({"enrolled": True, "cgroup_id": self.cg_id + 999}), encoding="utf-8"
        )
        with self.assertRaises(LC.LifecycleError) as ctx:
            self._run([
                "refresh", "--dry-run",
                "--state-dir", self.state,
                "--receipt-dir", self.receipt_dir,
                "--cgroup-root", self.cg_root,
                "--cgroup-path", self.leaf,
                "--exec-manifest", self.manifest,
                "--authority-key", self.key,
                "--authority-pub", self.pub,
                "--now", NOW.isoformat(),
                "--boottime-ns", str(BOOT_NS),
            ])
        self.assertIn("refresh_cgroup_mismatch", str(ctx.exception))

    def test_retire_dry_run_and_noop(self):
        # 1. No active receipt -> clean noop
        rec_noop, out_noop = self._run([
            "retire", "--dry-run",
            "--state-dir", self.state,
            "--receipt-dir", self.receipt_dir,
            "--now", NOW.isoformat(),
            "--boottime-ns", str(BOOT_NS),
        ])
        self.assertIn("SOPHIA_RETIRE_NOOP", out_noop)
        self.assertFalse(rec_noop["enrolled"])

        # 2. With a real sophia_foedus admit receipt -> reverse-order delete
        sophia_rec = self.t / "sophia-admit-rec.json"
        env, _ = LC.build_signed_envelope(
            cgroup_id=self.cg_id,
            generation=15,
            manifest=json.loads(self.manifest.read_text()),
            authority_key=self.key,
            now_utc=NOW,
            ttl_seconds=3600,
        )
        env_p = self.t / "env.json"
        env_p.write_text(json.dumps(env), encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()):
            S.main([
                "admit", "--dry-run",
                "--state-dir", str(self.state),
                "--cgroup-root", str(self.cg_root),
                "--cgroup-path", str(self.leaf),
                "--generation", "15",
                "--exec-manifest", str(self.manifest),
                "--offline-manifest",
                "--envelope", str(env_p),
                "--authority-pub", str(self.pub),
                "--now", NOW.isoformat(),
                "--boottime-ns", str(BOOT_NS),
                "--receipt-out", str(sophia_rec),
            ])
        rec, out = self._run([
            "retire", "--dry-run",
            "--state-dir", self.state,
            "--receipt-dir", self.receipt_dir,
            "--receipt", sophia_rec,
            "--now", NOW.isoformat(),
            "--boottime-ns", str(BOOT_NS),
        ])
        self.assertIn("SOPHIA_RETIRE_OK", out)
        self.assertFalse(rec["enrolled"])
        dels = [l.split("/sys/fs/bpf/arda/")[1].split()[0] for l in out.splitlines() if "map delete pinned" in l]
        self.assertEqual(
            dels,
            ["foedus_enrolment_map", "foedus_projection_map", "active_generation_map", "verity_identity_map", "measured_exec_map"],
        )

    def test_safety_guards_refuse_forbidden_cgroups_and_bad_ttl(self):
        # Forbidden numeric cgroup IDs
        for bad_cg in (0, 1, 3260, 3303):
            with self.assertRaises(LC.LifecycleError):
                LC.resolve_target_cgroup(None, bad_cg, cgroup_root=str(self.cg_root), apply=False, from_systemd=False)

        # Forbidden cgroup paths
        for bad_path in (
            self.cg_root / "system.slice/arda-ring0.service",
            self.cg_root / "user.slice/user-1000.slice/session-1.scope",
            self.cg_root / "init.scope",
        ):
            with self.assertRaises(LC.LifecycleError):
                LC.resolve_target_cgroup(str(bad_path), None, cgroup_root=str(self.cg_root), apply=False, from_systemd=False)

        # Child cgroup inside Sophia leaf refused
        (self.leaf / "child.scope").mkdir()
        with self.assertRaises(LC.LifecycleError) as ctx:
            LC.resolve_target_cgroup(str(self.leaf), None, cgroup_root=str(self.cg_root), apply=False, from_systemd=False)
        self.assertIn("cgroup_has_children", str(ctx.exception))

        # TTL > 3600s or < 60s refused
        with self.assertRaises(LC.LifecycleError):
            LC.validate_ttl(3601)
        with self.assertRaises(LC.LifecycleError):
            LC.validate_ttl(30)


class TestFoedusGradeReader(unittest.TestCase):
    def setUp(self):
        self.t = Path(tempfile.mkdtemp(prefix="foedus-gr-test-"))
        self.addCleanup(shutil.rmtree, self.t, True)
        self.cg_dir = self.t / "arda-sophia.service"
        self.cg_dir.mkdir()
        self.cg_id = os.stat(self.cg_dir).st_ino
        self.receipt = self.t / "sophia-current.json"
        self.receipt.write_text(
            json.dumps({
                "cgroup_id": self.cg_id,
                "expires_at": "2026-12-20T06:00:00Z",
                "last_refreshed_at": "2026-12-20T05:30:00Z",
                "authority_pub_sha256": "aa" * 32,
            }),
            encoding="utf-8",
        )

    def _make_runner(self, *, active=True, enrol=None, gen=15, proj=None, deny=(3, 0, 15, 1)):
        enrol_bytes = struct.pack("<II", *enrol) if enrol is not None else None
        gen_bytes = struct.pack("<Q", gen) if gen is not None else None
        deny_bytes = struct.pack("<QQQII", deny[0], deny[1] or self.cg_id, deny[2], deny[3], 0) if deny is not None else None

        def runner(argv):
            if argv[:2] == ["systemctl", "is-active"]:
                return subprocess.CompletedProcess(argv, 0 if active else 3, "active\n" if active else "inactive\n", "")
            pin = argv[argv.index("pinned") + 1]
            name = os.path.basename(pin)
            val = None
            if name == "foedus_enrolment_map":
                val = enrol_bytes
            elif name == "active_generation_map":
                val = gen_bytes
            elif name == "foedus_projection_map":
                val = proj
            elif name == "foedus_deny_stats":
                val = deny_bytes
            if val is None:
                return subprocess.CompletedProcess(argv, 255, "", "key not found")
            out = json.dumps({"value": [f"0x{b:02x}" for b in val]})
            return subprocess.CompletedProcess(argv, 0, out, "")

        return runner

    def _proj_bytes(self, *, allow=(1 << 6) | 1, expires_ns=BOOT_NS + 1_800_000_000_000):
        return GR.PROJ_VALUE_STRUCT.pack(
            1, 7, allow, 0, GR.FOEDUS_ABSOLUTE_DENY_MASK, 0, 0, expires_ns, *([b"\x11" * 32] * 6)
        )

    def test_enrolled_and_valid(self):
        res = GR.inspect_foedus_enrolment(
            cgroup_path=str(self.cg_dir),
            receipt_path=str(self.receipt),
            runner=self._make_runner(active=True, enrol=(1, 1), gen=15, proj=self._proj_bytes()),
            boottime_ns=BOOT_NS,
        )
        self.assertTrue(res["enrolled"])
        self.assertTrue(res["projection_valid"])
        self.assertTrue(res["service_active"])
        self.assertEqual(res["cgroup_id"], self.cg_id)
        self.assertEqual(res["generation"], 15)
        self.assertEqual(res["expires_at"], "2026-12-20T06:00:00Z")
        self.assertEqual(res["deny_stats"]["count"], 3)
        self.assertEqual(res["deny_stats"]["last_reason_name"], "FOEDUS_DENY_NOT_PROJECTED")
        self.assertFalse(res["altered_verdict"])

    def test_expired_and_missing_exec_tool_detected(self):
        expired = GR.inspect_foedus_enrolment(
            cgroup_path=str(self.cg_dir),
            receipt_path=str(self.receipt),
            runner=self._make_runner(active=True, enrol=(1, 1), gen=15, proj=self._proj_bytes(expires_ns=BOOT_NS - 5_000_000_000)),
            boottime_ns=BOOT_NS,
        )
        self.assertTrue(expired["enrolled"])
        self.assertFalse(expired["projection_valid"])
        self.assertLess(expired["ttl_remaining_seconds"], 0)

        no_exec = GR.inspect_foedus_enrolment(
            cgroup_path=str(self.cg_dir),
            receipt_path=str(self.receipt),
            runner=self._make_runner(active=True, enrol=(1, 1), gen=15, proj=self._proj_bytes(allow=1)),
            boottime_ns=BOOT_NS,
        )
        self.assertFalse(no_exec["projection_valid"])

    def test_attach_does_not_alter_existing_grade_fields(self):
        report = {"ok": True, "hardware_rooted_os_grade": True, "software_os_grade": True}
        GR.attach_foedus_enrolment(
            report,
            cgroup_path=str(self.cg_dir),
            receipt_path=str(self.receipt),
            runner=self._make_runner(active=False, enrol=None, gen=None, proj=None),
            boottime_ns=BOOT_NS,
        )
        self.assertTrue(report["ok"])
        self.assertTrue(report["hardware_rooted_os_grade"])
        self.assertTrue(report["software_os_grade"])
        self.assertFalse(report["foedus_enrolment"]["enrolled"])
        self.assertFalse(report["foedus_enrolment"]["altered_verdict"])

    def test_valinor_os_grade_live_hook_patch_is_idempotent(self):
        sample = (
            "def inspect_live_valinor_os_grade():\n"
            "    report = {'ok': True}\n"
            "    return report\n"
        )
        patched, changed1 = GR.patch_valinor_os_grade_live_text(sample)
        self.assertTrue(changed1)
        self.assertIn(GR.HOOK_MARKER, patched)
        compile(patched, "valinor_os_grade_live.py", "exec")
        patched2, changed2 = GR.patch_valinor_os_grade_live_text(patched)
        self.assertFalse(changed2)
        self.assertEqual(patched, patched2)


class TestGenerationAndInstallerRegressions(unittest.TestCase):
    def setUp(self):
        self.t = Path(tempfile.mkdtemp(prefix="foedus-gen-test-"))
        self.addCleanup(shutil.rmtree, self.t, True)

    def _restore(self, obj):
        p = self.t / "ring0-restore.json"
        p.write_text(json.dumps(obj), encoding="utf-8")
        return str(p)

    def test_detect_live_generation_16(self):
        p = self._restore({"generation": 16, "active_generation": {"cgroup_kernel_id": 3303, "generation": 16}})
        self.assertEqual(LC.detect_live_generation(p), 16)

    def test_detect_live_generation_inconsistent_or_missing(self):
        p = self._restore({"generation": 16, "active_generation": {"generation": 15}})
        self.assertIsNone(LC.detect_live_generation(p))
        self.assertIsNone(LC.detect_live_generation(str(self.t / "absent.json")))

    def test_manifest_generation_15_rejected_when_live_is_16(self):
        p = self._restore({"generation": 16, "active_generation": {"generation": 16}})
        with self.assertRaises(LC.LifecycleError) as c:
            LC.check_manifest_generation_live(15, p)
        self.assertIn("manifest_generation_not_live:15!=live:16", str(c.exception))
        self.assertEqual(LC.check_manifest_generation_live(16, p), 16)
        # Unknown live generation does not block (receipt absent).
        self.assertIsNone(LC.check_manifest_generation_live(15, str(self.t / "absent.json")))

    def test_from_systemd_parses_proc_cgroup_line(self):
        line = "0::/arda.slice/arda-sophia.slice/arda-sophia.service"
        self.assertTrue(line.startswith("0::/"))
        self.assertEqual(line[4:].strip(), "arda.slice/arda-sophia.slice/arda-sophia.service")
        root = self.t / "cgroup"
        leaf = root / "arda.slice/arda-sophia.slice/arda-sophia.service"
        leaf.mkdir(parents=True)
        cg, rel, chosen = LC.resolve_target_cgroup(str(leaf), None, cgroup_root=str(root), apply=True, from_systemd=True)
        self.assertEqual(rel, "arda.slice/arda-sophia.slice/arda-sophia.service")
        self.assertEqual(cg, os.stat(leaf).st_ino)

    def test_installer_detects_live_generation_and_dumps_diagnostics_before_rollback(self):
        sh = (PKG / "install-foedus-sophia.sh").read_text(encoding="utf-8")
        self.assertNotIn('GENERATION="15"', sh)
        self.assertIn("/run/arda/ring0-restore.json", sh)
        self.assertIn("dump_failure_diagnostics", sh)
        body = sh.split("auto_rollback() {", 1)[1].split("}\n", 1)[0]
        self.assertIn("dump_failure_diagnostics", body)
        diag = sh.split("dump_failure_diagnostics() {", 1)[1].split("\n}\n", 1)[0]
        self.assertIn("systemctl status arda-sophia.service --no-pager", diag)
        self.assertIn("journalctl -u arda-sophia.service -n 50 --no-pager", diag)
        self.assertLess(sh.index("dump_failure_diagnostics || true"), sh.index('bash "$0" --rollback "$LOGDIR"'))

    def test_qualify_uses_manifest_generation_not_hardcoded_15(self):
        q = (PKG / "qualify-sophia-foedus.sh").read_text(encoding="utf-8")
        self.assertNotIn("gen = 15", q)
        self.assertNotIn(", 15", q)
        self.assertIn("sophia-exec-manifest.json", q)

    def test_installed_layout_imports_and_dry_run_admit(self):
        repo = REPO
        with tempfile.TemporaryDirectory(prefix="sophia-installed-") as td:
            d = Path(td) / "usr/local/libexec/arda/foedus"
            (d / "vendor_foedus").mkdir(parents=True)
            for n in ("foedus_lifecycle.py", "foedus_evidence_archive.py", "foedus_grade_reader.py", "sophia-admit", "sophia-refresh", "sophia-retire"):
                shutil.copy2(PKG / n, d / n)
            for src in (
                repo / "gen15/foedus/foedus_rows.py",
                repo / "gen15/foedus/sophia_foedus.py",
                repo / "tests/FOEDUS-PROJECTION-R1/foedus_projection.py",
                repo / "tests/FOEDUS-PROJECTION-R1/P1.2/foedus_sign.py",
                repo / "tests/FOEDUS-PROJECTION-R1/P1.2/foedus_verify.py",
                repo / "tests/FOEDUS-PROJECTION-R1/P1.3/foedus_kernel_abi.py",
                repo / "tests/FOEDUS-PROJECTOR-R1/P2.1/foedus_journal.py",
                repo / "tests/FOEDUS-PROJECTOR-R1/P2.1/foedus_projector_txn.py",
            ):
                shutil.copy2(src, d / "vendor_foedus" / src.name)
            proc = subprocess.run([str(d / "sophia-admit"), "--help"], cwd="/", capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("--from-systemd", proc.stdout)


class _Proc:
    def __init__(self, rc=0, out="", err=""):
        self.returncode, self.stdout, self.stderr = rc, out, err


class TestBpftoolJsonStdoutErrors(unittest.TestCase):
    """Debian 13 bpftool 7.5 with -j writes errors to STDOUT as {"error": "..."} and leaves stderr empty;
    a missing key on bpftool -j map lookup prints the JSON literal null. Regression for the 06:46/06:59
    sophia-admit failure: OSError: bpftool lookup active_generation failed:  (empty stderr)."""

    KEY = bytes(8)

    def _backend(self, proc):
        calls = []

        def runner(argv):
            calls.append(argv)
            return proc
        return S.BpftoolBackend(runner), calls

    def test_lookup_json_error_on_stdout_is_missing(self):
        for out in ('{"error":"key not found"}\n', '{"error":"key not found"}',
                    '{"error":"lookup failed: No such file or directory"}\n',
                    '{"key":["0x00"],"value":{"error":"No such file or directory"}}\n',
                    'null\n'):
            b, calls = self._backend(_Proc(255, out, ""))
            self.assertIsNone(b.lookup("active_generation", self.KEY), out)
            self.assertIn("-j", calls[0])

    def test_lookup_legacy_stderr_errors_still_missing(self):
        b, _ = self._backend(_Proc(1, "", "Error: bpf_map_lookup_elem failed: No such file or directory"))
        self.assertIsNone(b.lookup("active_generation", self.KEY))

    def test_lookup_found_value_list(self):
        out = json.dumps({"key": ["0x01"] + ["0x00"] * 7, "value": ["0x10", "0x00", "0x00", "0x00", "0x02", "0x00", "0x00", "0x00"]})
        b, _ = self._backend(_Proc(0, out, ""))
        self.assertEqual(b.lookup("active_generation", self.KEY), bytes([0x10, 0, 0, 0, 2, 0, 0, 0]))
        out2 = json.dumps({"key": ["0x01"], "value": ["0x10", "0x00"], "formatted": {"key": 1, "value": {"gen": 16}}})
        b, _ = self._backend(_Proc(0, out2, ""))
        self.assertEqual(b.lookup("active_generation", self.KEY), bytes([0x10, 0]))

    def test_lookup_rc0_null_is_missing(self):
        b, _ = self._backend(_Proc(0, "null\n", ""))
        self.assertIsNone(b.lookup("active_generation", self.KEY))

    def test_lookup_real_failure_raises_with_both_streams(self):
        b, _ = self._backend(_Proc(255, '{"error":"bpf obj get (/sys/fs/bpf/arda): Operation not permitted"}\n', ""))
        with self.assertRaises(OSError) as cm:
            b.lookup("active_generation", self.KEY)
        msg = str(cm.exception)
        self.assertIn("Operation not permitted", msg)
        self.assertIn("stdout=", msg)
        self.assertIn("stderr=", msg)

    def test_delete_json_error_on_stdout_is_clean_noop(self):
        for out in ('{"error":"delete failed: No such file or directory"}\n', '{"error":"key not found"}\n'):
            b, _ = self._backend(_Proc(255, out, ""))
            self.assertFalse(b.delete("active_generation", self.KEY), out)
        b, _ = self._backend(_Proc(255, "", "Error: delete failed: No such file or directory\n"))
        self.assertFalse(b.delete("active_generation", self.KEY))
        b, _ = self._backend(_Proc(0, "", ""))
        self.assertTrue(b.delete("active_generation", self.KEY))

    def test_delete_and_update_real_failure_raise_with_stdout(self):
        b, _ = self._backend(_Proc(255, '{"error":"delete failed: Operation not permitted"}\n', ""))
        with self.assertRaises(OSError) as cm:
            b.delete("active_generation", self.KEY)
        self.assertIn("Operation not permitted", str(cm.exception))
        b, _ = self._backend(_Proc(255, '{"error":"update failed: Operation not permitted"}\n', ""))
        with self.assertRaises(OSError) as cm:
            b.update("active_generation", self.KEY, bytes(8))
        self.assertIn("Operation not permitted", str(cm.exception))

    def test_grade_reader_json_error_and_null_on_stdout_are_absent(self):
        for out in ('{"error":"key not found"}\n', 'null\n'):
            runner = lambda argv, out=out: _Proc(255, out, "")
            raw, err = GR._bpftool_lookup("foedus_enrolment_map", bytes(8), runner=runner)
            self.assertEqual((raw, err), (None, None), out)
        runner = lambda argv: _Proc(0, "null\n", "")
        self.assertEqual(GR._bpftool_lookup("foedus_enrolment_map", bytes(8), runner=runner), (None, None))
        runner = lambda argv: _Proc(255, '{"error":"Operation not permitted"}\n', "")
        raw, err = GR._bpftool_lookup("foedus_enrolment_map", bytes(8), runner=runner)
        self.assertIsNone(raw)
        self.assertEqual(err, "permission_denied")


class TestRefreshTimerArmsTrigger(unittest.TestCase):
    def test_timer_has_onactivesec_and_onunitactivesec(self):
        tmr = (PKG / "systemd/arda-sophia-foedus-refresh.timer").read_text(encoding="utf-8")
        lines = [l.strip() for l in tmr.splitlines() if l.strip() and not l.strip().startswith("#")]
        self.assertIn("OnActiveSec=30min", lines)
        self.assertIn("OnUnitActiveSec=30min", lines)


class _RecBackend:
    """In-memory backend that logs every map op into a shared event log."""

    def __init__(self, log):
        self.rows, self.log = {}, log

    def update(self, m, key, value):
        self.log.append(("map_update", m))
        self.rows[(m, key)] = value

    def lookup(self, m, key):
        self.log.append(("map_lookup", m))
        return self.rows.get((m, key))

    def delete(self, m, key):
        self.log.append(("map_delete", m))
        return self.rows.pop((m, key), None) is not None

    def keys(self, m):
        return [k for (mm, k) in self.rows if mm == m]


class TestNoExecAfterEnforcementArms(unittest.TestCase):
    """Regression for the 07:05 failure: after the Sophia cgroup got its active_generation row, the live LSM
    denied execve of openssl (project -> verify_envelope) and of sophia-retire in ExecStopPost (203/EXEC)."""

    def setUp(self):
        self.t = Path(tempfile.mkdtemp(prefix="foedus-arm-test-"))
        self.addCleanup(shutil.rmtree, self.t, True)

    def _admit_apply_with_fakes(self, fail_projection=False):
        log = []
        backend = _RecBackend(log)
        cg, gen = 515151, 15
        files = [{"path": "/usr/local/libexec/arda/sophia/sophia-sentinel", "inode": INO, "dev": DEV, "alg": 1, "digest": DIG}]
        manifest = {"schema": S.MANIFEST_SCHEMA, "generation": gen, "files": []}
        saved = {}

        def patch(name, fn):
            saved[name] = getattr(S, name)
            setattr(S, name, fn)

        patch("resolve_cgroup", lambda a, ctx: (cg, "arda.slice/arda-sophia.slice/arda-sophia.service"))
        patch("load_pub", lambda *a, **k: self.t / "pub.pem")
        patch("load_manifest", lambda *a, **k: (files, manifest))
        patch("verified_projection", lambda ctx, env, pub, c, g: (log.append(("openssl_verify", "pre")) or
                                                                  ({"e": 1}, {"decision_sha256": "d", "projection_sha256": "p",
                                                                              "expires_at": "x"},
                                                                   _ProjRow(cg, gen))))
        patch("emit_receipt", lambda ctx, r: r)

        def fake_project(ctx, env, pub):
            log.append(("openssl_verify", "project"))
            if fail_projection:
                raise S.Refused("simulated_projection_failure")   # openssl verify fails before the projection write
            row = _ProjRow(cg, gen)
            ctx.backend.update("foedus_projection", row.key, row.value)
            return {"txid": "ab" * 16}
        patch("project_row", fake_project)
        orig_ctx = S.Ctx

        tdir = self.t

        class FakeCtx:
            def __init__(self, a):
                self.a, self.dry, self.backend = a, False, backend
                self.state = tdir
                self.receipts = tdir / "receipts"
                self.now, self.boot = NOW, BOOT_NS
            def close(self):
                pass
        S.Ctx = FakeCtx
        real_popen = subprocess.Popen

        class GuardPopen(real_popen):
            def __init__(self, *a, **k):
                log.append(("execve", str(a[0] if a else k.get("args"))))
                super().__init__(*a, **k)
        subprocess.Popen = GuardPopen
        err = None
        try:
            S.main(["admit", "--apply", "--state-dir", str(self.t), "--generation", str(gen),
                    "--exec-manifest", str(self.t / "m.json"), "--envelope", str(self.t / "e.json"),
                    "--authority-pub", str(self.t / "pub.pem"), "--cgroup-path", "/x"])
        except BaseException as exc:  # noqa: BLE001
            err = exc
        finally:
            subprocess.Popen = real_popen
            S.Ctx = orig_ctx
            for n, f in saved.items():
                setattr(S, n, f)
        return log, backend, err

    def test_admit_write_order_and_no_exec_after_arming(self):
        log, backend, err = self._admit_apply_with_fakes()
        self.assertIsNone(err, repr(err))
        updates = [m for op, m in log if op == "map_update"]
        self.assertEqual(updates, ["measured_exec", "verity_identity", "foedus_projection", "foedus_enrolment", "active_generation"])
        # enforcement arms when the enrolment row lands (no active_generation yet -> NO_ARDA_SCOPE deny) and stays
        # armed once active_generation lands. No execve may happen from that point on.
        arm = next(i for i, e in enumerate(log) if e == ("map_update", "foedus_enrolment"))
        after = log[arm:]
        self.assertEqual([e for e in after if e[0] in ("execve", "openssl_verify")], [], f"exec after arming: {after}")
        self.assertIn(("openssl_verify", "project"), log[:arm])

    def test_admit_failure_rolls_back_without_exec(self):
        log, backend, err = self._admit_apply_with_fakes(fail_projection=True)
        self.assertIsNotNone(err)
        self.assertEqual(backend.rows, {}, "failed admit must roll back its rows")
        self.assertEqual([e for e in log if e[0] == "execve"], [])

    def test_apply_backend_is_bpf_syscall_not_bpftool(self):
        src = (REPO / "gen15/foedus/sophia_foedus.py").read_text(encoding="utf-8")
        self.assertIn("self.backend = BpfSyscallBackend()", src)
        self.assertNotIn("self.backend = BpftoolBackend()", src)


class _ProjRow:
    def __init__(self, cg, gen):
        self.map = "foedus_projection"
        self.key = struct.pack("<QQQ", cg, gen, 1)
        self.value = bytes(248)

    def as_dict(self):
        return {"map": self.map, "key_hex": self.key.hex(), "value_hex": self.value.hex()}


class TestRetireOutsideEnrolledCgroup(unittest.TestCase):
    def _lines(self, name):
        txt = (PKG / "systemd" / name).read_text(encoding="utf-8")
        return [l.strip() for l in txt.splitlines() if l.strip() and not l.strip().startswith("#")]

    def test_sophia_service_has_no_execstoppost(self):
        lines = self._lines("arda-sophia.service")
        self.assertEqual([l for l in lines if l.startswith("ExecStopPost=")], [])
        self.assertEqual([l for l in lines if l.startswith("ExecStop=")], [])
        wants = [l for l in lines if l.startswith("Wants=")]
        self.assertTrue(any("arda-sophia-retire.service" in l for l in wants), wants)

    def test_retire_unit_runs_in_system_slice_and_is_bound(self):
        lines = self._lines("arda-sophia-retire.service")
        for want in ("BindsTo=arda-sophia.service", "After=arda-sophia.service", "Type=oneshot", "RemainAfterExit=yes",
                     "Slice=system.slice", "ExecStart=/bin/true",
                     "ExecStop=/usr/local/libexec/arda/foedus/sophia-retire --apply"):
            self.assertIn(want, lines)
        self.assertEqual([l for l in lines if l.startswith("Slice=") and "arda-sophia" in l], [])
        self.assertEqual([l for l in lines if "--from-systemd" in l], [], "retire outside the cgroup must use the receipt, not /proc/self/cgroup")

    def test_installer_snapshots_and_rolls_back_retire_unit(self):
        inst = (PKG / "install-foedus-sophia.sh").read_text(encoding="utf-8")
        self.assertIn('"$SYSTEMD_DIR/arda-sophia-retire.service"', inst)
        self.assertIn('"arda-sophia-retire.service"', inst)


if __name__ == "__main__":    unittest.main(verbosity=2)
