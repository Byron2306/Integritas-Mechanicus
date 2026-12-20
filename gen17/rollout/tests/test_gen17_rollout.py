#!/usr/bin/env python3
"""Offline tests for the gen17 rollout prep: Sophia effects profiles, protected-inode populator,
boot template builder, boot tree builder, g17-71 dry-run/rollback (under a temp G17_ROOT), license gate.
Never touches /sys/fs/bpf, /etc/arda, /var/lib/arda or loads BPF."""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROLLOUT = HERE.parent
REPO = ROLLOUT.parents[1]
sys.path.insert(0, str(ROLLOUT))
sys.path.insert(0, str(REPO / "gen16" / "foedus-sophia"))
sys.path.insert(0, str(REPO / "gen17" / "file-open"))

import foedus_lifecycle as LC  # noqa: E402
import make_gen17_boot_template as T  # noqa: E402
import g17_boot_tree as B  # noqa: E402

POP = ROLLOUT / "populate-protected-inodes.py"
G16_TEMPLATE = Path(os.environ.get("G16_TEMPLATE", "/home/byron/arda-gen16-prep/out/gen16-boot-template.json"))


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


class EffectsProfileTests(unittest.TestCase):
    def setUp(self):
        self.t = Path(tempfile.mkdtemp(prefix="g17-eff-"))

    def tearDown(self):
        shutil.rmtree(self.t, ignore_errors=True)

    def cfg(self, obj):
        p = self.t / "sophia-effects.json"
        p.write_text(json.dumps(obj) if not isinstance(obj, str) else obj)
        return str(p)

    def test_absent_config_is_gen16(self):
        prof, eff, src = LC.resolve_effects_profile(str(self.t / "absent.json"))
        self.assertEqual((prof, eff, src), ("gen16", ["READ_PUBLIC", "EXEC_TOOL"], "default_no_config"))

    def test_gen16_profile(self):
        prof, eff, _ = LC.resolve_effects_profile(self.cfg({"schema": LC.EFFECTS_CONFIG_SCHEMA, "profile": "gen16"}))
        self.assertEqual(eff, ["READ_PUBLIC", "EXEC_TOOL"])

    def test_gen17_profile_mask_0x45(self):
        prof, eff, _ = LC.resolve_effects_profile(
            self.cfg({"schema": LC.EFFECTS_CONFIG_SCHEMA, "profile": "gen17", "note": "x"}))
        self.assertEqual((prof, eff), ("gen17", ["READ_PUBLIC", "WRITE_OWN_MEMORY", "EXEC_TOOL"]))
        bits = {"READ_PUBLIC": 0, "READ_PROTECTED": 1, "WRITE_OWN_MEMORY": 2, "EXEC_TOOL": 6}
        self.assertEqual(sum(1 << bits[e] for e in eff), 0x45)
        self.assertEqual(LC.SOPHIA_EFFECT_MASKS["gen17"], 0x45)

    def test_malformed_configs_refuse(self):
        for bad in ("{not json", {"schema": "wrong", "profile": "gen17"},
                    {"schema": LC.EFFECTS_CONFIG_SCHEMA, "profile": "gen18"},
                    {"schema": LC.EFFECTS_CONFIG_SCHEMA, "profile": "gen17", "extra": 1},
                    ["gen17"]):
            with self.assertRaises(LC.LifecycleError, msg=repr(bad)):
                LC.resolve_effects_profile(self.cfg(bad))

    def test_default_envelope_effects_unchanged(self):
        import inspect
        sig = inspect.signature(LC.build_signed_envelope)
        self.assertIsNone(sig.parameters["allow_effects"].default)
        src = (REPO / "gen16" / "foedus-sophia" / "foedus_lifecycle.py").read_text()
        self.assertIn('"allow_effects": ["READ_PUBLIC", "EXEC_TOOL"] if allow_effects is None', src)


class LifecycleDryRunTests(unittest.TestCase):
    """admit/refresh dry-run with gen16 default and gen17 profile, using a throwaway Ed25519 key."""

    def setUp(self):
        self.t = Path(tempfile.mkdtemp(prefix="g17-lc-"))
        self.cg_root = self.t / "cgroup"
        self.leaf = self.cg_root / "arda.slice/arda-sophia.slice/arda-sophia.service"
        self.leaf.mkdir(parents=True)
        self.key = self.t / "authority.key"
        self.pub = self.t / "authority.pub.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "Ed25519", "-out", str(self.key)], check=True, capture_output=True)
        os.chmod(self.key, 0o400)
        subprocess.run(["openssl", "pkey", "-in", str(self.key), "-pubout", "-out", str(self.pub)], check=True, capture_output=True)
        import sophia_foedus as S
        self.manifest = self.t / "m.json"
        self.manifest.write_text(json.dumps({"schema": S.MANIFEST_SCHEMA, "generation": 16, "files": [
            {"path": "/usr/local/libexec/arda/sophia/sophia-sentinel", "inode": 7742006, "dev": 271581189,
             "verity_alg": 1, "verity_digest": "04" * 32}]}))
        self.restore = self.t / "restore.json"
        self.restore.write_text(json.dumps({"generation": 16, "active_generation": {"generation": 16}}))

    def tearDown(self):
        shutil.rmtree(self.t, ignore_errors=True)

    def admit(self, cfg=None):
        out = self.t / "rec.json"
        argv = ["admit", "--dry-run", "--state-dir", str(self.t / "state"), "--receipt-dir", str(self.t / "r"),
                "--receipt-out", str(out), "--cgroup-root", str(self.cg_root), "--cgroup-path", str(self.leaf),
                "--exec-manifest", str(self.manifest), "--offline-manifest", "--authority-key", str(self.key),
                "--authority-pub", str(self.pub), "--ring0-restore", str(self.restore),
                "--qualification-key-ok"]
        if cfg:
            argv += ["--effects-config", str(cfg)]
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            rec = LC.main(argv)
        return rec

    def test_admit_default_gen16(self):
        rec = self.admit(self.t / "none.json")
        self.assertEqual(rec["effects_profile"], "gen16")
        self.assertEqual(rec["allow_effects"], ["READ_PUBLIC", "EXEC_TOOL"])

    def test_admit_gen17(self):
        cfg = self.t / "eff.json"
        cfg.write_text(json.dumps({"schema": LC.EFFECTS_CONFIG_SCHEMA, "profile": "gen17"}))
        rec = self.admit(cfg)
        self.assertEqual(rec["effects_profile"], "gen17")
        self.assertEqual(rec["allow_effects"], ["READ_PUBLIC", "WRITE_OWN_MEMORY", "EXEC_TOOL"])

    def test_admit_bad_config_refuses(self):
        cfg = self.t / "bad.json"
        cfg.write_text(json.dumps({"schema": LC.EFFECTS_CONFIG_SCHEMA, "profile": "root"}))
        with self.assertRaises(LC.LifecycleError):
            self.admit(cfg)


class PopulatorTests(unittest.TestCase):
    def setUp(self):
        self.t = Path(tempfile.mkdtemp(prefix="g17-pop-"))
        self.key = self.t / "authority.key"
        self.key.write_text("x")
        self.state = self.t / "state"
        (self.state / "receipts").mkdir(parents=True)
        (self.state / "sophia-current.json").write_text("{}")
        (self.state / "receipts" / "a.json").write_text("{}")
        (self.state / "link").symlink_to(self.key)
        self.env = self.t / "deployment.signed.json"
        self.env.write_text("{}")
        self.profile = self.t / "profile.json"
        self.profile.write_text(json.dumps({"deployment_envelope": str(self.env)}))

    def tearDown(self):
        shutil.rmtree(self.t, ignore_errors=True)

    def run_pop(self, *extra):
        return subprocess.run([sys.executable, str(POP), "--authority-key", str(self.key), "--state-dir", str(self.state),
                               "--profile", str(self.profile), *extra], capture_output=True, text=True)

    def test_dry_run_rows(self):
        r = self.run_pop("--dry-run")
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        plan = json.loads(r.stdout[: r.stdout.rindex("}") + 1])
        roles = sorted(x["role"] for x in plan["rows"])
        self.assertEqual(roles, ["authority_key", "deployment_envelope", "foedus_state", "foedus_state"])
        import foedus_file_open_rows as F
        st = os.stat(self.key)
        row = [x for x in plan["rows"] if x["role"] == "authority_key"][0]
        self.assertEqual(row["key_hex"], F.protected_inode_key(st.st_ino, F.kernel_dev(st.st_dev)).hex())
        self.assertEqual(row["value_hex"], "01000000")
        self.assertIn("PROTECTED_INODES_DRY_RUN=OK rows=4", r.stdout)

    def test_dry_run_writes_nothing_without_out(self):
        before = sorted(p.name for p in self.t.rglob("*"))
        self.run_pop("--dry-run")
        self.assertEqual(before, sorted(p.name for p in self.t.rglob("*")))

    def test_missing_authority_key_fails_closed(self):
        self.key.unlink()
        r = self.run_pop("--dry-run")
        self.assertEqual(r.returncode, 1)
        self.assertIn("missing:authority_key", r.stdout)

    def test_missing_envelope_fails_closed(self):
        self.env.unlink()
        r = self.run_pop("--dry-run")
        self.assertEqual(r.returncode, 1)
        self.assertIn("missing:deployment_envelope", r.stdout)

    def test_apply_requires_root_or_pin(self):
        if os.geteuid() == 0:
            self.skipTest("running as root")
        r = self.run_pop("--apply")
        self.assertEqual(r.returncode, 1)
        self.assertIn("require root", r.stderr)

    def test_unit_ordering(self):
        u = (ROLLOUT / "systemd" / "arda-foedus-protected-inodes.service").read_text()
        self.assertIn("Requires=arda-ring0.service", u)
        self.assertIn("After=arda-ring0.service", u)
        self.assertIn("Before=arda-sophia.service", u)
        self.assertIn("ConditionPathExists=/sys/fs/bpf/arda/foedus_protected_inode_map", u)


@unittest.skipUnless(G16_TEMPLATE.is_file(), "gen16 boot template not available")
class TemplateTests(unittest.TestCase):
    def setUp(self):
        self.t = Path(tempfile.mkdtemp(prefix="g17-tpl-"))
        self.d = self.t / "g17"
        self.d.mkdir()
        for n in T.G17_NAMES:
            (self.d / n).write_bytes(b"content-" + n.encode())

    def tearDown(self):
        shutil.rmtree(self.t, ignore_errors=True)

    def test_pin_and_dry_run_preserves_generation_and_manifest(self):
        self.assertEqual(sha(G16_TEMPLATE), T.G16_TEMPLATE_PIN)
        out = self.t / "gen17-boot-template.json"
        r = subprocess.run([sys.executable, str(ROLLOUT / "make_gen17_boot_template.py"), "--g16-template", str(G16_TEMPLATE),
                            "--gen17-dir", str(self.d), "--out", str(out), "--dry-run"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(out.exists(), "dry-run must not write")
        info = json.loads(r.stdout)
        self.assertEqual(info["generation"], 16)
        self.assertEqual(info["manifest_id"], T.G16_MANIFEST_ID)
        self.assertEqual(info["manifest_digest"], T.G16_MANIFEST_DIGEST)
        self.assertEqual(info["artifacts"], 573)
        self.assertTrue(info["bpf_object_path"].endswith("gen17-foedus-r1/arda_os/backend/services/bpf/arda_physical_lsm.foedus-gen17.o"))

    def test_only_intended_fields_change(self):
        g16 = json.loads(G16_TEMPLATE.read_bytes())
        hashes = {n: sha(self.d / n) for n in T.G17_NAMES}
        raw, _, _ = T.build_template(G16_TEMPLATE.read_bytes(), hashes)
        g17 = json.loads(raw)
        for k in g16:
            if k not in ("artifacts", "bpf_object_path", "loader_path"):
                self.assertEqual(g16[k], g17[k], k)
        a16 = {k: v for k, v in g16["artifacts"].items() if "gen15-foedus-r1" not in k}
        a17 = {k: v for k, v in g17["artifacts"].items() if "gen17-foedus-r1" not in k}
        self.assertEqual(a16, a17)
        self.assertEqual(sum("gen17-foedus-r1" in k for k in g17["artifacts"]), 4)

    def test_wrong_pin_refused(self):
        bad = self.t / "bad.json"
        bad.write_bytes(G16_TEMPLATE.read_bytes() + b" ")
        with self.assertRaises(ValueError):
            T.build_template(bad.read_bytes(), {n: sha(self.d / n) for n in T.G17_NAMES})

    def test_boot_tree_build_and_verify(self):
        hashes = {n: sha(self.d / n) for n in T.G17_NAMES}
        raw, _, _ = T.build_template(G16_TEMPLATE.read_bytes(), hashes)
        payload = self.t / "payload.json"
        payload.write_bytes(raw)
        dst = self.t / "rel" / "bpf"
        self.assertEqual(B.build_tree(json.loads(raw), self.d, dst), 4)
        (dst / "foedus_gen17_loader").write_bytes(b"tamper")
        with self.assertRaises(ValueError):
            B.verify_tree(json.loads(raw), dst)
        g16 = json.loads(G16_TEMPLATE.read_bytes())
        with self.assertRaises(ValueError):
            B.check_payload(g16)


class InstallerTests(unittest.TestCase):
    def test_bash_syntax(self):
        r = subprocess.run(["bash", "-n", str(ROLLOUT / "g17-71-install-gen17-boot.sh")], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_rollback_restores_gen16_profile_and_removes_new_files(self):
        root = Path(tempfile.mkdtemp(prefix="g17-root-"))
        try:
            prof = root / "etc/arda/production-profile.json"
            prof.parent.mkdir(parents=True)
            g16env = root / "var/lib/arda/deployment-staging/gen16-boot-r1/gen16-deployment.signed.json"
            prof.write_text(json.dumps({"deployment_envelope": str(g16env).replace(str(root), "")}))
            logdir = root / "log"
            (logdir / "snapshots").mkdir(parents=True)
            snapname = str(prof).lstrip("/").replace("/", "__")
            shutil.copy2(prof, logdir / "snapshots" / snapname)
            eff = root / "etc/arda/foedus/sophia-effects.json"
            eff.parent.mkdir(parents=True)
            eff.write_text('{"schema":"arda.foedus.sophia_effects.v1","profile":"gen17"}')
            prof.write_text(json.dumps({"deployment_envelope": "/var/lib/arda/deployment-staging/gen17-foedus-r1/gen17-deployment.signed.json"}))
            (logdir / "rollback.manifest").write_text(
                f"PRESENT\t{prof}\t{snapname}\nABSENT\t{eff}\t-\n")
            env = dict(os.environ, G17_ROOT=str(root), G17_LOGDIR=str(root / "rblog"))
            r = subprocess.run(["bash", str(ROLLOUT / "g17-71-install-gen17-boot.sh"), "--rollback", str(logdir)],
                               capture_output=True, text=True, env=env)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("gen16-boot-r1", prof.read_text())
            self.assertFalse(eff.exists())
            self.assertIn("49c78663", r.stdout)
        finally:
            shutil.rmtree(root, ignore_errors=True)


class LicenseGateTests(unittest.TestCase):
    def test_gen17_source_has_gpl_license(self):
        src = (REPO / "bpf" / "arda_physical_lsm.foedus-gen17.c").read_text()
        self.assertIn('char LICENSE[] SEC("license") = "GPL";', src)

    def test_built_object_license_if_present(self):
        obj = REPO / "build-gen17" / "arda_physical_lsm.foedus-gen17.o"
        if not obj.is_file():
            self.skipTest("object not built")
        out = subprocess.run(["readelf", "-x", "license", str(obj)], capture_output=True, text=True).stdout
        self.assertIn("47504c00", out.replace(" ", ""))

    def test_gen15_source_unchanged(self):
        self.assertEqual(sha(REPO / "bpf" / "arda_physical_lsm.foedus-gen15.c"),
                         "fa0fb46480c0618812625436c708da195f955fa2ebec218d443a29e8e415e342")

    def test_grade_reader_reasons(self):
        sys.path.insert(0, str(REPO / "gen16" / "foedus-sophia"))
        import foedus_grade_reader as G
        self.assertEqual(G.FOEDUS_REASON_NAMES[8], "FOEDUS_DENY_PROTECTED_INODE")
        self.assertEqual(G.FOEDUS_REASON_NAMES[9], "FOEDUS_DENY_NO_READ")
        self.assertEqual(G.FOEDUS_REASON_NAMES[10], "FOEDUS_DENY_NO_WRITE")




class _FakeLibc:
    """Records every bpf(2) call made through libc.syscall and emulates a tiny HASH map."""

    def __init__(self, obj_fd=57, obj_err=0):
        outer = self

        class _Syscall:
            restype = None

            def __call__(self, nr, cmd, attr_ref, size):
                val = lambda x: x.value if hasattr(x, "value") else x
                return outer._handle(int(val(nr)), int(val(cmd)), attr_ref, int(val(size)))

        self.syscall = _Syscall()
        self.calls = []
        self.store = {}
        self.obj_fd, self.obj_err = obj_fd, obj_err

    def _handle(self, nr, cmd, attr_ref, size):
        import ctypes as C
        attr = attr_ref._obj
        raw = C.string_at(C.addressof(attr), size)
        rec = {"nr": nr, "cmd": cmd, "size": size, "raw": raw, "type": type(attr).__name__}
        if cmd == 7:  # BPF_OBJ_GET
            rec["pathname"] = C.string_at(attr.pathname)
            self.calls.append(rec)
            if self.obj_err:
                C.set_errno(self.obj_err)
                return -1
            return self.obj_fd
        key = C.string_at(attr.c, 16)
        rec["fd"], rec["key"] = attr.a, key
        if cmd == 2:  # BPF_MAP_UPDATE_ELEM
            rec["value"] = C.string_at(attr.d, 4)
            self.store[key] = rec["value"]
            self.calls.append(rec)
            return 0
        if cmd == 1:  # BPF_MAP_LOOKUP_ELEM
            self.calls.append(rec)
            if key not in self.store:
                C.set_errno(2)
                return -1
            C.memmove(attr.d, self.store[key], 4)
            return 0
        self.calls.append(rec)
        C.set_errno(22)
        return -1


class BpfMapObjGetTests(unittest.TestCase):
    """BpfMap must open the bpffs pin with bpf(BPF_OBJ_GET=7), never open(2), and use the same
    bpf_attr layouts as the live-proven BpfSyscallBackend in sophia_foedus.py."""

    @classmethod
    def setUpClass(cls):
        import importlib.util
        spec = importlib.util.spec_from_file_location("g17_populator", POP)
        cls.P = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.P)

    def setUp(self):
        import ctypes as C
        from unittest import mock
        self.C, self.mock = C, mock
        self.fake = _FakeLibc()
        self.opened, self.closed = [], []
        real_close = os.close

        def no_open(*a, **k):
            self.opened.append(a)
            raise AssertionError("os.open must not be used to open a bpffs pin")

        def rec_close(fd):
            self.closed.append(fd)

        self.patches = [mock.patch.object(self.P.ctypes, "CDLL", lambda *a, **k: self.fake),
                        mock.patch.object(self.P.os, "open", no_open),
                        mock.patch.object(self.P.os, "close", rec_close)]
        for p in self.patches:
            p.start()
        self.real_close = real_close

    def tearDown(self):
        for p in self.patches:
            p.stop()

    def test_constants_and_struct_sizes_match_sophia_backend(self):
        P = self.P
        self.assertEqual((P.BPF_MAP_LOOKUP_ELEM, P.BPF_MAP_UPDATE_ELEM, P.BPF_OBJ_GET), (1, 2, 7))
        if os.uname().machine == "x86_64":
            self.assertEqual(P.SYS_BPF, 321)
        self.assertEqual(self.C.sizeof(P._BpfAttr), 32)
        self.assertEqual(self.C.sizeof(P._BpfObjAttr), 16)
        self.assertEqual([getattr(P._BpfAttr, f).offset for f in ("a", "b", "c", "d", "e")], [0, 4, 8, 16, 24])
        self.assertEqual([getattr(P._BpfObjAttr, f).offset for f in ("pathname", "bpf_fd", "file_flags")], [0, 8, 12])

    def test_obj_get_opens_pin_without_os_open(self):
        m = self.P.BpfMap("/sys/fs/bpf/arda/foedus_protected_inode_map")
        self.assertEqual(self.opened, [])
        self.assertEqual(m.fd, 57)
        self.assertEqual(len(self.fake.calls), 1)
        c = self.fake.calls[0]
        self.assertEqual((c["nr"], c["cmd"], c["size"], c["type"]), (321, 7, 16, "_BpfObjAttr"))
        self.assertEqual(c["pathname"], b"/sys/fs/bpf/arda/foedus_protected_inode_map")
        self.assertEqual(c["raw"][8:16], b"\0" * 8)  # bpf_fd = 0, file_flags = 0
        self.assertEqual(self.fake.syscall.restype, self.C.c_long)
        m.close()
        self.assertEqual(self.closed, [57])
        self.assertIsNone(m.fd)

    def test_update_and_lookup_attr_layout(self):
        import struct
        P = self.P
        m = P.BpfMap()
        key = bytes(range(16))
        val = b"\x01\x00\x00\x00"
        m.update(key, val)
        self.assertEqual(m.lookup(key), val)
        self.assertIsNone(m.lookup(b"\xff" * 16))
        upd, look = self.fake.calls[1], self.fake.calls[2]
        self.assertEqual((upd["cmd"], upd["size"], upd["type"], upd["fd"]), (2, 32, "_BpfAttr", 57))
        self.assertEqual((look["cmd"], look["size"], look["type"], look["fd"]), (1, 32, "_BpfAttr", 57))
        self.assertEqual(upd["value"], val)
        self.assertEqual(upd["key"], key)
        for c in (upd, look):
            fd, kptr, vptr, flags = struct.unpack("=I4xQQQ", c["raw"])
            self.assertEqual((fd, flags), (57, 0))
            self.assertEqual(c["raw"][4:8], b"\0" * 4)
            self.assertNotEqual(kptr, 0)
            self.assertNotEqual(vptr, 0)
        self.assertEqual(self.opened, [])
        m.close()

    def test_apply_and_verify_rows_through_fake_map(self):
        P = self.P
        import foedus_file_open_rows as F
        row = F.protected_inode_row(2030566, 271581189, "/etc/arda/foedus/authority.key").as_dict()
        plan = {"rows": [row]}
        m = P.BpfMap()
        self.assertEqual(P.apply_rows(plan, m), 1)
        self.assertEqual(P.verify_rows(plan, m), [])
        self.assertEqual([c["cmd"] for c in self.fake.calls], [7, 2, 1, 1])
        m.close()

    def test_obj_get_failure_reports_errno(self):
        self.fake.obj_err = 2
        with self.assertRaisesRegex(self.P.PopulatorError, "protected_map_pin_unavailable:.*errno=2"):
            self.P.BpfMap("/nonexistent/pin")
        self.assertEqual(self.opened, [])

    def test_source_never_calls_os_open(self):
        src = POP.read_text()
        self.assertNotIn("os.open(", src)
        self.assertIn("BPF_OBJ_GET", src)



class RepinHookTests(unittest.TestCase):
    """GEN17 system.slice re-pin hooks (g17-72 / g17-71) and the arda-grade reason labels."""
    UNIT = ROLLOUT / "systemd" / "arda-foedus-protected-inodes-refresh.service"
    RETIRE = ROLLOUT / "systemd-dropins" / "arda-sophia-retire.service.20-gen17-protected-inodes-refresh.conf"
    REFRESH = ROLLOUT / "systemd-dropins" / "arda-sophia-foedus-refresh.service.20-gen17-protected-inodes-refresh.conf"
    START = "ExecStartPost=-/usr/bin/systemctl --no-block start arda-foedus-protected-inodes-refresh.service"

    def test_repin_unit_runs_in_system_slice_as_root(self):
        u = self.UNIT.read_text()
        self.assertIn("Slice=system.slice", u)
        self.assertIn("User=root", u)
        self.assertIn("Type=oneshot", u)
        self.assertIn("ExecStart=/usr/bin/python3 /usr/local/libexec/arda/foedus/gen17/populate-protected-inodes.py --apply", u)
        self.assertIn("ConditionPathExists=/sys/fs/bpf/arda/foedus_protected_inode_map", u)
        self.assertNotIn("RemainAfterExit=yes", u)  # must be re-startable after every trigger
        self.assertNotIn("arda-sophia.service\n", u.replace("Before=arda-sophia.service", ""))

    def test_retire_dropin_hooks_start_and_stop(self):
        d = self.RETIRE.read_text()
        self.assertIn(self.START, d)
        self.assertIn("ExecStopPost=-/usr/bin/systemctl --no-block start arda-foedus-protected-inodes-refresh.service", d)
        self.assertIn("Wants=arda-foedus-protected-inodes-refresh.service", d)

    def test_refresh_dropin_hooks_start_only(self):
        d = self.REFRESH.read_text()
        self.assertIn(self.START, d)
        self.assertNotIn("ExecStopPost", d)

    def test_no_hook_inside_sophia_cgroup(self):
        g = (ROLLOUT / "g17-71-install-gen17-boot.sh").read_text()
        self.assertNotIn("ExecStartPost", g.split("arda-sophia.service.d/20-gen17-protected-inodes.conf")[1][:400])

    def _root(self):
        root = Path(tempfile.mkdtemp(prefix="g17-72-root-"))
        sd = root / "etc/systemd/system"
        sd.mkdir(parents=True)
        (sd / "arda-sophia-retire.service").write_text("[Service]\nSlice=system.slice\n")
        (sd / "arda-sophia-foedus-refresh.service").write_text("[Service]\nType=oneshot\n")
        g = root / "usr/lib/arda/src/arda_os/backend/services/foedus_grade_reader.py"
        g.parent.mkdir(parents=True)
        repo = (REPO / "gen16/foedus-sophia/foedus_grade_reader.py").read_text()
        old = "\n".join(l for l in repo.split("\n") if not l.strip().startswith(
            ("# GEN17 lsm/file_open", "8: ", "9: ", "10: ")))
        g.write_text(old)
        pop = root / "usr/local/libexec/arda/foedus/gen17/populate-protected-inodes.py"
        pop.parent.mkdir(parents=True)
        pop.write_text("# stub\n")
        return root, g, old

    def _run(self, root, *args):
        env = dict(os.environ, G17_ROOT=str(root), G17_LOGDIR=str(root / ("log-" + args[0].strip("-"))))
        return subprocess.run(["bash", str(ROLLOUT / "g17-72-install-repin-hooks.sh"), *args],
                              capture_output=True, text=True, env=env)

    def test_g17_72_apply_and_rollback_roundtrip(self):
        root, g, old = self._root()
        try:
            r = self._run(root, "--dry-run")
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("G17_72_DRY_RUN=DONE", r.stdout)
            self.assertEqual(g.read_text(), old)
            r = self._run(root, "--apply")
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            sd = root / "etc/systemd/system"
            self.assertTrue((sd / "arda-foedus-protected-inodes-refresh.service").is_file())
            self.assertTrue((sd / "arda-sophia-retire.service.d/20-gen17-protected-inodes-refresh.conf").is_file())
            self.assertTrue((sd / "arda-sophia-foedus-refresh.service.d/20-gen17-protected-inodes-refresh.conf").is_file())
            self.assertIn('8: "FOEDUS_DENY_PROTECTED_INODE"', g.read_text())
            self.assertIn('10: "FOEDUS_DENY_NO_WRITE"', g.read_text())
            logdir = root / "log-apply"
            self.assertTrue((logdir / "rollback.manifest").is_file())
            self.assertTrue((logdir / "g17-72.ROLLBACK-STAMP").is_file())
            r = self._run(root, "--rollback", str(logdir))
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertFalse((sd / "arda-foedus-protected-inodes-refresh.service").exists())
            self.assertFalse((sd / "arda-sophia-retire.service.d/20-gen17-protected-inodes-refresh.conf").exists())
            self.assertFalse((sd / "arda-sophia-foedus-refresh.service.d/20-gen17-protected-inodes-refresh.conf").exists())
            self.assertEqual(g.read_text(), old)
        finally:
            shutil.rmtree(root, ignore_errors=True)

    def test_g17_72_refuses_unexpected_live_grade_reader(self):
        root, g, old = self._root()
        try:
            g.write_text(old + "\n# local edit\n")
            r = self._run(root, "--apply")
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("refusing to overwrite", r.stdout)
            self.assertFalse((root / "etc/systemd/system/arda-foedus-protected-inodes-refresh.service").exists())
        finally:
            shutil.rmtree(root, ignore_errors=True)

    def test_g17_71_wires_repin_hooks_and_snapshots_them(self):
        g = (ROLLOUT / "g17-71-install-gen17-boot.sh").read_text()
        for needle in ('install -m 0644 "$HERE/systemd/$REPIN_UNIT"', 'arda-sophia-retire.service.d/$REPIN_DROPIN',
                       'arda-sophia-foedus-refresh.service.d/$REPIN_DROPIN', '"$GRADE_SRC_LIVE"; do'):
            self.assertIn(needle, g)

    def test_arda_grade_reader_source_labels_reasons_8_to_10(self):
        repo = (REPO / "gen16/foedus-sophia/foedus_grade_reader.py").read_text()
        self.assertIn('8: "FOEDUS_DENY_PROTECTED_INODE"', repo)
        self.assertIn('FOEDUS_REASON_NAMES.get(last_reason, f"UNKNOWN_{last_reason}")', repo)

if __name__ == "__main__":
    unittest.main(verbosity=2)
