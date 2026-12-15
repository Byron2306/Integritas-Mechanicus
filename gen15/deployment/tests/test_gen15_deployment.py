"""Offline tests for the gen15 boot deployment tooling. Run: python3 -m unittest discover -s gen15/deployment/tests -v
Needs read access to the reviewed r12c template, the gen15-foedus-r1 release files, the live src arda_bpf_authority.py
and the reviewed runtime in ~/arda-gen14-work/arda-pq-witnesses (deployment_profile). Never touches /etc, /var/lib/arda,
/sys/fs/bpf or any service; signs only with throwaway keys generated in memory."""
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

HERE = Path(__file__).resolve().parent
DEP = HERE.parent
sys.path.insert(0, str(DEP))
R12C = Path.home() / "arda-gen15-prep/out/pcr11-rebaseline-gen15-20261214T214604/r12c-boot-template.json"
RUNTIME = Path.home() / "arda-gen14-work/arda-pq-witnesses/reviewed-runtime"
SRC_AUTH = "/usr/lib/arda/src/arda_os/backend/services/arda_bpf_authority.py"
G15_AUTH = "/usr/lib/arda/releases/gen15-foedus-r1/arda_os/backend/services/arda_bpf_authority.py"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


mk = load("make_gen15_boot_template", DEP / "make_gen15_boot_template.py")
tree = load("g15_boot_tree", DEP / "g15_boot_tree.py")


class TemplateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r12c = R12C.read_bytes()
        cls.p = mk.build(cls.r12c)

    def test_shape_and_changed_fields_only(self):
        t = json.loads(self.r12c)
        p = self.p
        self.assertEqual(len(p["artifacts"]), 573)
        changed = {k for k in t if t[k] != p[k]}
        self.assertEqual(changed, {"artifacts", "generation", "manifest_id", "manifest_digest", "loader_path", "bpf_object_path"})
        self.assertEqual(p["generation"], 15)
        self.assertIs(p["production_admission_authorized"], False)
        self.assertFalse(any(k.startswith(mk.GEN12_REL) for k in p["artifacts"]))
        self.assertEqual(p["artifacts"][mk.GEN15_BOOT_REL + mk.AUTHORITY], mk.GEN15_AUTHORITY_SHA)
        for k, v in t["artifacts"].items():  # every other digest is carried over unchanged
            k2 = mk.GEN15_BOOT_REL + k[len(mk.GEN12_REL):] if k.startswith(mk.GEN12_REL) else k
            if k2 != mk.GEN15_BOOT_REL + mk.AUTHORITY:
                self.assertEqual(p["artifacts"][k2], v)

    def test_pinned_r12c_input_and_authority_pins(self):
        with self.assertRaisesRegex(ValueError, "r12c_template_pin"):
            mk.build(self.r12c + b" ")
        with mock.patch.object(mk, "GEN15_AUTHORITY_SHA", "00" * 32), self.assertRaisesRegex(ValueError, "gen15_authority_hash"):
            mk.build(self.r12c)

    def test_overlay_is_exactly_the_gen12_authority_plus_patch(self):
        patch_file = DEP.parent / "release-overlay/arda_bpf_authority.gen15.patch"
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "a.py"
            f.write_bytes(Path(G15_AUTH).read_bytes())
            subprocess.run(["patch", "-R", "-s", str(f), str(patch_file)], check=True)
            self.assertEqual(hashlib.sha256(f.read_bytes()).hexdigest(), mk.GEN12_AUTHORITY_SHA)
        live = hashlib.sha256(Path(SRC_AUTH).read_bytes()).hexdigest()
        # Before g15-71 the live src authority is the gen12 one; after a successful install it is the gen15 overlay.
        self.assertIn(live, (mk.GEN12_AUTHORITY_SHA, mk.GEN15_AUTHORITY_SHA),
                      "live src authority is neither the pinned gen12 authority nor the pinned gen15 overlay")

    def test_loader_accepts_signed_gen15_payload(self):
        sys.path.insert(0, str(RUNTIME))
        try:
            dp = importlib.import_module("backend.services.deployment_profile")
            pj = importlib.import_module("backend.services.projection_journal")
        finally:
            sys.path.remove(str(RUNTIME))
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        self.assertEqual(set(self.p) | {"deployment_id", "issued_at", "expires_at"}, set(dp.FIELDS))
        now = int(time.time())
        payload = dict(self.p, deployment_id="ab" * 16, issued_at=now - 60, expires_at=now - 60 + 720 * 3600)
        key = Ed25519PrivateKey.generate()
        env = {"payload": payload, "signature_b64": base64.b64encode(key.sign(dp.DOMAIN + pj.canonical(payload))).decode()}
        d = dp.verify_deployment(env, key.public_key(), now)
        self.assertEqual(d.payload["generation"], 15)
        self.assertEqual(d.sha256, hashlib.sha256(pj.canonical(payload)).hexdigest())
        other = Ed25519PrivateKey.generate().public_key()
        with self.assertRaisesRegex(ValueError, "deployment_signature"):
            dp.verify_deployment(env, other, now)
        long = dict(payload, expires_at=payload["issued_at"] + 30 * 86400 + 1)
        env2 = {"payload": long, "signature_b64": base64.b64encode(key.sign(dp.DOMAIN + pj.canonical(long))).decode()}
        with self.assertRaisesRegex(ValueError, "deployment_times"):
            dp.verify_deployment(env2, key.public_key(), now)

    def test_built_out_matches(self):
        out = DEP / "out/gen15-boot-template.json"
        if out.exists():
            self.assertEqual(out.read_bytes(), mk.canonical(self.p))


ARDA9 = ["harmony_map", "state_map", "deny_count", "policy_state_map", "lockdown_map", "last_deny_event_map",
         "verity_identity_map", "active_generation_map", "measured_exec_map"]
G15P = ["concordia_dig_work", "foedus_projection_map", "foedus_enrolment_map", "foedus_task_identity_map", "foedus_deny_stats"]


class AuthorityTests(unittest.TestCase):
    """The blocker: the live gen12 verify_attachment cannot recognise a gen15-only boot; the overlay can, and still
    recognises the gen12 program, so it is safe to install before the gen15 boot."""

    @classmethod
    def setUpClass(cls):
        # The gen12 authority is rebuilt from the pinned gen15 release authority by reversing the overlay patch, so
        # these checks do not depend on whether g15-71 has replaced the live src authority.
        cls.td = tempfile.TemporaryDirectory()
        g12_path = Path(cls.td.name) / "arda_bpf_authority.gen12.py"
        g12_path.write_bytes(Path(G15_AUTH).read_bytes())
        subprocess.run(["patch", "-R", "-s", str(g12_path),
                        str(DEP.parent / "release-overlay/arda_bpf_authority.gen15.patch")], check=True)
        if hashlib.sha256(g12_path.read_bytes()).hexdigest() != mk.GEN12_AUTHORITY_SHA:
            raise AssertionError("rebuilt gen12 authority does not match the pinned gen12 hash")
        cls.g12 = load("auth_g12", g12_path)
        cls.g15 = load("auth_g15", G15_AUTH)
        cls.live_sha = hashlib.sha256(Path(SRC_AUTH).read_bytes()).hexdigest()
        cls.live = load("auth_live", SRC_AUTH)

    @classmethod
    def tearDownClass(cls):
        cls.td.cleanup()

    def run_case(self, mod, prog_maps, pinned_gen15):
        ids = {n: 100 + i for i, n in enumerate(ARDA9 + G15P)}
        with tempfile.TemporaryDirectory() as root:
            for n in ARDA9 + (G15P if pinned_gen15 else []):
                Path(root, n).touch()
            progs = [{"id": 7, "type": "lsm", "name": "arda_sovereign_ignition", "tag": "t",
                      "map_ids": [ids[n] for n in prog_maps]}]
            links = [{"id": 3, "prog_id": 7, "prog_type": "lsm", "attach_type": "lsm_mac"}]

            def fake(*args):
                if args[:2] == ("prog", "show"):
                    return progs
                if args[:2] == ("link", "show"):
                    return links
                return {"id": ids[os.path.basename(args[3])]}
            with mock.patch.object(mod, "_read_json", side_effect=fake):
                return mod.verify_attachment(root)

    def test_gen12_program(self):
        maps = [n for n in ARDA9 if n != "verity_identity_map"]
        self.assertTrue(self.run_case(self.g12, maps, False)["verified"])
        self.assertTrue(self.run_case(self.live, maps, False)["verified"], "live src authority must recognise the gen12 program")
        e = self.run_case(self.g15, maps, False)
        self.assertTrue(e["verified"])
        self.assertEqual(e["program_generation"], "gen14")

    def test_gen15_only_boot(self):
        maps = ARDA9 + G15P
        self.assertFalse(self.run_case(self.g12, maps, True)["verified"], "gen12 authority must reject (blocker)")
        if self.live_sha == mk.GEN12_AUTHORITY_SHA:  # pre-install: live src is the gen12 authority
            self.assertFalse(self.run_case(self.live, maps, True)["verified"], "live gen12 authority must reject (blocker)")
        else:  # post-install: live src must be exactly the gen15 overlay and accept the gen15 program
            self.assertEqual(self.live_sha, mk.GEN15_AUTHORITY_SHA, "live src authority is neither pinned authority")
            e_live = self.run_case(self.live, maps, True)
            self.assertTrue(e_live["verified"], "installed gen15 overlay must accept the gen15 program")
            self.assertEqual(e_live["program_generation"], "gen15")
        e = self.run_case(self.g15, maps, True)
        self.assertTrue(e["verified"])
        self.assertEqual(e["program_generation"], "gen15")

    def test_partial_gen15_rejected(self):
        self.assertFalse(self.run_case(self.g15, ARDA9 + G15P[:-1], True)["verified"])
        self.assertFalse(self.run_case(self.g15, ARDA9 + G15P, False)["verified"])


class TreeTests(unittest.TestCase):
    def setUp(self):
        os.umask(0o022)
        self.td = tempfile.TemporaryDirectory()
        self.prefix = self.td.name
        self.uid = os.getuid()
        arts = {}
        for i in range(tree.TREE_FILES - 1):
            rel = "pkg%d/mod%d.py" % (i % 7, i)
            data = ("x = %d\n" % i).encode()
            src = Path(self.prefix + tree.GEN12_REL + rel)
            src.parent.mkdir(parents=True, exist_ok=True)
            src.write_bytes(data)
            arts[tree.GEN15_BOOT_REL + rel] = hashlib.sha256(data).hexdigest()
        a = Path(self.prefix + tree.AUTHORITY_SRC)
        a.parent.mkdir(parents=True, exist_ok=True)
        a.write_bytes(b"GEN15 = 1\n")
        arts[tree.GEN15_BOOT_REL + tree.AUTHORITY] = hashlib.sha256(b"GEN15 = 1\n").hexdigest()
        arts["/boot/vmlinuz"] = "00" * 32
        self.payload = {"generation": 15, "artifacts": arts}
        self.items = tree.plan(self.payload, self.prefix)
        self.top = self.prefix + tree.GEN15_TOP

    def tearDown(self):
        self.td.cleanup()

    def test_build_then_reuse(self):
        self.assertEqual(tree.unlisted(self.items, self.prefix), [])
        tree.check_sources(self.items, self.uid)
        self.assertEqual(tree.build(self.items, self.top, self.uid), ("BUILT", 564))
        self.assertEqual(tree.build(self.items, self.top, self.uid), ("REUSED", 564))
        self.assertEqual(oct(os.stat(self.top).st_mode & 0o777), "0o700")
        self.assertFalse([p for p in os.listdir(Path(self.top).parent) if ".tmp-" in p])

    def test_tampered_source_leaves_nothing(self):
        Path(self.prefix + tree.GEN12_REL + "pkg3/mod3.py").write_bytes(b"evil\n")
        with self.assertRaisesRegex(ValueError, "source_hash_mismatch"):
            tree.build(self.items, self.top, self.uid)
        self.assertFalse(os.path.exists(self.top))
        self.assertFalse([p for p in os.listdir(Path(self.top).parent) if ".tmp-" in p])

    def test_existing_tree_with_extra_or_changed_file_refused(self):
        tree.build(self.items, self.top, self.uid)
        extra = Path(self.top, "arda_os", "pkg0", "sneaky.py")
        extra.write_bytes(b"")
        with self.assertRaisesRegex(ValueError, "tree_file_set_mismatch"):
            tree.build(self.items, self.top, self.uid)
        extra.unlink()
        Path(self.top, "arda_os", "pkg0", "mod0.py").write_bytes(b"x = 99\n")
        with self.assertRaisesRegex(ValueError, "tree_hash_mismatch"):
            tree.verify_tree(self.items, self.top, self.uid)

    def test_group_writable_source_refused(self):
        p = self.prefix + tree.GEN12_REL + "pkg1/mod1.py"
        os.chmod(p, 0o664)
        with self.assertRaisesRegex(ValueError, "unprotected_source"):
            tree.check_sources(self.items, self.uid)

    def test_unlisted_reported_and_count_pinned(self):
        Path(self.prefix + tree.GEN12_REL + "pkg0/extra_data.json").write_text("{}")
        Path(self.prefix + tree.GEN12_REL + "pkg0/__pycache__").mkdir()
        Path(self.prefix + tree.GEN12_REL + "pkg0/__pycache__/m.cpython-313.pyc").write_bytes(b"")
        self.assertEqual(tree.unlisted(self.items, self.prefix), ["pkg0/extra_data.json"])
        bad = {"generation": 15, "artifacts": dict(list(self.payload["artifacts"].items())[:10])}
        with self.assertRaisesRegex(ValueError, "tree_file_count"):
            tree.plan(bad, self.prefix)


class InstallScriptTests(unittest.TestCase):
    def test_syntax_and_safety_properties(self):
        s = DEP / "g15-71-install-gen15-boot.sh"
        subprocess.run(["bash", "-n", str(s)], check=True)
        text = s.read_text()
        self.assertIn("set -Eeuo pipefail", text)
        for forbidden in ("systemctl", "bpftool", "/sys/fs/bpf/arda/", "reboot", "grub-reboot"):
            self.assertNotIn(forbidden, text.replace("Never restart\n# arda-ring0", ""), forbidden)
        self.assertIn("trap restore ERR", text)
        self.assertIn("--verify-only", text)
        self.assertIn("reusing identical staged envelope", text)


if __name__ == "__main__":
    unittest.main()
