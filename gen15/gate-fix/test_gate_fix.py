#!/usr/bin/python3
"""Tests for the gen15 postboot gate leak fix, against the patched copy of the release gate. No BPF, no root:
the ARDA backend modules are replaced by fakes and the map is a dict."""
import ast, hashlib, importlib.util, os, subprocess, sys, types, unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent


def load_gate(path):
    fakes = {}
    for name in ('backend', 'backend.services'):
        fakes[name] = types.ModuleType(name); fakes[name].__path__ = []
    leaf = {'attestation_service': ['create_envelope'], 'harmonic_engine': ['HarmonicEngine'],
            'os_enforcement_service': ['OsEnforcementService'], 'polyphonic_governance': ['get_polyphonic_governance_service'],
            'voice_registry': ['get_voice_registry']}
    for mod, names in leaf.items():
        m = types.ModuleType('backend.services.' + mod)
        for n in names:
            setattr(m, n, type(n, (), {}) if n[0].isupper() else (lambda *a, **k: None))
        fakes['backend.services.' + mod] = m
    saved = {k: sys.modules.get(k) for k in fakes}
    sys.modules.update(fakes)
    try:
        spec = importlib.util.spec_from_file_location('gate_under_test_' + path.stem, path)
        g = importlib.util.module_from_spec(spec); spec.loader.exec_module(g)
    finally:
        for k, v in saved.items():
            if v is None: sys.modules.pop(k, None)
            else: sys.modules[k] = v
    return g


class FakeService:
    """Map semantics of the src os_enforcement_service row writers (dict-backed)."""

    def __init__(self, fail_stage_at=None, forbid_selector_delete=False, fail_project=False):
        self.measured, self.active = {}, {}
        self.fail_stage_at, self.forbid, self.fail_project = fail_stage_at, forbid_selector_delete, fail_project
        self.calls = []

    def _stage_pinned_measured_exec(self, *, cgroup_kernel_id, generation, path):
        if self.fail_stage_at is not None and len([c for c in self.calls if c[0] == 'stage']) == self.fail_stage_at:
            raise OSError(28, 'stage failed')
        self.calls.append(('stage', path)); self.measured[(cgroup_kernel_id, generation, path)] = 1
        return {'path': path}

    def _project_active_generation(self, *, cgroup_kernel_id, generation):
        if self.fail_project:
            raise OSError(7, 'Failed to project active generation (E2BIG)')
        self.calls.append(('project', cgroup_kernel_id)); self.active[cgroup_kernel_id] = generation
        return {'cgroup_kernel_id': cgroup_kernel_id, 'generation': generation}

    def _delete_active_generation(self, cgroup_kernel_id):
        if self.forbid:
            raise RuntimeError('active_selector_deletion_forbidden_use_permitted_quarantine')
        self.calls.append(('del_active', cgroup_kernel_id))
        if self.active.pop(cgroup_kernel_id, None) is None:
            raise OSError(2, 'absent')

    def _delete_pinned_measured_exec(self, *, cgroup_kernel_id, generation, path):
        self.calls.append(('del_measured', path))
        if self.measured.pop((cgroup_kernel_id, generation, path), None) is None:
            raise OSError(2, 'absent')


class GateFix(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        r = subprocess.run([sys.executable, '-B', str(HERE / 'make_gate_fix.py'), '--check'], capture_output=True, text=True)
        assert r.returncode == 0, r.stdout + r.stderr
        cls.g = load_gate(HERE / 'post_boot_valinor_gate.py')

    def setUp(self):
        self.g._current_cgroup_kernel_id = lambda: 99001
        self.g._read_cgroup_path = lambda: '/system.slice/arda-valinor-postboot.service'
        self.paths = ['/usr/bin/true', '/usr/bin/env']
        self.record = {'generation': 14, 'payload': {'cgroup_kernel_id': 3303}}

    def mirror_then_cleanup(self, svc):
        ledger = {}
        try:
            self.g._mirror_active_generation_for_current_cgroup(svc, active_record=self.record, tool_paths=self.paths, ledger=ledger)
        except OSError:
            pass
        return ledger, self.g._cleanup_current_cgroup_projection(svc, ledger)

    def test_release_copy_is_the_installed_release(self):
        self.assertEqual(hashlib.sha256((HERE / 'release/post_boot_valinor_gate.py').read_bytes()).hexdigest(),
                         '1394541c410464f745a8a4375229cf8e230e82141a3e97b48b6bf1895c45b1e8')

    def test_rows_removed_after_success(self):
        svc = FakeService()
        ledger, res = self.mirror_then_cleanup(svc)
        self.assertTrue(res['ok'], res)
        self.assertEqual(svc.active, {}); self.assertEqual(svc.measured, {})
        dels = [c[0] for c in svc.calls if c[0].startswith('del')]
        self.assertEqual(dels[0], 'del_active')          # selector first: cgroup unscoped before rows vanish
        self.assertEqual(len(dels), 3)

    def test_partial_mirror_failure_cleaned(self):
        svc = FakeService(fail_stage_at=1)
        ledger, res = self.mirror_then_cleanup(svc)
        self.assertEqual(ledger['staged_paths'], ['/usr/bin/true'])
        self.assertFalse(ledger['active_generation_written'])
        self.assertTrue(res['ok'], res); self.assertEqual(svc.measured, {}); self.assertEqual(svc.active, {})

    def test_selector_write_failure_cleans_measured(self):
        svc = FakeService(fail_project=True)          # e.g. E2BIG while the map is full
        ledger, res = self.mirror_then_cleanup(svc)
        self.assertTrue(res['ok'], res); self.assertEqual(svc.measured, {})

    def test_forbidden_selector_delete_keeps_measured(self):
        svc = FakeService(forbid_selector_delete=True)  # campaign-d service semantics
        ledger, res = self.mirror_then_cleanup(svc)
        self.assertFalse(res['ok']); self.assertEqual(res['measured_exec_kept'], 'selector_delete_failed')
        self.assertEqual(len(svc.measured), 2); self.assertEqual(svc.active, {99001: 14})

    def test_source_cgroup_never_touched(self):
        self.record['payload']['cgroup_kernel_id'] = 99001
        svc = FakeService()
        ledger, res = self.mirror_then_cleanup(svc)
        self.assertEqual(res['reason'], 'current_cgroup_is_source_cgroup'); self.assertEqual(svc.active, {99001: 14})

    def test_foreign_cgroup_rows_left(self):
        self.g._read_cgroup_path = lambda: '/user.slice/user-1000.slice/session-2.scope'
        svc = FakeService()
        ledger, res = self.mirror_then_cleanup(svc)
        self.assertEqual(res['reason'], 'not_postboot_unit_cgroup_rows_left'); self.assertEqual(svc.active, {99001: 14})
        os.environ['ARDA_POSTBOOT_CLEANUP_ANY_CGROUP'] = '1'
        try:
            res = self.g._cleanup_current_cgroup_projection(svc, ledger)
        finally:
            del os.environ['ARDA_POSTBOOT_CLEANUP_ANY_CGROUP']
        self.assertTrue(res['ok']); self.assertEqual(svc.active, {})

    def test_nothing_mirrored(self):
        self.assertTrue(self.g._cleanup_current_cgroup_projection(FakeService(), {})['skipped'])

    def test_finally_wraps_mirror_in_main(self):
        tree = ast.parse((HERE / 'post_boot_valinor_gate.py').read_text())
        main = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'main')
        hits = []
        for node in ast.walk(main):
            if isinstance(node, ast.Try) and node.handlers and any(isinstance(c, ast.Call) and getattr(c.func, 'id', '') == '_mirror_active_generation_for_current_cgroup'
                                                  for s in node.body for c in ast.walk(s)):
                fin = [c for s in node.finalbody for c in ast.walk(s) if isinstance(c, ast.Call)]
                hits.append(any(getattr(c.func, 'id', '') == '_cleanup_current_cgroup_projection' for c in fin))
        self.assertEqual(hits, [True])

    def test_unpatched_release_leaks(self):
        rel = load_gate(HERE / 'release/post_boot_valinor_gate.py')
        rel._current_cgroup_kernel_id = lambda: 99001
        svc = FakeService()
        rel._mirror_active_generation_for_current_cgroup(svc, active_record=self.record, tool_paths=self.paths)
        self.assertFalse(hasattr(rel, '_cleanup_current_cgroup_projection'))
        self.assertEqual(svc.active, {99001: 14})       # the leak this fix closes


TPM2_NAMES = ('tpm2', 'tpm2_getcap', 'tpm2_pcrread', 'tpm2_createek', 'tpm2_createak', 'tpm2_create', 'tpm2_nvreadpublic',
              'tpm2_load', 'tpm2_readpublic', 'tpm2_quote', 'tpm2_pcrextend', 'tpm2_certifycreation')
# the live harmonized_toolchain_paths of the 16:57 SAST run (latest.json)
LIVE_TOOLS = ['/usr/bin/' + n for n in TPM2_NAMES] + ['/usr/bin/python3', '/usr/bin/env', '/bin/bash']


def kdev(st_dev):
    return ((os.major(st_dev) & 0xFFF) << 20) | (os.minor(st_dev) & 0xFFFFF)


class InodeKeyedService(FakeService):
    """measured_exec keyed like the src service: (cgroup, generation, os.stat(path).st_ino, kernel dev); os.stat follows
    symlinks, so every tpm2_* name is the /usr/bin/tpm2 row. Returns inode/dev like the real _stage_pinned_measured_exec."""

    def __init__(self, **kw):
        super().__init__(**kw)
        self.idents = {}

    def ident(self, path):
        if path in self.idents:
            return self.idents[path]
        st = os.stat(path)
        return (st.st_ino, kdev(st.st_dev))

    def _stage_pinned_measured_exec(self, *, cgroup_kernel_id, generation, path):
        if self.fail_stage_at is not None and len([c for c in self.calls if c[0] == 'stage']) == self.fail_stage_at:
            raise OSError(28, 'stage failed')
        ino, dev = self.ident(path)
        self.calls.append(('stage', path)); self.measured[(cgroup_kernel_id, generation, ino, dev)] = 1
        return {'path': path, 'inode': ino, 'dev': dev}

    def _delete_pinned_measured_exec(self, *, cgroup_kernel_id, generation, path):
        ino, dev = self.ident(path)
        self.calls.append(('del_measured', path))
        if self.measured.pop((cgroup_kernel_id, generation, ino, dev), None) is None:
            raise OSError(2, f'Failed to delete measured executable {path}')


@unittest.skipUnless(all(os.path.exists(p) for p in LIVE_TOOLS), 'live tool paths missing')
class SymlinkAliases(unittest.TestCase):
    """Regression for the 16:57 SAST run: 15 staged paths = 4 rows; v1 deleted 4 paths and reported 11 ENOENT
    (ok False), and 4 rows of that cgroup were stale afterwards."""

    @classmethod
    def setUpClass(cls):
        GateFix.setUpClass.__func__(cls)

    def setUp(self):
        GateFix.setUp(self)
        self.paths = list(LIVE_TOOLS)

    mirror_then_cleanup = GateFix.mirror_then_cleanup

    def test_live_tool_set_is_four_rows(self):
        self.assertEqual(len({(os.stat(p).st_ino, os.stat(p).st_dev) for p in LIVE_TOOLS}), 4)

    def test_v1_reported_enoent_for_aliases(self):
        v1 = HERE / 'post_boot_valinor_gate.py.bak-gatefix2-20261214'
        if not v1.exists():
            self.skipTest('v1 copy not kept')
        import shutil, tempfile
        tmp = HERE / '.gate_v1_test_copy.py'; shutil.copyfile(v1, tmp)   # same dir: the gate derives REPO_ROOT from __file__
        try:
            g1 = load_gate(tmp)
        finally:
            tmp.unlink()
        g1._current_cgroup_kernel_id = lambda: 99001
        g1._read_cgroup_path = lambda: '/system.slice/arda-valinor-postboot.service'
        svc = InodeKeyedService(); ledger = {}
        g1._mirror_active_generation_for_current_cgroup(svc, active_record=self.record, tool_paths=self.paths, ledger=ledger)
        res = g1._cleanup_current_cgroup_projection(svc, ledger)
        self.assertFalse(res['ok']); self.assertEqual(len(res['errors']), 11)      # the live symptom
        self.assertEqual(svc.measured, {})                                         # ... although no row was left

    def test_aliases_deleted_once_and_ok(self):
        svc = InodeKeyedService()
        ledger, res = self.mirror_then_cleanup(svc)
        self.assertEqual(len(ledger['staged_rows']), 15)
        self.assertTrue(res['ok'], res); self.assertEqual(res['errors'], [])
        self.assertEqual(svc.measured, {}); self.assertEqual(svc.active, {})
        self.assertEqual(len(res['measured_exec_deleted']), 4)
        self.assertEqual(len(res['measured_exec_aliases_skipped']), 11)
        self.assertEqual(len([c for c in svc.calls if c[0] == 'del_measured']), 4)

    def test_absent_row_is_not_an_error(self):
        svc = InodeKeyedService(); ledger = {}
        self.g._mirror_active_generation_for_current_cgroup(svc, active_record=self.record, tool_paths=self.paths, ledger=ledger)
        ino, dev = svc.ident('/usr/bin/env'); del svc.measured[(99001, 14, ino, dev)]    # vanished some other way
        res = self.g._cleanup_current_cgroup_projection(svc, ledger)
        self.assertTrue(res['ok'], res); self.assertEqual(res['measured_exec_absent'], ['/usr/bin/env'])
        self.assertEqual(svc.measured, {})

    def test_partial_mirror_with_aliases(self):
        svc = InodeKeyedService(fail_stage_at=5)       # fails inside the tpm2 aliases
        ledger, res = self.mirror_then_cleanup(svc)
        self.assertEqual(len(ledger['staged_rows']), 5)
        self.assertTrue(res['ok'], res); self.assertEqual(svc.measured, {})

    def test_real_delete_error_is_an_error(self):
        class Denied(InodeKeyedService):
            def _delete_pinned_measured_exec(self, **kw):
                raise OSError(1, 'Operation not permitted')
        svc = Denied(); ledger = {}
        self.g._mirror_active_generation_for_current_cgroup(svc, active_record=self.record, tool_paths=self.paths, ledger=ledger)
        res = self.g._cleanup_current_cgroup_projection(svc, ledger)
        self.assertFalse(res['ok']); self.assertEqual(len(res['errors']), 4)


if __name__ == '__main__':
    unittest.main()
