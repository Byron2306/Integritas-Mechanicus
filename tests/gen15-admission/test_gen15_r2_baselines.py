"""Offline tests for g15-03-r2-install-pcr-baselines.py using a fake tree (dry run and refusals; --apply needs root)."""
import hashlib, json, os, subprocess, sys, tempfile, unittest
from pathlib import Path
S = Path(__file__).resolve().parents[2] / 'gen15/admission/g15-03-r2-install-pcr-baselines.py'
OLD = {'0': 'a1' * 32, '1': '21' * 32, '4': '57' * 32, '7': 'c7' * 32, '8': '62' * 32, '9': 'd2' * 32,
       '11': 'b51e5ade4986f5d9e6a982a586ca01c08500b4695950e08dcded02a37e4ace7b'}
NEW = dict(OLD, **{'11': 'bc68683964460d2d61bfd335513d8c65a58e1ab89aeb067cd1b01575c078d914'})
fmt = lambda d: (json.dumps(d, indent=2, sort_keys=True) + '\n').encode()
sha = lambda b: hashlib.sha256(b).hexdigest()


class R2(unittest.TestCase):
    def setUp(self):
        self.t = Path(tempfile.mkdtemp()); t = self.t
        (t / 'approved-old.json').write_bytes(fmt(OLD)); (t / 'new.json').write_bytes(fmt(NEW))
        (t / 'profile.json').write_text(json.dumps({'r13': {'approved_pcrs': str(t / 'approved-old.json')}, 'deployment_envelope': '/x/env.json'}))
        (t / 'history').mkdir()
        (t / 'baseline.json').write_text(json.dumps({'pcrs': {k: OLD[k] for k in '0 1 7 11'.split()}, 'approved_boot': {'generation': 11, 'manifest_id': 'm11'}, 'baseline_name': 'x'}))
        (t / 'binding.json').write_text(json.dumps({'bound': True, 'generation': 14, 'manifest_id': 'measured-0d7eb35c', 'policy_generation': 'ARDA-POLICY-V1@1.1.0'}))

    def run_(self, *extra):
        t = self.t
        args = [sys.executable, str(S), '--profile', t / 'profile.json', '--new-approved', t / 'new.json', '--new-sha', sha(fmt(NEW)),
                '--old-sha', sha(fmt(OLD)), '--baseline', t / 'baseline.json', '--binding', t / 'binding.json', '--stamp', 'T1', *extra]
        return subprocess.run([str(x) for x in args], capture_output=True, text=True)

    def test_dry_run_writes_nothing(self):
        r = self.run_(); self.assertEqual(r.returncode, 0, r.stdout + r.stderr); self.assertIn('DRY RUN', r.stdout)
        self.assertEqual(json.loads((self.t / 'approved-old.json').read_text())['11'], OLD['11'])
        self.assertIn("['11']", r.stdout); self.assertEqual(list((self.t / 'history').iterdir()), [])

    def test_apply_needs_root(self):
        if os.geteuid() != 0: self.assertNotEqual(self.run_('--apply').returncode, 0)

    def test_wrong_new_sha_refused(self):
        (self.t / 'new.json').write_bytes(fmt(dict(NEW, **{'0': 'ee' * 32})))
        r = self.run_(); self.assertNotEqual(r.returncode, 0); self.assertIn('does not hash', r.stdout + r.stderr)

    def test_baseline_with_other_pcr_refused(self):
        b = json.loads((self.t / 'baseline.json').read_text()); b['pcrs']['7'] = 'ff' * 32; (self.t / 'baseline.json').write_text(json.dumps(b))
        r = self.run_(); self.assertNotEqual(r.returncode, 0); self.assertIn('0,1,7', r.stdout + r.stderr)


if __name__ == '__main__':
    unittest.main()
