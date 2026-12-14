#!/usr/bin/env python3
"""Unit tests for the gen15 admission tooling (no root, no network, no spend). Fast checks by default;
G15_FULL_SELFTEST=1 also runs 'gen15_admission.py selftest' (about 10 min, 11 steps).

  python3 -m unittest discover -s tests/gen15-admission -v"""
import json, os, shutil, subprocess, sys, tempfile, unittest
from pathlib import Path
REPO = Path(__file__).resolve().parents[2]
ADM = REPO / 'gen15/admission'
sys.path.insert(0, str(ADM))
import gen15_common as c  # noqa: E402


def py(*args, **kw):
    return subprocess.run([sys.executable, *map(str, args)], capture_output=True, text=True, timeout=kw.pop('timeout', 600), **kw)


class Gen15Admission(unittest.TestCase):
    def test_artifact_pins(self):
        rows = c.verify_artifacts()
        self.assertTrue(all(r['ok'] for r in rows.values()), {k: r for k, r in rows.items() if not r['ok']})

    def test_generation_constants(self):
        self.assertEqual((c.GEN['target'], c.GEN['prior'], c.GEN['entries']), (15, 12, 137))

    def test_draft_is_gen12_to_gen15_and_unsealed(self):
        d = json.loads((ADM / 'gen15-request.DRAFT.json').read_bytes())
        self.assertEqual(d['status'], 'DRAFT_UNSEALED_NOT_FOR_WITNESSES')
        self.assertEqual((d['generation'], d['activation_plan']['prior_generation']), (15, 12))
        self.assertIs(d['production_authorized'], False)
        self.assertEqual(d['interlock'], 'KEEP_CLOSED')
        self.assertEqual(d['gen15']['cf_hss_leaves']['renewal'], 7)
        self.assertEqual(d['gen15']['cf_hss_leaves']['admission_vote'], 8)
        self.assertEqual(d['staged_artifact_count'], 574)
        self.assertNotIn('GEN15_QUALIFICATION_RUN_PASS_REQUIRED', d['blockers'])
        self.assertIn('BYRON_EXPLICIT_GO_REQUIRED', d['blockers'])

    def test_witness_transform_check_on_fresh_copy(self):
        with tempfile.TemporaryDirectory(prefix='g15-ut-') as td:
            dst = Path(td) / 'w'
            shutil.copytree(c.WITNESS_SRC, dst, symlinks=True, ignore=shutil.ignore_patterns('.git', '__pycache__', '*.pyc'))
            r = py(ADM / 'witness-gen15/make_witness_gen15.py', dst, '--check')
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn('CHECK_OK', r.stdout)

    def test_rehearsal_request_and_disposable_permit(self):
        with tempfile.TemporaryDirectory(prefix='g15-ut-') as td:
            proposal, admission, code = c.gen15_code(td)
            import time
            now = int(time.time())
            staged = c.rehearsal_manifest(now)
            raw, b = c.build_request(proposal, c.DRAFT.read_bytes(), staged, boot=c.boot_id(),
                                     scope=staged['cgroup_kernel_id'], now=now)
            self.assertEqual(b['generation'], 15)
            req = json.loads(raw)
            self.assertEqual(req['activation_plan']['prior_generation'], 12)
            self.assertEqual(len(req['deployment']['artifacts']), 574)
            gp = code / 'arda_quorum/generation.py'
            gp.write_text(gp.read_text().replace('"PENDING_SEALED_GEN15_REQUEST_SHA256"', '"' + c.sha(raw) + '"'))
            ctx = json.loads((c.APPROVAL_G14 / 'approved-context.json').read_bytes())
            res = c.rehearse_permit(admission, c.permit_tool(code), raw, enrollment_sha256=ctx['enrollment_sha256'])
            self.assertEqual(len(res['checks']), 8, res['checks'])

    def test_unsealed_pin_fails_closed(self):
        with tempfile.TemporaryDirectory(prefix='g15-ut-') as td:
            proposal, _, _ = c.gen15_code(td)
            with self.assertRaises(Exception):
                proposal.validate_request(c.DRAFT.read_bytes(), proposal.REVIEWED_REQUEST_SHA256)

    def test_collector_current(self):
        r = py(ADM / 'make_g15_collect.py', '--check')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_cf_patch_check(self):
        base = Path('/tmp/g15cf/base')
        if not base.is_dir():
            self.skipTest('no CF base tree at /tmp/g15cf/base (git archive of cf-review 98ded8f + deployed build/)')
        with tempfile.TemporaryDirectory(prefix='g15-ut-') as td:
            dst = Path(td) / 'cf'; shutil.copytree(base, dst, ignore=shutil.ignore_patterns('node_modules'))
            r = py(REPO / 'gen15/witness-renewal/make_cf_gen15.py', dst, '--check')
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    @unittest.skipUnless(os.environ.get('G15_FULL_SELFTEST') == '1', 'set G15_FULL_SELFTEST=1 for the full 11-step selftest')
    def test_full_selftest(self):
        r = py(ADM / 'gen15_admission.py', 'selftest', timeout=1500)
        self.assertIn('GEN15_ADMISSION_SELFTEST=PASS', r.stdout, r.stdout[-3000:] + r.stderr[-2000:])


if __name__ == '__main__':
    unittest.main()
