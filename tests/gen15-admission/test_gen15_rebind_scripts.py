#!/usr/bin/python3
"""Gen15 witness rebind chain, offline: g15-60 --dry-run on a throwaway LOCAL clone, g15-61, g15-62 --no-docker,
g15-64 --check, g15-65 --plan. Nothing is pushed, fetched, deployed or contacted; no secret is read.
Every PROVIDER-CHANGING command the scripts print must carry the [PROVIDER] mark.

Inputs (skip if absent): $G15_WITNESS_REPO (default ~/arda-gen14-work/arda-pq-witnesses, local r2 branch),
$G15_TEST_REQUEST (default ~/arda-gen15-prep/out/g15-request.REHEARSAL.json, from g15-40 --rehearsal),
$G15_TEST_POLICY (default: the epoch-2 policy ~/arda-gen15-prep/out/epoch2/enrollment.json from the 14 Dec renewal,
sha 607934f2..., expires 13 Jan 2027; falls back to the public epoch-1 policy if the epoch-2 file is absent).
CfDeployGuards needs no inputs: g15-65 v2 refuses spend-path enables in live mode before contacting anything."""
import json, os, re, shutil, subprocess, tempfile, time, unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ADM = HERE.parents[1] / 'gen15/admission'
HOME = Path.home()
REPO = Path(os.environ.get('G15_WITNESS_REPO', HOME / 'arda-gen14-work/arda-pq-witnesses'))
BASE = 'arda/gen14-quorum-rebind-20261207T011753-r2'
REQ = Path(os.environ.get('G15_TEST_REQUEST', HOME / 'arda-gen15-prep/out/g15-request.REHEARSAL.json'))
EPOCH2 = HOME / 'arda-gen15-prep/out/epoch2/enrollment.json'
POL = Path(os.environ.get('G15_TEST_POLICY', EPOCH2 if EPOCH2.exists() else HOME / 'arda-gen13-prep/out/rebind-20261207T011753/cf-live/policy.json'))
BUNDLE = Path(os.environ.get('G15_CF_BUNDLE', HOME / 'arda-cf-hss-v5.XXzqCEWF/arda-cf-hss-v5'))


def sh(argv, env=None, cwd=None, timeout=1200):
    p = subprocess.run([str(a) for a in argv], capture_output=True, text=True, env=env, cwd=cwd, timeout=timeout)
    return p.returncode, p.stdout + p.stderr


class RebindChain(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        missing = [str(p) for p in (REPO, REQ, POL) if not p.exists()]
        if missing:
            raise unittest.SkipTest('inputs missing: ' + ', '.join(missing))
        if sh(['git', '-C', REPO, 'rev-parse', '-q', '--verify', BASE + '^{commit}'])[0]:
            raise unittest.SkipTest(f'{BASE} not in {REPO}')
        if json.loads(POL.read_text()).get('expires_at', 0) <= time.time():
            raise unittest.SkipTest('test policy expired: set G15_TEST_POLICY to the epoch-2 policy')
        cls.t = Path(tempfile.mkdtemp(prefix='g15-rebind-test-'))
        rc, out = sh(['git', 'clone', '-q', '--no-hardlinks', '--no-checkout', '--single-branch', '--branch', BASE, REPO, cls.t / 'repo'])
        if rc:
            shutil.rmtree(cls.t, ignore_errors=True)
            raise AssertionError(out)
        cls.env = dict(os.environ, G15_WITNESS_REPO=str(cls.t / 'repo'), G15_OUT=str(cls.t / 'out'), G15_STAMP='20261214T000000',
                       G15_WORKTREE=str(cls.t / 'wt'), G15_BUILD_SRC=str(REPO / 'build'))
        cls.rc60, cls.out60 = sh(['bash', ADM / 'g15-60-rebind-witnesses.sh', REQ, POL, '--dry-run'], env=cls.env)
        cls.ro = cls.t / 'out/rebind-20261214T000000'

    @classmethod
    def tearDownClass(cls):
        if hasattr(cls, 't'):
            shutil.rmtree(cls.t, ignore_errors=True)

    def test_1_rebind_dry_run(self):
        self.assertEqual(self.rc60, 0, self.out60[-2000:])
        m = re.search(r'REBIND_OK request_sha256=(\w+) generation=15 .* sources=(\d+)', self.out60)
        self.assertTrue(m, self.out60[-1500:]); self.assertEqual(m.group(2), '27')
        self.assertRegex(self.out60, r'provider/proposal tests: OK')
        self.assertRegex(self.out60, r'github_review_config tests: OK')
        self.assertIn('DRY RUN: nothing pushed', self.out60)
        br = sh(['git', '-C', self.t / 'repo', 'branch', '--list', 'dryrun/gen15-rebind-*'])[1]
        self.assertIn('dryrun/gen15-rebind-20261214T000000', br)
        self.assertEqual(sh(['git', '-C', self.t / 'repo', 'remote'])[1].strip(), 'origin')   # nothing pushed: origin is the local repo
        src = json.loads((self.t / 'wt/REVIEWED_SOURCE_FILES.json').read_text())
        self.assertEqual(len(src['files']), 27)
        self.assertTrue(any(f['path'].endswith('arda_bpf_authority.py') for f in src['files']))
        for n in ('github.json', 'hf.json', 'policy.json'):
            self.assertTrue((self.ro / n).is_file(), n)

    def test_2_hf_space_and_check(self):
        self.assertEqual(self.rc60, 0)
        rc, out = sh(['bash', ADM / 'g15-61-prepare-hf-space.sh', self.t / 'wt', self.ro], env=self.env)
        self.assertEqual(rc, 0, out[-1500:]); self.assertIn('G15_HF_SPACE_READY', out)
        args = ['python3', '-B', ADM / 'g15-64-hf-deploy.py', self.ro, '--check']
        if json.loads(POL.read_text())['epoch'] < 2:
            args.append('--allow-epoch1')
        rc, out = sh(args, env=self.env)
        self.assertEqual(rc, 0, out[-1500:]); self.assertIn('G15_HF_DEPLOY_CHECK=PASS', out)
        plan = [l for l in out.splitlines() if l.strip().startswith(('backup', 'upload', 'set variable', 'factory'))]
        self.assertEqual(plan, [], 'every HF action must be printed with [PROVIDER]')
        self.assertGreaterEqual(out.count('[PROVIDER]'), 5)

    def test_3_cf_prepare_and_plan(self):
        self.assertEqual(self.rc60, 0)
        args = ['bash', ADM / 'g15-62-prepare-cf.sh', self.t / 'wt', self.ro, '--no-docker']
        rc, out = sh(args, env=self.env)
        if rc and 'expired' in out.lower():
            self.skipTest('CF review window/policy expired: ' + out[-300:])
        self.assertEqual(rc, 0, out[-1500:]); self.assertIn('generation=15', out)
        v = re.search(r'G15_CF_VARIABLES=(\S+)', out).group(1)
        if not BUNDLE.is_dir():
            self.skipTest(f'CF deploy bundle missing: {BUNDLE}')
        rc, out = sh(['bash', ADM / 'g15-65-cf-deploy.sh', v, '--plan'], env=dict(self.env, G15_CF_BUNDLE=str(BUNDLE)))
        self.assertEqual(rc, 0, out[-1500:])
        self.assertIn('G15_CF_DEPLOY_PLAN (nothing contacted)', out)
        self.assertIn('CF_GEN15_APPLIED 4 files (deploy bundle)', out)
        for line in out.splitlines():
            if 'wrangler' in line or 'curl ' in line:
                self.assertTrue(line.strip().startswith('[PROVIDER]'), line)
        self.assertNotIn('--var', out, 'g15-65 v2 uses secret bulk, never --var')
        self.assertIn('secret bulk <variables.json>', out)
        self.assertNotRegex(out, r'ARDA_CF_\w+[:=][{"]', 'values must not be printed, only sizes')
        self.assertIn('G15_CF_SPEND_PATH_ENABLE: ARDA_CF_RELEASE_ENABLED', out)   # the review config sets it to true

    def test_4_live_mode_refuses_without_approval(self):
        rc, out = sh(['bash', ADM / 'g15-65-cf-deploy.sh', '/nonexistent.json'], env=self.env)
        self.assertNotEqual(rc, 0)
        rc, out = sh(['bash', ADM / 'g15-60-rebind-witnesses.sh', REQ, POL], env=dict(self.env, G15_STAMP='20261214T000001',
                                                                                         G15_WORKTREE=str(self.t / 'wt2')))
        self.assertNotEqual(rc, 0); self.assertIn('REHEARSAL request: use --dry-run', out)


class CfDeployGuards(unittest.TestCase):
    """g15-65 v2, offline: live mode refuses spend-path enables before touching the bundle or the network."""
    def setUp(self):
        self.t = Path(tempfile.mkdtemp(prefix='g15-cf-guard-'))
        self.env = dict(os.environ, G15_CF_BUNDLE='/nonexistent-bundle', G15_OUT=str(self.t / 'out'), PATH='/usr/bin:/bin')
    def tearDown(self):
        shutil.rmtree(self.t, ignore_errors=True)
    def run65(self, values, mode='--provider-change-approved', **extra):
        f = self.t / 'v.json'; f.write_text(json.dumps(values))
        return sh(['bash', ADM / 'g15-65-cf-deploy.sh', f, mode], env=dict(self.env, **extra))
    def test_no_var_flag_in_script(self):
        self.assertNotIn('--var', (ADM / 'g15-65-cf-deploy.sh').read_text())
    def test_release_enable_refused(self):
        rc, out = self.run65({'ARDA_CF_RELEASE_ENABLED': 'true'})
        self.assertEqual(rc, 3, out); self.assertIn('REFUSED: spend-path enable', out)
        self.assertFalse((self.t / 'out').exists(), 'nothing may be built or contacted before the refusal')
    def test_renewal_enable_refused(self):
        rc, out = self.run65({'ARDA_CF_ALLOW_EXISTING_KEY_RENEWAL': 'ab' * 32})
        self.assertEqual(rc, 3, out); self.assertIn('ARDA_CF_ALLOW_EXISTING_KEY_RENEWAL', out)
    def test_release_disabled_is_not_a_spend_path(self):
        rc, out = self.run65({'ARDA_CF_RELEASE_ENABLED': 'false'}, mode='--plan')
        self.assertNotIn('G15_CF_SPEND_PATH_ENABLE', out)
        self.assertIn('/nonexistent-bundle', out)   # it got past the guards and failed only on the fake bundle
    def test_non_allow_listed_and_bad_values_refused(self):
        for v in ({'ARDA_CF_SETUP_CLIENT_TOKEN': 'x'}, {'ARDA_CF_RELEASE_ENABLED': 'yes'},
                  {'ARDA_CF_CONFIG_JSON': '{}', 'ARDA_CF_CONFIG_SHA256': '00' * 32}, {'ARDA_CF_CONFIG_JSON': '{}'}):
            rc, out = self.run65(v, mode='--plan')
            self.assertNotEqual(rc, 0, v); self.assertNotIn('G15_CF_DEPLOY_PLAN', out)


if __name__ == '__main__':
    unittest.main()
