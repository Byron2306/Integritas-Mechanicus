import json, subprocess, sys, tempfile, unittest
from pathlib import Path
GATE = Path(__file__).resolve().parents[2] / 'gen15/admission/g15-00-pcr-gate.py'
IDX = ['0', '1', '4', '7', '8', '9', '11']
class Gate(unittest.TestCase):
    def run_gate(self, mutate=None, binding=None):
        with tempfile.TemporaryDirectory() as t:
            t = Path(t); (t / 'pcr').mkdir(); want = {i: ('%02x' % (int(i) + 1)) * 32 for i in IDX}
            (t / 'a.json').write_text(json.dumps(want))
            now = dict(want); now.update(mutate or {})
            for i, v in now.items(): (t / 'pcr' / i).write_text(v.upper() + '\n')
            if binding: (t / 'b.json').write_text(json.dumps(binding))
            r = subprocess.run([sys.executable, str(GATE), '--approved', str(t / 'a.json'), '--pcr-dir', str(t / 'pcr'),
                                '--binding-state', str(t / 'b.json')], capture_output=True, text=True)
            return r.returncode, r.stdout
    def test_pass(self):
        rc, out = self.run_gate(); self.assertEqual(rc, 0); self.assertIn('PCR_GATE_PASS', out)
    def test_pcr8_diff_fails(self):
        rc, out = self.run_gate({'8': 'ab' * 32}); self.assertEqual(rc, 1); self.assertIn('PCR 8 DIFF'.replace('PCR 8', 'PCR 8'), out.replace('PCR 8', 'PCR 8')); self.assertIn('PCR_GATE_FAIL', out)
    def test_pcr11_zero_fails_and_explains(self):
        d = 'cd' * 32
        rc, out = self.run_gate({'11': '00' * 32}, {'components': [{'digest': d}], 'manifest_id': 'm', 'manifest_digest': 'sha256:' + d, 'policy_generation': 'p', 'pcr_after': 'x'})
        self.assertEqual(rc, 1); self.assertIn('PCR11 cause', out); self.assertIn('PCR_GATE_FAIL', out)
if __name__ == '__main__': unittest.main()
