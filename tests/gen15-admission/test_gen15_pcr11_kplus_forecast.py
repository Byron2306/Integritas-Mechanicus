"""K+ forecast proof (gen15/PCR11-REBASELINE-DESIGN.md section 2, corrected). Offline: no TPM, no network.
Needs the witness r13-source (G15_WITNESS). G15_KPLUS_OUT=<g15-04 out dir> enables the out-dir check."""
import hashlib, json, os, sys, unittest
from pathlib import Path
W = Path(os.environ.get('G15_WITNESS', Path.home() / 'arda-gen15-work/arda-pq-witnesses'))
sys.path.insert(0, str(W / 'r13-source'))
import r13_v2 as r
from cryptography.hazmat.primitives import serialization
PG = 'ARDA-POLICY-V1@1.1.0'
GEN14_ROW = 'sha256:3ba2eecd3366386772ce8ce80370cbde0c781f3bb7703a9b4dfe346630300002'
MD15 = 'sha256:9db1fea539da9c98ff9143bb7bcd1a974427000f8f5fea194aa0e9ee53efb8d1'
PRIOR = 'bc68683964460d2d61bfd335513d8c65a58e1ab89aeb067cd1b01575c078d914'
DOUBLE = '57c99f0ad8d685792c0b055c8d1b1e54cfba52b035c8fca36fcb4c09f7e8d2d4'
FRESH15 = 'dce0368a731a95b811bca89db48318a0557098cd756f31068dd77d54f908a7f3'
OLD_SET = {'0': 'a1686da80a7d5df0d21fc98f7133241ed6b1c37ecd870bc901f0e3a91783effd',
           '1': '218d0a95a020670107b4d49bd2605e572c246b328d10e7747e3d08649f5a2c18',
           '4': '57e9c414dd1ee70e21adbbd6825c3c79a0ffc5db899dcfee36e7c95b76cedf98',
           '7': 'c7ef23e209ab01a137b44fef055cb3f4fc5bb7e1773d5351f6e2f81b23536e76',
           '8': '6290ed3745c6e19d6ec7f45e6e2f0194f0d0d3d7149369a76538ca6043a901b9',
           '9': 'd222c07a1fea05d7c542ae16357072abc6b6a29a38787b9a3b1bcc8d20a28438', '11': PRIOR}
OLD_POLICY = 'a032e84c59dc06079531240121fd72a77ebf6fdbdffea3c86837b40dfb6cb82a'
NEW_POLICY = '073b99a8c8752bafb09985303efa87c4142a4df3124b77525334ce5f3d19f390'
NEW_FILE = '420aa9d1716078125103f50834bd35bc36603a1e59168fb4f020c4b98501ef5c'

def ext(c, md, pg):
    c = bytes.fromhex(c)
    for d in (bytes.fromhex(md.removeprefix('sha256:')), hashlib.sha256(pg.encode()).digest()):
        c = hashlib.sha256(c + d).digest()
    return c.hex()

class Forecast(unittest.TestCase):
    ak = serialization.load_pem_public_key((W / 'providers/public-r13/ak-public.pem').read_bytes())
    def test_prior_is_fresh_gen14_chain(self): self.assertEqual(ext('00' * 32, GEN14_ROW, PG), PRIOR)
    def test_same_boot_double_extend_is_live_value(self): self.assertEqual(ext(PRIOR, MD15, PG), DOUBLE)
    def test_next_boot_is_fresh_gen15_chain(self): self.assertEqual(ext('00' * 32, MD15, PG), FRESH15)
    def test_double_extend_is_not_reproducible_by_a_boot(self):
        self.assertNotEqual(DOUBLE, FRESH15); self.assertNotEqual(DOUBLE, PRIOR)
    def test_another_activation_moves_it_again(self):
        self.assertNotEqual(ext('00' * 32, 'sha256:' + '11' * 32, PG), FRESH15)
        self.assertNotEqual(ext(FRESH15, MD15, PG), FRESH15)  # a re-extend after the reboot would also break it
    def test_policies_with_real_ak(self):
        self.assertEqual(r.NodePolicy(self.ak, OLD_SET).sha256, OLD_POLICY)
        new = dict(OLD_SET, **{'11': FRESH15})
        self.assertEqual(r.NodePolicy(self.ak, new).sha256, NEW_POLICY)
        self.assertEqual(hashlib.sha256((json.dumps(new, indent=2, sort_keys=True) + '\n').encode()).hexdigest(), NEW_FILE)
        self.assertNotEqual(r.NodePolicy(self.ak, dict(OLD_SET, **{'11': DOUBLE})).sha256, NEW_POLICY)
    @unittest.skipUnless(os.environ.get('G15_KPLUS_OUT'), 'G15_KPLUS_OUT not set')
    def test_out_dir_matches(self):
        o = Path(os.environ['G15_KPLUS_OUT']); s = json.loads((o / 'summary.json').read_text())
        self.assertEqual((s['pcr11_live_same_boot_double_extend'], s['pcr11_forecast_next_boot'], s['r13_policy_new'],
                          s['approved_pcrs_file_new']), (DOUBLE, FRESH15, NEW_POLICY, NEW_FILE))
        for n, h in s['files'].items(): self.assertEqual(hashlib.sha256((o / n).read_bytes()).hexdigest(), h, n)
        t = json.loads((o / 'r12c-boot-template.json').read_text()); self.assertEqual(t['r13_policy_sha256'], NEW_POLICY)
        e = json.loads((o / 'r13-enrollment.json').read_text()); self.assertEqual(e['pcrs'], dict(OLD_SET, **{'11': FRESH15}))

if __name__ == '__main__': unittest.main(verbosity=1)
