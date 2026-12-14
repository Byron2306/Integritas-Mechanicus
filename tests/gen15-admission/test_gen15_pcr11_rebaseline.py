"""Offline proof for the D1(a) PCR 11 re-baseline (gen15/PCR11-REBASELINE-DESIGN.md).
Needs the witness tree's r13-source (G15_WITNESS, default ~/arda-gen15-work/arda-pq-witnesses). No TPM, no network."""
import hashlib, json, os, sys, unittest
from pathlib import Path
W = Path(os.environ.get('G15_WITNESS', Path.home() / 'arda-gen15-work/arda-pq-witnesses'))
sys.path.insert(0, str(W / 'r13-source'))
import r13_v2 as r
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

IDX = [0, 1, 4, 7, 8, 9, 11]
# PCR values read on boot d0f52269 (14 Dec 2026 19:44 SAST, GRUB "Valinor TPM log-budget test"); PCRs are public.
CURRENT_BOOT = {'0': 'a1686da80a7d5df0d21fc98f7133241ed6b1c37ecd870bc901f0e3a91783effd',
                '1': '218d0a95a020670107b4d49bd2605e572c246b328d10e7747e3d08649f5a2c18',
                '4': '57e9c414dd1ee70e21adbbd6825c3c79a0ffc5db899dcfee36e7c95b76cedf98',
                '7': 'c7ef23e209ab01a137b44fef055cb3f4fc5bb7e1773d5351f6e2f81b23536e76',
                '8': '6290ed3745c6e19d6ec7f45e6e2f0194f0d0d3d7149369a76538ca6043a901b9',
                '9': 'd222c07a1fea05d7c542ae16357072abc6b6a29a38787b9a3b1bcc8d20a28438',
                '11': 'bc68683964460d2d61bfd335513d8c65a58e1ab89aeb067cd1b01575c078d914'}
OLD_PCR11 = 'b51e5ade4986f5d9e6a982a586ca01c08500b4695950e08dcded02a37e4ace7b'
OLD_POLICY = 'b3e9b811e00eea0e27e20ae30ba555aee78fc1d3fae64fbad3a25ea129825f5e'
NEW_POLICY = 'a032e84c59dc06079531240121fd72a77ebf6fdbdffea3c86837b40dfb6cb82a'
NEW_FILE_SHA = '143d881812812b15c3ad39d0c067c2eeebcf6a7f65961cdf307407ca96b040b8'
GEN14_ROW = 'sha256:3ba2eecd3366386772ce8ce80370cbde0c781f3bb7703a9b4dfe346630300002'  # measured-0d7eb35c
POLICY_GENERATION = 'ARDA-POLICY-V1@1.1.0'


def chain(md, pg):
    c = bytes(32)
    for d in (bytes.fromhex(md.removeprefix('sha256:')), hashlib.sha256(pg.encode()).digest()):
        c = hashlib.sha256(c + d).digest()
    return c.hex()


def quote(key, pcrs, nonce):
    """Raw TPMS_ATTEST + TPMT_SIGNATURE in the layout r13_v2.verify_quote and verifier.mjs parse."""
    sel = bytearray.fromhex('00000001000b03000000')
    for n in IDX: sel[7 + (n >> 3)] |= 1 << (n % 8)
    digest = hashlib.sha256(b''.join(bytes.fromhex(pcrs[str(n)]) for n in IDX)).digest()
    msg = bytes.fromhex('ff5443478018') + b'\0\0' + b'\0\x20' + nonce + bytes(25) + bytes(sel) + b'\0\x20' + digest
    sig = key.sign(msg, padding.PKCS1v15(), hashes.SHA256())
    return msg, bytes.fromhex('0014000b') + len(sig).to_bytes(2, 'big') + sig


class PCR11Rebaseline(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        pub = W / 'providers/public-r13'
        cls.ak = serialization.load_pem_public_key((pub / 'ak-public.pem').read_bytes())
        cls.old = json.loads((pub / 'approved-pcrs.json').read_text())
        cls.new = dict(cls.old, **{'11': chain(GEN14_ROW, POLICY_GENERATION)})
        cls.disposable = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def test_pcr11_is_the_gen14_row_chain(self):
        self.assertEqual(chain(GEN14_ROW, POLICY_GENERATION), CURRENT_BOOT['11'])
        self.assertEqual(self.old['11'], OLD_PCR11)

    def test_policy_hashes_with_the_real_ak(self):
        self.assertEqual(r.NodePolicy(self.ak, self.old).sha256, OLD_POLICY)
        self.assertEqual(r.NodePolicy(self.ak, self.new).sha256, NEW_POLICY)
        self.assertEqual(hashlib.sha256((json.dumps(self.new, indent=2, sort_keys=True) + '\n').encode()).hexdigest(), NEW_FILE_SHA)

    def test_new_set_equals_current_boot_on_all_seven(self):
        self.assertEqual(sorted(self.new, key=int), [str(n) for n in IDX])
        self.assertEqual({k: self.new[k] for k in CURRENT_BOOT}, CURRENT_BOOT)
        self.assertEqual([k for k in CURRENT_BOOT if self.old[k] != CURRENT_BOOT[k]], ['11'])

    def test_quote_of_current_boot_passes_new_policy(self):
        nonce = os.urandom(32); p = r.NodePolicy(self.disposable.public_key(), self.new)
        r.verify_quote(*quote(self.disposable, CURRENT_BOOT, nonce), r.normalized_pcrs(CURRENT_BOOT), nonce, p)

    def test_quote_of_current_boot_refused_by_old_policy(self):
        nonce = os.urandom(32); p = r.NodePolicy(self.disposable.public_key(), self.old)
        with self.assertRaises(r.Refusal) as e:
            r.verify_quote(*quote(self.disposable, CURRENT_BOOT, nonce), r.normalized_pcrs(CURRENT_BOOT), nonce, p)
        self.assertEqual(str(e.exception), 'PCR_POLICY_MISMATCH')

    def test_old_pcr11_quote_refused_by_new_policy(self):
        old_boot = dict(CURRENT_BOOT, **{'11': OLD_PCR11}); nonce = os.urandom(32)
        p = r.NodePolicy(self.disposable.public_key(), self.new)
        with self.assertRaises(r.Refusal) as e:
            r.verify_quote(*quote(self.disposable, old_boot, nonce), r.normalized_pcrs(old_boot), nonce, p)
        self.assertEqual(str(e.exception), 'PCR_POLICY_MISMATCH')

    def test_each_single_pcr_change_is_refused(self):
        p = r.NodePolicy(self.disposable.public_key(), self.new)
        for n in IDX:
            bent = dict(CURRENT_BOOT, **{str(n): 'ff' * 32}); nonce = os.urandom(32)
            with self.assertRaises(r.Refusal, msg=f'PCR {n}'):
                r.verify_quote(*quote(self.disposable, bent, nonce), r.normalized_pcrs(bent), nonce, p)

    def test_after_gen15_pcr11_moves(self):
        # Any other active row gives another PCR 11, so the bc686839 baseline does not survive a reboot after X.
        other = chain('sha256:' + '11' * 32, POLICY_GENERATION)
        self.assertNotEqual(other, CURRENT_BOOT['11'])
        self.assertNotEqual(r.NodePolicy(self.ak, dict(self.new, **{'11': other})).sha256, NEW_POLICY)

    def test_built_out_dir_matches(self):
        outs = [Path(os.environ.get('G15_REBASELINE_OUT', Path.home() / 'arda-gen15-prep/out/pcr11-rebaseline-20261214-v3')) / 'summary.json']
        outs = [q for q in outs if q.exists()]
        if not outs: self.skipTest('g15-02 not run')
        s = json.loads(outs[-1].read_text())
        self.assertEqual((s['r13_policy_new'], s['approved_pcrs_file_new'], s['pcr11_new']), (NEW_POLICY, NEW_FILE_SHA, CURRENT_BOOT['11']))


if __name__ == '__main__':
    unittest.main()
