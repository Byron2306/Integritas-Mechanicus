#!/usr/bin/python3
"""Offline tests for the gen15 Sophia FOEDUS projector. No BPF, no /sys/fs/bpf, no root, no network.
Model tests compile the REAL gen15 BPF source on the host (tests/gen15-model shim) and replay the projector's exact rows."""
import contextlib, datetime as dt, io, json, os, shutil, struct, subprocess, sys, tempfile, unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE))
import sophia_foedus as S          # noqa: E402
import foedus_rows as R            # noqa: E402
from foedus_projection import compile_projection, FOEDUS_SHA256   # noqa: E402
from foedus_sign import sign_payload                              # noqa: E402

QKEY = REPO / 'tests/FOEDUS-PROJECTION-R1/P1.2/QUALIFICATION-ONLY-ed25519.key'
NOW = dt.datetime(2026, 12, 14, 15, 0, tzinfo=dt.timezone.utc)
BOOT = 5_000_000_000
INO, DEV = 4242, 0x10300005
DIG = bytes(range(0xA0, 0xC0))


def decision(cg, gen, **kw):
    d = {'decision_id': f'sophia-{cg}-{gen}', 'principal_id': 1, 'cgroup_id': cg, 'generation': gen,
         'covenant_sha256': FOEDUS_SHA256, 'policy_sha256': 'ab' * 32, 'principal_exec_sha256': 'cd' * 32,
         'decision_nonce': f'nonce-{cg}-{gen}-{kw.pop("nonce", "1")}', 'issued_at': '2026-12-14T14:59:00Z',
         'expires_at': '2026-12-14T15:29:00Z', 'allow_effects': ['READ_PUBLIC', 'EXEC_TOOL'], 'deny_effects': [],
         'article_allow': [1, 2], 'article_deny': [], 'mandos_valid': True, 'authority_valid': True}
    d.update(kw)
    return d


class Base(unittest.TestCase):
    def setUp(self):
        self.t = Path(tempfile.mkdtemp(prefix='sophia-test-'))
        self.addCleanup(shutil.rmtree, self.t, True)
        self.root = self.t / 'cgroup'
        self.leaf = self.root / 'arda.slice/arda-sophia.slice/arda-sophia.service'
        self.leaf.mkdir(parents=True)
        (self.root / 'system.slice/arda-ring0.service').mkdir(parents=True)
        self.cg = os.stat(self.leaf).st_ino
        self.state = self.t / 'state'          # the "real" state dir: a dry run must never create it
        self.prod = self.t / 'prod.key'; self.prod_pub = self.t / 'prod.pub.pem'
        subprocess.run(['openssl', 'genpkey', '-algorithm', 'Ed25519', '-out', str(self.prod)], check=True, capture_output=True)
        subprocess.run(['openssl', 'pkey', '-in', str(self.prod), '-pubout', '-out', str(self.prod_pub)], check=True, capture_output=True)

    def manifest(self, gen, **kw):
        f = {'path': '/opt/arda-sophia/bin/sophia', 'inode': INO, 'dev': DEV, 'verity_alg': 1, 'verity_digest': DIG.hex()}
        f.update(kw)
        p = self.t / f'manifest-{gen}-{len(list(self.t.iterdir()))}.json'
        p.write_text(json.dumps({'schema': S.MANIFEST_SCHEMA, 'generation': gen, 'files': [f]}))
        return p

    def envelope(self, cg, gen, key=None, **kw):
        env = sign_payload(compile_projection(decision(cg, gen, **kw)), key or self.prod)
        p = self.t / f'env-{cg}-{gen}-{len(list(self.t.iterdir()))}.json'
        p.write_text(json.dumps(env)); return p

    def run_cli(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            res = S.main([str(a) for a in argv])
        return res, out.getvalue()

    def admit(self, gen=14, env=None, man=None, extra=(), pub=None):
        rows = self.t / f'rows-{gen}.json'; rec = self.t / f'receipt-{gen}.json'
        res, out = self.run_cli('admit', '--dry-run', '--state-dir', self.state, '--cgroup-root', self.root,
                                '--cgroup-path', self.leaf, '--generation', gen, '--envelope', env or self.envelope(self.cg, gen),
                                '--authority-pub', pub or self.prod_pub, '--exec-manifest', man or self.manifest(gen),
                                '--offline-manifest', '--now', NOW.isoformat(), '--boottime-ns', BOOT,
                                '--rows-out', rows, '--receipt-out', rec, *extra)
        return res, out, json.loads(rows.read_text()), rec

    def refused(self, why, fn, *a, **kw):
        with self.assertRaises((SystemExit, ValueError)) as c:
            fn(*a, **kw)
        self.assertIn(why, str(c.exception))


class DryRun(Base):
    def test_exact_writes_in_order(self):
        res, out, rows, _ = self.admit()
        # projection is verified+written BEFORE enrolment and active_generation (active_generation is written LAST,
        # because it arms ARDA scoped enforcement on the cgroup; map ops use bpf(2), never execve)
        self.assertEqual([r['map'] for r in rows], ['measured_exec', 'verity_identity', 'foedus_projection', 'foedus_enrolment', 'active_generation'])
        m = rows[0]['key_hex']
        self.assertEqual(bytes.fromhex(m), struct.pack('<QQQI4x', self.cg, 14, INO, DEV))
        self.assertEqual(bytes.fromhex(rows[1]['key_hex']), struct.pack('<QQHH64s4x', self.cg, 14, 1, 32, DIG))
        self.assertEqual(rows[4]['value_hex'], struct.pack('<Q', 14).hex())
        self.assertEqual(rows[3]['value_hex'], struct.pack('<II', 1, 1).hex())
        self.assertEqual(len(bytes.fromhex(rows[2]['value_hex'])), 248)
        lines = [l for l in out.splitlines() if l.strip().startswith('/usr/sbin/bpftool map update pinned /sys/fs/bpf/arda/')]
        self.assertEqual(len(lines), 5)
        for line, r in zip(lines, rows):
            self.assertIn(f'/sys/fs/bpf/arda/{R.MAPS[r["map"]][0]} key hex ' + ' '.join(bytes.fromhex(r['key_hex']).hex(' ').split()), line)
            self.assertIn('value hex ' + bytes.fromhex(r['value_hex']).hex(' ') + ' any', line)
        self.assertIn('ADMIT_OK', out)
        self.assertFalse(self.state.exists(), 'dry-run must not create or consume the real state dir')

    def test_retire_reverse_order(self):
        _, _, rows, rec = self.admit()
        res, out = self.run_cli('retire', '--dry-run', '--state-dir', self.state, '--receipt', rec)
        dels = [l.split('/sys/fs/bpf/arda/')[1].split()[0] for l in out.splitlines() if 'map delete pinned' in l]
        self.assertEqual(dels, ['foedus_enrolment_map', 'foedus_projection_map', 'active_generation_map', 'verity_identity_map', 'measured_exec_map'])
        self.assertIn('RETIRE_OK', out)

    def test_retire_leaves_foreign_generation(self):
        _, _, rows, rec = self.admit()
        seed = [dict(r) for r in rows]
        for r in seed:
            if r['map'] == 'active_generation':
                r['value_hex'] = struct.pack('<Q', 15).hex()
        sp = self.t / 'seed.json'; sp.write_text(json.dumps(seed))
        res, out = self.run_cli('retire', '--dry-run', '--state-dir', self.state, '--receipt', rec, '--assume-rows', sp)
        self.assertIn('active_generation:LEFT', out)

    def test_receipt_tamper_refused(self):
        _, _, _, rec = self.admit()
        r = json.loads(rec.read_text()); r['cgroup_id'] = 3260; rec.write_text(json.dumps(r))
        self.refused('receipt_sha256_mismatch', self.run_cli, 'retire', '--dry-run', '--state-dir', self.state, '--receipt', rec)

    def test_flip_projects_next_generation_before_flip(self):
        _, _, rows14, rec = self.admit(14)
        res, out = self.run_cli('flip', '--dry-run', '--state-dir', self.state, '--cgroup-root', self.root, '--cgroup-path', self.leaf,
                                '--receipt', rec, '--generation', 15, '--envelope', self.envelope(self.cg, 15),
                                '--authority-pub', self.prod_pub, '--exec-manifest', self.manifest(15), '--offline-manifest',
                                '--now', NOW.isoformat(), '--boottime-ns', BOOT, '--rows-out', self.t / 'rows15.json')
        ops = [(l.split('/sys/fs/bpf/arda/')[1].split()[0], 'delete' if 'map delete' in l else 'update') for l in out.splitlines() if '/usr/sbin/bpftool map' in l]
        self.assertEqual(ops, [('measured_exec_map', 'update'), ('verity_identity_map', 'update'), ('foedus_projection_map', 'update'),
                               ('active_generation_map', 'update'), ('foedus_projection_map', 'delete'),
                               ('verity_identity_map', 'delete'), ('measured_exec_map', 'delete')])
        self.assertIn('FLIP_OK', out)

    def test_project_pre_flip_and_refresh(self):
        _, _, rows, _ = self.admit(14)
        sp = self.t / 'seed.json'; sp.write_text(json.dumps(rows))
        base = ['--dry-run', '--state-dir', self.state, '--cgroup-root', self.root, '--cgroup-path', self.leaf, '--authority-pub', self.prod_pub,
                '--now', NOW.isoformat(), '--boottime-ns', BOOT, '--assume-rows', sp]
        _, out = self.run_cli('project', *base, '--generation', 15, '--envelope', self.envelope(self.cg, 15), '--pre-flip')
        self.assertIn('PROJECT_OK', out)
        self.refused('generation_is_not_active', self.run_cli, 'project', *base, '--generation', 15, '--envelope', self.envelope(self.cg, 15, nonce='2'))
        _, out = self.run_cli('project', *base, '--generation', 14, '--envelope', self.envelope(self.cg, 14, nonce='refresh'))
        self.assertIn('PROJECT_OK', out)

    def test_recover_empty(self):
        _, out = self.run_cli('recover', '--dry-run', '--state-dir', self.state)
        self.assertIn('RECOVER_OK []', out)


class Refusals(Base):
    def test_forbidden_cgroup_ids(self):
        for cg in (3260, 3303, 1, 0):
            self.refused('cgroup_forbidden' if cg > 1 else 'cgroup_id_out_of_range', R.check_cgroup_id, cg)
        self.refused('out_of_range', R.check_cgroup_id, 1 << 64)
        self.refused('not_integer', R.check_cgroup_id, True)
        for cg in (3260, 3303):
            self.refused(f'cgroup_forbidden:{cg}', self.run_cli, 'admit', '--dry-run', '--state-dir', self.state, '--cgroup-id', cg,
                         '--generation', 14, '--envelope', self.envelope(cg, 14), '--authority-pub', self.prod_pub,
                         '--exec-manifest', self.manifest(14), '--offline-manifest', '--now', NOW.isoformat(), '--boottime-ns', BOOT)
        self.refused(f'cgroup_forbidden:3260', R.enrolment_row, 3260)
        self.refused(f'cgroup_forbidden:3303', R.measured_row, 3303, 14, INO, DEV)

    def test_system_and_ring0_paths(self):
        for rel in ('system.slice/arda-ring0.service', 'init.scope', 'user.slice/user-1000.slice/session-2.scope',
                    'system.slice/sshd.service', 'arda.slice/arda-sophia.slice/other.service', 'arda.slice',
                    'arda.slice/arda-sophia.slice/arda-sophia.service/child', 'arda.slice/arda-ring0-sophia.slice/arda-sophia.service'):
            p = self.root / rel; p.mkdir(parents=True, exist_ok=True)
            with self.assertRaises(R.RowError, msg=rel):
                R.check_cgroup_path(p, root=self.root)
        with self.assertRaises(R.RowError):
            R.check_cgroup_path(self.root, root=self.root)
        with self.assertRaises(R.RowError):
            R.check_cgroup_path('/etc', root=self.root)

    def test_leaf_with_children_refused(self):
        (self.leaf / 'escape').mkdir()
        self.refused('cgroup_has_children', R.check_cgroup_path, self.leaf, root=self.root)

    def test_path_id_mismatch(self):
        self.refused('cgroup_id_path_mismatch', R.check_cgroup_path, self.leaf, self.cg + 1, root=self.root)

    def test_malformed_manifest(self):
        for kw, why in (({'verity_alg': 3}, 'verity_alg_unsupported'), ({'verity_digest': 'ab' * 31}, 'verity_digest_size'),
                        ({'verity_digest': '00' * 32}, 'verity_digest_zero'), ({'inode': 0}, 'inode_out_of_range'),
                        ({'dev': 1 << 33}, 'dev_out_of_range'), ({'verity_digest': 'zz'}, 'exec_manifest_entry_malformed'),
                        ({'path': 'relative'}, 'exec_manifest_entry_malformed')):
            self.refused(why, self.admit, man=self.manifest(14, **kw))
        p = self.t / 'm.json'; p.write_text(json.dumps({'schema': S.MANIFEST_SCHEMA, 'generation': 15, 'files': []}))
        self.refused('exec_manifest_generation_mismatch', self.admit, man=p)

    def test_bad_envelopes(self):
        self.refused('projection_cgroup_mismatch', self.admit, env=self.envelope(self.cg + 7, 14))
        self.refused('projection_generation_mismatch', self.admit, env=self.envelope(self.cg, 15))
        self.refused('projection_no_exec_tool', self.admit, env=self.envelope(self.cg, 14, allow_effects=['READ_PUBLIC']))
        self.refused('projection_no_exec_tool', self.admit, env=self.envelope(self.cg, 14, deny_effects=['EXEC_TOOL']))
        self.refused('projection_expired', self.admit, env=self.envelope(self.cg, 14, issued_at='2026-12-14T14:00:00Z', expires_at='2026-12-14T14:30:00Z'))
        e = self.envelope(self.cg, 14); j = json.loads(e.read_text()); j['payload']['allow_mask'] |= 1 << 8; e.write_text(json.dumps(j))
        self.refused('payload_hash_mismatch', self.admit, env=e)
        other = self.t / 'other.key'
        subprocess.run(['openssl', 'genpkey', '-algorithm', 'Ed25519', '-out', str(other)], check=True, capture_output=True)
        self.refused('signature_invalid', self.admit, env=self.envelope(self.cg, 14, key=other))

    def test_qualification_key(self):
        qpub = S.QUAL_PUB
        self.refused('qualification_authority_key_not_allowed', self.admit, env=self.envelope(self.cg, 14, key=QKEY), pub=qpub)
        res, out, rows, _ = self.admit(env=self.envelope(self.cg, 14, key=QKEY), pub=qpub, extra=('--qualification-key-ok',))
        self.assertIn('ADMIT_OK', out)

    def test_apply_guards(self):
        if os.geteuid() == 0:
            self.skipTest('running as root')
        self.refused('--apply needs root', self.run_cli, 'recover', '--apply', '--state-dir', self.state)
        self.refused('dry-run only', self.run_cli, 'recover', '--apply', '--state-dir', self.state, '--assume-rows', '/dev/null')

    def test_projection_row_checks(self):
        from foedus_kernel_abi import pack_kernel_projection
        p = compile_projection(decision(self.cg, 14))
        k = pack_kernel_projection(p, NOW, BOOT)
        v = bytearray(k['value'])
        R.check_projection_row(k['key'], bytes(v), cg=self.cg, generation=14, boottime_ns=BOOT)
        for off, fmt, val, why in ((0, '<I', 2, 'projection_abi'), (4, '<I', 3, 'projection_flags'),
                                   (24, '<Q', 0, 'projection_absolute_deny_mask'), (48, '<Q', BOOT, 'projection_expired')):
            w = bytearray(v); struct.pack_into(fmt, w, off, val)
            self.refused(why, R.check_projection_row, k['key'], bytes(w), cg=self.cg, generation=14, boottime_ns=BOOT)
        w = bytearray(v); struct.pack_into('<Q', w, 8, struct.unpack_from('<Q', v, 8)[0] | (1 << 11))
        self.refused('projection_allow_overlaps_absolute_deny', R.check_projection_row, k['key'], bytes(w), cg=self.cg, generation=14, boottime_ns=BOOT)
        self.refused('projection_key_mismatch', R.check_projection_row, k['key'], bytes(v), cg=self.cg, generation=15, boottime_ns=BOOT)

    def test_bpftool_backend_argv(self):
        calls = []

        class P:
            def __init__(s, rc=0, out='', err=''): s.returncode, s.stdout, s.stderr = rc, out, err

        def runner(argv):
            calls.append(argv)
            if 'lookup' in argv:
                return P(1, '', 'Error: bpf_map_lookup_elem failed: No such file or directory')
            return P()
        b = S.BpftoolBackend(runner)
        row = R.enrolment_row(self.cg)
        b.update(row.map, row.key, row.value)
        self.assertEqual(calls[0][:5], ['/usr/sbin/bpftool', 'map', 'update', 'pinned', '/sys/fs/bpf/arda/foedus_enrolment_map'])
        self.assertEqual(calls[0][-1], 'any')
        self.assertIsNone(b.lookup(row.map, row.key))


class Model(Base):
    """Replays the projector's rows into the real gen15 bprm_check program (host-compiled, mocked maps)."""

    @classmethod
    def setUpClass(cls):
        if not shutil.which('cc'):
            raise unittest.SkipTest('no C compiler')
        cls.mt = Path(tempfile.mkdtemp(prefix='sophia-model-'))
        m = REPO / 'tests/gen15-model'
        (cls.mt / 'bpf').mkdir()
        shutil.copy(m / 'shim/vmlinux.h', cls.mt)
        for h in (m / 'shim/bpf').iterdir():
            shutil.copy(h, cls.mt / 'bpf')
        shutil.copy(REPO / 'bpf/arda_physical_lsm.foedus-gen15.c', cls.mt / 'g15.c')
        cls.bin = cls.mt / 'rows'
        subprocess.run(['cc', '-O1', '-w', f'-I{cls.mt}', '-DVARIANT=15', f'-DSRC_FILE="{cls.mt}/g15.c"', '-o', str(cls.bin),
                        str(m / 'rows_harness.c')], check=True)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.mt, ignore_errors=True)

    def model(self, rows, boot=BOOT + 1, cg=None, digest=DIG, deletes=()):
        lines = ['state 3', f'cg {cg or self.cg}', f'boot {boot}', f'exec {INO} {DEV} 1 32 {digest.hex()}']
        lines += [f'row {R.MAPS[r["map"]][0]} {r["key_hex"]} {r["value_hex"]}' for r in rows]
        lines += [f'del {R.MAPS[m][0]} {k}' for m, k in deletes]
        lines += ['run']
        p = subprocess.run([str(self.bin)], input='\n'.join(lines) + '\n', capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        return dict(kv.split('=') for kv in p.stdout.strip().splitlines()[-1].split())

    def without(self, rows, m):
        return [r for r in rows if r['map'] != m]

    def test_admitted_rows_admit_exec(self):
        _, _, rows, _ = self.admit()
        r = self.model(rows)
        self.assertEqual((r['ret'], r['foedus_count'], r['task_identity']), ('0', '0', '1'))

    def test_each_missing_row_fails_as_designed(self):
        _, _, rows, _ = self.admit()
        exp = self.model(rows, boot=10 ** 18)
        self.assertEqual((exp['ret'], exp['foedus_reason']), ('-1', '4'))                  # expired
        r = self.model(self.without(rows, 'foedus_projection'))
        self.assertEqual((r['ret'], r['foedus_reason']), ('-1', '1'))                      # NOT_PROJECTED
        r = self.model(self.without(rows, 'active_generation'))
        self.assertEqual((r['ret'], r['foedus_reason']), ('-1', '7'))                      # NO_ARDA_SCOPE
        r = self.model(self.without(rows, 'foedus_enrolment'))
        self.assertEqual((r['ret'], r['foedus_count']), ('0', '0'))                        # gen14 semantics
        r = self.model(rows, digest=bytes(32 - 1) + b'\x01')
        self.assertEqual((r['ret'], r['foedus_count'], r['arda_deny_count']), ('-1', '0', '1'))  # CONCORDIA verity miss
        r = self.model(self.without(rows, 'measured_exec'))
        self.assertEqual((r['ret'], r['foedus_count'], r['arda_deny_count']), ('-1', '0', '1'))  # measured miss

    def test_no_eexec_tool_projection_denied(self):
        _, _, rows, _ = self.admit()
        bad = [dict(r) for r in rows]
        for r in bad:
            if r['map'] == 'foedus_projection':
                v = bytearray(bytes.fromhex(r['value_hex'])); struct.pack_into('<Q', v, 8, 1); r['value_hex'] = v.hex()
        r = self.model(bad)
        self.assertEqual((r['ret'], r['foedus_reason']), ('-1', '3'))

    def test_retire_returns_to_unscoped(self):
        _, _, rows, rec = self.admit()
        _, out = self.run_cli('retire', '--dry-run', '--state-dir', self.state, '--receipt', rec)
        dels = []
        for l in out.splitlines():
            if 'map delete pinned' in l:
                pin = l.split('/sys/fs/bpf/arda/')[1].split()[0]
                m = next(k for k, v in R.MAPS.items() if v[0] == pin)
                dels.append((m, ''.join(l.split(' key hex ')[1].split('#')[0].split())))
        r = self.model(rows, deletes=dels)
        self.assertEqual((r['ret'], r['foedus_count'], r['arda_deny_count']), ('0', '0', '0'))

    def test_other_cgroups_unaffected(self):
        _, _, rows, _ = self.admit()
        for cg in (3260, 3303, self.cg + 1):
            r = self.model(rows, cg=cg)
            self.assertEqual((r['ret'], r['foedus_count']), ('0', '0'))

    def test_flip_rows_admit_under_new_generation(self):
        _, _, rows14, rec = self.admit(14)
        r15 = self.t / 'rows15.json'
        self.run_cli('flip', '--dry-run', '--state-dir', self.state, '--cgroup-root', self.root, '--cgroup-path', self.leaf,
                     '--receipt', rec, '--generation', 15, '--envelope', self.envelope(self.cg, 15), '--authority-pub', self.prod_pub,
                     '--exec-manifest', self.manifest(15), '--offline-manifest', '--now', NOW.isoformat(), '--boottime-ns', BOOT,
                     '--rows-out', r15)
        rows15 = json.loads(r15.read_text())
        r = self.model(rows15)
        self.assertEqual((r['ret'], r['foedus_count']), ('0', '0'))
        mixed = self.without(rows14, 'foedus_projection') + [x for x in rows15 if x['map'] == 'foedus_projection']
        r = self.model(mixed)   # gen15 projected, generation not flipped yet: gen14 projection missing -> fail closed
        self.assertEqual((r['ret'], r['foedus_reason']), ('-1', '1'))

    def test_abi_sizes_match_compiled_maps(self):
        _, _, rows, _ = self.admit()
        bad = [dict(rows[0], key_hex=rows[0]['key_hex'][:-8])]
        p = subprocess.run([str(self.bin)], input=f'row measured_exec_map {bad[0]["key_hex"]} {bad[0]["value_hex"]}\n', capture_output=True, text=True)
        self.assertEqual(p.returncode, 4)
        self.assertIn('ABI size mismatch', p.stderr)


if __name__ == '__main__':
    unittest.main()
