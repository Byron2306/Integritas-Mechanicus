"""Shared helpers for the gen15 FOEDUS admission chain (mirrors ~/arda-gen13-prep/g14_common.py).

byron level unless a script says ROOT. Read-only with respect to ARDA state: nothing here writes
the ledger, the projection journal, /etc/arda, /var/lib/arda, /usr/lib/arda or bpffs. Outputs go to
OUT (~/arda-gen15-prep/out by default, override with G15_OUT) with O_EXCL and backups.

The witness/admission code is NEVER imported from Byron's checkout directly: gen15_code() copies
the reviewed gen14 working tree (branch arda/gen14-merged-main-20261206) into a private temp dir
and applies witness-gen15/make_witness_gen15.py there (the same transform as witness-gen15.patch).
"""
import hashlib, importlib.util, json, os, secrets, shutil, subprocess, sys, tempfile, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
HOME = Path(os.environ.get('HOME', '/home/byron'))
OUT = Path(os.environ.get('G15_OUT', str(HOME / 'arda-gen15-prep/out')))
WITNESS_SRC = Path(os.environ.get('G15_WITNESS_SRC', str(HOME / 'arda-gen14-work/arda-pq-witnesses')))
WITNESS_BRANCH = 'arda/gen14-merged-main-20261206'
WITNESS_HEAD_PREFIX = '5995b0e'
APPROVAL_G14 = Path('/etc/arda/gen14-admission')      # read-only source (rekor policy, pcrs, pems)
APPROVAL = Path('/etc/arda/gen15-admission')          # installed by g15-50 (ROOT), never here
PROJ = Path('/var/lib/arda/projection')
RING = '/sys/fs/cgroup/system.slice/arda-ring0.service'
RESTORE = Path('/run/arda/ring0-restore.json')
G14_MANIFEST_ID = 'measured-0d7eb35c7b7548e7b213b7415e3e2f12'   # active gen14 record, 137 paths
G14_REQUEST = HOME / 'arda-gen13-prep/out/g14-request.json'    # the request gen14 activated with
# D1(a) 14 Dec 2026: the gen12 boot deployment re-signed with R13 policy a032e84c (deployment_id b0d4ba5c…, run 49358518505, PR #37).
# Previous (R13 policy b3e9b811): 8af1964a2c8632f9f384402e648c272c8ad057887dbcbf3f27ee7e722d7f2210
G12_DEPLOYMENT_SHA256 = '0bd6731aff002d490a800099d713f895026dcd8fdb654c6a0e43b5b7cbd13456'
G12_DEPLOYMENT_SHA256_PREVIOUS = '8af1964a2c8632f9f384402e648c272c8ad057887dbcbf3f27ee7e722d7f2210'
R13_POLICY_SHA256 = 'a032e84c59dc06079531240121fd72a77ebf6fdbdffea3c86837b40dfb6cb82a'
R13_POLICY_SHA256_PREVIOUS = 'b3e9b811e00eea0e27e20ae30ba555aee78fc1d3fae64fbad3a25ea129825f5e'
DRAFT = HERE / 'gen15-request.DRAFT.json'

GEN = dict(target=15, prior=12, boot_generation=12, artifacts=574, entries=137)
PINS = {
    'object': ('build-art/arda_physical_lsm.foedus-gen15.o', 'ca9aac7a64092d7555a4ca40d09df798b2c1824d463af14c8290fe4490e035fe'),
    'loader': ('build-art/foedus_gen15_loader', '797af04879e61e46b9bebd40d741377c44ae246a9bd7ec928485a1d73e9cd2e3'),
    'skeleton': ('build-art/foedus_gen15.skel.h', '7a9522d808c99e0b3fae1e2a71c32babe96a3d6172bc1733672956a5c913346d'),
    'bpf_source': ('bpf/arda_physical_lsm.foedus-gen15.c', 'fa0fb46480c0618812625436c708da195f955fa2ebec218d443a29e8e415e342'),
    'loader_source': ('loader/foedus_gen15_loader.c', '441fd6b7574d2130e05d02381df74bb74260cdf686179402ff1bbb9560012a3a'),
    'authority_overlay': ('gen15/release-overlay/arda_os/backend/services/arda_bpf_authority.py',
                          'c3bad77aaac3ec3cef9279b82dea6c791d025c7a1e5e4b8c8cf9ce36794549d9'),
}
RELEASE_DIR = '/usr/lib/arda/releases/gen15-foedus-r1'
CUTOVER_RECEIPT = '/run/arda/foedus-gen15-cutover.json'
CUTOVER_SCHEMA = 'arda.foedus.gen15_cutover.v1'
FORBIDDEN_WRITE_ROOTS = ('/etc', '/var/lib/arda', '/usr/lib/arda', '/usr/local', '/sys', '/run/arda', '/boot', '/proc')


def sha(b): return hashlib.sha256(b).hexdigest()


def canonical(o):
    return json.dumps(o, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False).encode('ascii')


def write_out(name, data: bytes, mode=0o600, out=None):
    out = Path(out or OUT); out.mkdir(mode=0o700, parents=True, exist_ok=True)
    p = out / name
    if p.exists():
        bak = p.with_name(p.name + '.bak-' + str(int(os.path.getmtime(p))))
        p.rename(bak); print(f'  (previous {p.name} kept as {bak.name})')
    with os.fdopen(os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode), 'wb') as f: f.write(data)
    return p


def ring_scope(): return os.stat(RING).st_ino


def boot_id(): return Path('/proc/sys/kernel/random/boot_id').read_text().strip()


def restore_receipt():
    """The ring0 restore receipt of THIS boot (world-readable). Its generation is the live prior."""
    r = json.loads(RESTORE.read_bytes())
    return dict(boot_id=r['boot_id'], generation=r['generation'], scope=r['current_cgroup_kernel_id'],
                active_generation=r['active_generation'], deployment_sha256=r['deployment_sha256'])


def verify_artifacts():
    rows = {}
    for name, (rel, pin) in PINS.items():
        got = sha((REPO / rel).read_bytes())
        rows[name] = dict(path=rel, expected=pin, actual=got, ok=got == pin)
    return rows


def offline_guard(allowed_write_roots):
    """Audit hook for dry runs: refuse any network use and any write outside allowed_write_roots,
    and refuse writes under the ARDA/system roots outright. Installed once per process."""
    allowed = tuple(str(Path(r).resolve()) for r in allowed_write_roots)

    def bad_write(path):
        try: p = str(Path(os.fsdecode(path)).resolve())
        except Exception: return False
        if any(p == r or p.startswith(r + '/') for r in allowed): return False
        if p == '/dev/null' or p.startswith('/dev/pts/') or p.startswith('/dev/fd/'): return False
        return True

    def hook(event, args):
        if event in ('socket.connect', 'socket.bind', 'socket.getaddrinfo', 'urllib.Request'):
            raise PermissionError('G15_OFFLINE_GUARD: network refused (' + event + ')')
        if event == 'open' and len(args) >= 2:
            path, mode = args[0], args[1]
            flags = args[2] if len(args) > 2 else 0
            writing = (isinstance(mode, str) and any(c in mode for c in 'wax+')) or \
                      (isinstance(flags, int) and flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC))
            if writing and isinstance(path, (str, bytes, os.PathLike)) and bad_write(path):
                raise PermissionError('G15_OFFLINE_GUARD: write refused ' + os.fsdecode(path))
        if event in ('os.remove', 'os.rename', 'os.mkdir', 'os.rmdir', 'os.chmod', 'os.chown', 'os.symlink',
                     'os.link', 'os.truncate', 'shutil.rmtree', 'shutil.move', 'shutil.copyfile'):
            for a in args:
                if isinstance(a, (str, bytes, os.PathLike)) and bad_write(a):
                    raise PermissionError('G15_OFFLINE_GUARD: ' + event + ' refused ' + os.fsdecode(a))
        if event == 'subprocess.Popen':
            exe = os.path.basename(os.fsdecode(args[0]))
            if exe not in ('openssl', 'git', 'python3', 'python3.13', 'node', 'hss-verify', 'test-hss-sign', 'sha256sum'):
                raise PermissionError('G15_OFFLINE_GUARD: subprocess refused ' + exe)
    sys.addaudithook(hook)


def patched_witness(dest_parent=None):
    """Private gen15 copy of the reviewed gen14 witness tree. Refuses a dirty or moved checkout."""
    head = subprocess.run(['git', '-C', str(WITNESS_SRC), 'rev-parse', '--abbrev-ref', 'HEAD'],
                          capture_output=True, text=True).stdout.strip()
    full = subprocess.run(['git', '-C', str(WITNESS_SRC), 'rev-parse', 'HEAD'], capture_output=True, text=True).stdout.strip()
    assert head == WITNESS_BRANCH and full.startswith(WITNESS_HEAD_PREFIX), \
        f'{WITNESS_SRC} must be {WITNESS_BRANCH}@{WITNESS_HEAD_PREFIX} (is {head}@{full[:7]})'
    dirty = subprocess.run(['git', '-C', str(WITNESS_SRC), 'diff', '--quiet', 'HEAD', '--'], capture_output=True).returncode
    assert dirty == 0 or os.environ.get('G15_ALLOW_DIRTY_WITNESS') == '1', 'witness checkout has tracked modifications'
    d = Path(tempfile.mkdtemp(prefix='g15-witness-', dir=dest_parent)) / 'wit'
    shutil.copytree(WITNESS_SRC, d, symlinks=True, ignore=shutil.ignore_patterns('.git', '__pycache__', '*.pyc'))
    spec = importlib.util.spec_from_file_location('make_witness_gen15', HERE / 'witness-gen15/make_witness_gen15.py')
    mk = importlib.util.module_from_spec(spec); spec.loader.exec_module(mk)
    mk.apply(d)
    return d


def gen15_code(dest_parent=None):
    d = patched_witness(dest_parent)
    for p in (str(d / 'reviewed-runtime'), str(d)):
        if p not in sys.path: sys.path.insert(0, p)
    for m in [m for m in sys.modules if m == 'arda_quorum' or m.startswith(('arda_quorum.', 'tools.')) or m == 'tools']:
        del sys.modules[m]
    from arda_quorum import proposal, generation
    from tools import production_admission
    assert generation.TARGET == GEN['target'] and generation.PRIOR == GEN['prior'], 'generation profile drift'
    assert generation.TARGET_OBJECT_SHA256 == PINS['object'][1], 'object pin drift'
    return proposal, production_admission, d


def permit_tool(code_dir):
    spec = importlib.util.spec_from_file_location('gen15_permit_authority', Path(code_dir) / 'tools/gen14_permit_authority.py')
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    assert m.TARGET_GENERATION == GEN['target'] and m.PRIOR_GENERATION == GEN['prior']
    return m


def manifest_fields():
    """The 15 manifest fields of the request gen14 activated with (no signature block)."""
    return sorted(json.loads(G14_REQUEST.read_bytes())['manifest'].keys())


def rehearsal_manifest(now):
    """REHEARSAL ONLY: the active gen14 manifest (137 paths) relabelled generation 15. Never staged."""
    m = json.loads((PROJ / f'{G14_MANIFEST_ID}.json').read_bytes())
    from datetime import datetime, timezone, timedelta
    t = datetime.fromtimestamp(now, timezone.utc)
    m.update(generation=GEN['target'], manifest_id='measured-' + sha(b'g15-rehearsal' + str(now).encode())[:32],
             issued_at=t.isoformat(), expires_at=(t + timedelta(days=7)).isoformat())
    return m


def build_request(proposal, draft_raw, staged, *, boot, scope, now, deployment_id=None):
    """Seal the draft for one staged gen15 manifest, one boot and one ring0 scope (g14-40 equivalent)."""
    req = json.loads(draft_raw)
    assert req['generation'] == GEN['target'] and req['status'] == 'DRAFT_UNSEALED_NOT_FOR_WITNESSES', 'not the gen15 draft'
    assert staged['generation'] == GEN['target'] and staged['node_id'] == 'debian', 'not a debian gen15 manifest'
    assert staged['cgroup_id'] == '/system.slice/arda-ring0.service', 'manifest not bound to the ring0 service cgroup'
    assert len(staged['entries']) == GEN['entries'], len(staged['entries'])
    m = {k: staged[k] for k in manifest_fields()}
    md = 'sha256:' + sha(canonical({k: m[k] for k in proposal.MANIFEST_FIELDS}))
    d = req['deployment']
    d.update(manifest_id=m['manifest_id'], manifest_digest=md, deployment_id=deployment_id or secrets.token_hex(16),
             issued_at=now, expires_at=now + 7 * 86400)
    req.update(status='SEALED_UNSIGNED', manifest=m, manifest_id=m['manifest_id'], manifest_digest=md,
               measured_entry_count=len(m['entries']), boot_id=boot,
               activation_plan=dict(action='activate', generation=GEN['target'], manifest_digest=md,
                                    manifest_id=m['manifest_id'], node_id='debian', prior_generation=GEN['prior'],
                                    scope_id=scope, scope_path=RING),
               blockers=[b for b in req['blockers'] if b not in ('GEN15_MANIFEST_G4_PENDING', 'GEN15_QUALIFICATION_RUN_PASS_REQUIRED')])
    assert m['cgroup_kernel_id'] == scope, f'manifest scope {m["cgroup_kernel_id"]} != plan scope {scope}'
    raw = canonical(req) + b'\n'
    bindings = proposal.validate_request(raw, sha(raw))
    return raw, bindings


def build_context(admission, request_raw, release_pem, *, enrollment_sha256, deployment_sha256=G12_DEPLOYMENT_SHA256,
                  rekor_policy_raw=None):
    rekor = rekor_policy_raw if rekor_policy_raw is not None else (APPROVAL_G14 / 'rekor-policy.json').read_bytes()
    ctx = dict(schema=admission.SCHEMA, request_sha256=sha(request_raw), current_boot_deployment_sha256=deployment_sha256,
               enrollment_sha256=enrollment_sha256, rekor_policy_sha256=sha(rekor), release_key_pem_sha256=sha(release_pem))
    raw = canonical(ctx); pin = sha(raw)
    trusted, expected, plan, target = admission.admission_context(raw, pin, request_raw)
    return raw, pin, expected, plan


def rehearse_permit(admission, pt, request_raw, *, enrollment_sha256, rekor_policy_raw=None):
    """g14-45 equivalent: disposable Ed25519 key in a temp dir, dummy cert/Rekor digests, real verifier."""
    from cryptography.hazmat.primitives.serialization import load_pem_public_key
    checks = []
    with tempfile.TemporaryDirectory(prefix='g15-permit-rehearsal-') as td:
        der = pt.openssl('genpkey', '-algorithm', 'Ed25519', '-outform', 'DER')
        k = Path(td) / 'k.der'; pt.write_new(k, der)
        pem = pt.pem_from_spki(pt.openssl('pkey', '-inform', 'DER', '-in', k, '-pubout', '-outform', 'DER'))
        craw, cpin, expected, plan = build_context(admission, request_raw, pem, enrollment_sha256=enrollment_sha256,
                                                   rekor_policy_raw=rekor_policy_raw)
        checks.append('admission_context')
        cert, bundle = sha(b'rehearsal-certificate'), sha(b'rehearsal-rekor-bundle')
        now = int(time.time())
        env = pt.issue(plan, expected['boot_id'], (cpin, cert, bundle), 300, der, sha(pem), clock=lambda: now)
        del der
        key = load_pem_public_key(pem)
        permit = admission.verify_admission_permit(env, key, plan, expected['boot_id'], now + 1, admission.AttemptTime())
        assert permit.payload['permit_id'] == admission.bound_permit_id(cpin, cert, bundle)
        assert permit.payload['generation'] == GEN['target'] and permit.payload['prior_generation'] == GEN['prior']
        checks.append('verify_admission_permit')
        def refused(fn, why):
            try: fn()
            except ValueError: checks.append(why + ' refused'); return
            raise SystemExit('ACCEPTED ' + why)
        refused(lambda: admission.verify_admission_permit(env, key, plan, expected['boot_id'], now + 300, admission.AttemptTime()), 'expired')
        refused(lambda: admission.verify_admission_permit(env, key, plan, expected['boot_id'], now - 1, admission.AttemptTime()), 'future')
        refused(lambda: admission.verify_admission_permit(env, key, dict(plan, scope_id=plan['scope_id'] + 1), expected['boot_id'], now + 1, admission.AttemptTime()), 'other scope')
        refused(lambda: admission.verify_admission_permit(env, key, dict(plan, generation=14), expected['boot_id'], now + 1, admission.AttemptTime()), 'gen14 plan')
        refused(lambda: pt.check_plan(dict(plan, generation=14)), 'signer gen14 plan')
        refused(lambda: pt.check_plan(dict(plan, prior_generation=14)), 'signer prior 14')
    return dict(plan=plan, permit_id=permit.payload['permit_id'], context_sha256=cpin, checks=checks)

OVERLAY_FILE = Path(__file__).resolve().parent.parent / 'release-overlay/arda_os/backend/services/arda_bpf_authority.py'


def load_maker():
    """The witness transform module (make_witness_gen15.py), for regenerate_sources()."""
    spec = importlib.util.spec_from_file_location('make_witness_gen15', Path(__file__).resolve().parent / 'witness-gen15/make_witness_gen15.py')
    mk = importlib.util.module_from_spec(spec); spec.loader.exec_module(mk); return mk
