#!/usr/bin/python3
"""Gen15 production FOEDUS projector + Sophia admit / retire / project / flip / recover (principal 1).

STATUS: built and tested offline only (dry-run backend + host decision model). Root runs --apply later, per
ROOT-RUNBOOK-GEN15.md section S. --dry-run never touches /sys/fs/bpf (not even exists()), never consumes the real
replay ledger and prints the exact bpftool map writes.

  admit   rows 1-5 for one Sophia cgroup in write order measured -> verity -> active_generation -> projection -> enrolment
          (enrolment last = the flip). Every row is built and checked before the first write; a failure after a
          write rolls back what this run wrote (reverse order) and leaves the cgroup un-enrolled (gen14 semantics).
  retire  reverse order enrolment -> projection -> active_generation -> verity -> measured, from the admit receipt.
          Absent rows are fine (idempotent); an active_generation row that no longer holds the receipt's generation
          is left alone and reported.
  project refresh the projection row for the enrolled cgroup's ACTIVE generation (before expires_boottime_ns), or with
          --pre-flip write the projection for the NEXT generation before the flip.
  flip    move an admitted cgroup from generation A to B: measured/verity/projection for B first, then
          active_generation A->B (checked compare-before-write), then retire A's rows. Gen15 is projected before the flip.
  recover finish or abort an interrupted projection transaction (P2.1 intent journal), then report.

The projection row goes through the qualified P2.1 TransactionalProjector (verify without consuming -> pack P1.3 ABI ->
journal PREPARED -> map write -> MAP_WRITTEN -> ledger consume -> COMMITTED). Signed envelopes are verified with the
production FOEDUS authority public key; the QUALIFICATION-ONLY key is refused unless --qualification-key-ok (dry-run only).
"""
import argparse, contextlib, ctypes, datetime as dt, errno, fcntl, hashlib, json, os, shutil, struct, subprocess, sys, tempfile, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
QUAL = [REPO / 'tests/FOEDUS-PROJECTION-R1', REPO / 'tests/FOEDUS-PROJECTION-R1/P1.2', REPO / 'tests/FOEDUS-PROJECTION-R1/P1.3',
        REPO / 'tests/FOEDUS-PROJECTOR-R1/P2.0', REPO / 'tests/FOEDUS-PROJECTOR-R1/P2.1']
for p in [HERE] + QUAL:
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))
import foedus_rows as R                                   # noqa: E402
from foedus_verify import verify_envelope, ReplayLedger, VerificationError   # noqa: E402
from foedus_kernel_abi import pack_kernel_projection, KernelABIError        # noqa: E402
from foedus_journal import IntentJournal                                  # noqa: E402
from foedus_projector_txn import TransactionalProjector, recover as txn_recover   # noqa: E402

QUAL_PUB = REPO / 'tests/FOEDUS-PROJECTION-R1/P1.2/QUALIFICATION-ONLY-ed25519.pub.pem'
BPFTOOL = '/usr/sbin/bpftool'
DEFAULT_STATE = '/var/lib/arda/foedus/sophia'
MANIFEST_SCHEMA = 'arda.foedus.sophia_exec_manifest.v1'
RECEIPT_SCHEMA = 'arda.foedus.sophia_receipt.v1'
FS_IOC_MEASURE_VERITY = 0xc0046686


class Refused(SystemExit):
    def __init__(self, why):
        super().__init__(f'REFUSED: {why}')
        self.why = why


def sha256_obj(o):
    return hashlib.sha256(json.dumps(o, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()).hexdigest()


# ---------------------------------------------------------------- backends
class DryRunBackend:
    """Records every write and prints the exact bpftool command. Keeps an in-memory view for compare-before-write."""

    def __init__(self, seed=None, out=print):
        self.rows = {}           # (map, key) -> value
        self.ops = []
        self.out = out
        for r in seed or []:
            self.rows[(r['map'], bytes.fromhex(r['key_hex']))] = bytes.fromhex(r['value_hex'])

    def update(self, m, key, value):
        self.ops.append({'op': 'update', 'map': m, 'pin': os.path.join(R.PIN_ROOT, R.MAPS[m][0]),
                         'key_hex': key.hex(), 'value_hex': value.hex()})
        self.out('  ' + ' '.join(bpftool_argv('update', m, key, value)) + f'    # {R.decode_row(m, key, value)}')
        self.rows[(m, key)] = value

    def lookup(self, m, key):
        return self.rows.get((m, key))

    def delete(self, m, key):
        self.ops.append({'op': 'delete', 'map': m, 'pin': os.path.join(R.PIN_ROOT, R.MAPS[m][0]), 'key_hex': key.hex()})
        self.out('  ' + ' '.join(bpftool_argv('delete', m, key)) + f'    # {R.decode_row(m, key, None)}')
        return self.rows.pop((m, key), None) is not None


def hexargs(b):
    return [f'{x:02x}' for x in b]


def bpftool_argv(op, m, key, value=None):
    pin = os.path.join(R.PIN_ROOT, R.MAPS[m][0])
    a = [BPFTOOL, 'map', op, 'pinned', pin, 'key', 'hex', *hexargs(key)]
    if op == 'update':
        a += ['value', 'hex', *hexargs(value), 'any']
    return a


_BPFTOOL_MISSING_MARKERS = ('not found', 'no such file', 'enoent')


def _bpftool_json_errors(text):
    """Collect every string under an "error" key in a JSON document (recursively), if text is JSON."""
    try:
        obj = json.loads(text)
    except ValueError:
        return []
    found = []

    def walk(o):
        if isinstance(o, dict):
            e = o.get('error')
            if isinstance(e, str):
                found.append(e)
            for v in o.values():
                walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)
    walk(obj)
    return found


def bpftool_missing(p):
    """True when a failed bpftool lookup/delete means 'no such key/pin'.

    With -j, bpftool writes errors to STDOUT as {"error": "..."} (stderr stays empty); a missing key on
    `bpftool -j map lookup` prints the JSON literal `null`. Without -j, errors go to stderr ("Error: ...").
    Check both streams."""
    out = (getattr(p, 'stdout', '') or '').strip()
    err = (getattr(p, 'stderr', '') or '').strip()
    if out == 'null':
        return True
    texts = [out, err] + _bpftool_json_errors(out) + _bpftool_json_errors(err)
    low = ' \n '.join(texts).lower()
    return any(m in low for m in _BPFTOOL_MISSING_MARKERS)


def bpftool_detail(p):
    """Both output streams, for error messages (either may carry the bpftool error text)."""
    out = (getattr(p, 'stdout', '') or '').strip()
    err = (getattr(p, 'stderr', '') or '').strip()
    return f'rc={p.returncode} stderr={err[:200]!r} stdout={out[:200]!r}'


def bpftool_lookup_value(stdout):
    """Decode a successful `bpftool -j map lookup`: {"key": [...], "value": ["0x..", ...]} (plus an optional
    "formatted" object when the map has BTF). Returns bytes, or None for the JSON `null` (key missing)."""
    data = json.loads(stdout)
    if data is None:
        return None
    if not isinstance(data, dict):
        raise OSError(f'bpftool lookup: unexpected JSON {stdout.strip()[:200]!r}')
    v = data.get('value')
    if isinstance(v, list):
        return bytes(int(x, 16) if isinstance(x, str) else int(x) for x in v)
    fmt = data.get('formatted')
    if isinstance(fmt, dict) and isinstance(fmt.get('value'), list):
        fv = fmt['value']
        if all(isinstance(x, int) for x in fv):
            return bytes(fv)
    raise OSError(f'bpftool lookup: unparsed value {stdout.strip()[:200]!r}')


class BpftoolBackend:
    """Root only. /usr/sbin/bpftool map update|lookup|delete on the canonical pins. Not exercised offline except
    through an injected runner (tests)."""

    def __init__(self, runner=None):
        self.run = runner or (lambda argv: subprocess.run(argv, capture_output=True, text=True, timeout=60))

    def update(self, m, key, value):
        p = self.run(bpftool_argv('update', m, key, value))
        if p.returncode:
            raise OSError(f'bpftool update {m} failed: {bpftool_detail(p)}')

    def lookup(self, m, key):
        argv = [BPFTOOL, '-j', 'map', 'lookup', 'pinned', os.path.join(R.PIN_ROOT, R.MAPS[m][0]), 'key', 'hex', *hexargs(key)]
        p = self.run(argv)
        if p.returncode:
            if bpftool_missing(p):
                return None
            raise OSError(f'bpftool lookup {m} failed: {bpftool_detail(p)}')
        try:
            return bpftool_lookup_value(p.stdout)
        except ValueError as exc:
            raise OSError(f'bpftool lookup {m}: unparsed output {bpftool_detail(p)}') from exc

    def delete(self, m, key):
        p = self.run(bpftool_argv('delete', m, key))
        if p.returncode:
            if bpftool_missing(p):
                return False
            raise OSError(f'bpftool delete {m} failed: {bpftool_detail(p)}')
        return True


# bpf(2) commands (uapi/linux/bpf.h)
_BPF_MAP_LOOKUP_ELEM, _BPF_MAP_UPDATE_ELEM, _BPF_MAP_DELETE_ELEM, _BPF_OBJ_GET = 1, 2, 3, 7
_SYS_BPF = {'x86_64': 321, 'aarch64': 280}.get(os.uname().machine)


class _BpfAttr(ctypes.Structure):
    """bpf_attr for MAP_LOOKUP/UPDATE/DELETE/GET_NEXT_KEY: u32 map_fd, pad, u64 key, u64 value/next_key, u64 flags."""
    _fields_ = [('a', ctypes.c_uint32), ('b', ctypes.c_uint32), ('c', ctypes.c_uint64),
                ('d', ctypes.c_uint64), ('e', ctypes.c_uint64)]


class _BpfObjAttr(ctypes.Structure):
    """bpf_attr for BPF_OBJ_GET: u64 pathname, u32 bpf_fd, u32 file_flags."""
    _fields_ = [('pathname', ctypes.c_uint64), ('bpf_fd', ctypes.c_uint32), ('file_flags', ctypes.c_uint32)]


class BpfSyscallBackend:
    """Root apply backend. Reads/writes the canonical pinned maps with the bpf(2) syscall directly from this
    process: NO execve. Once this cgroup has an active_generation row (or a FOEDUS enrolment row without one),
    the live gen15 bprm_check_security denies every execve in it except the measured sophia-sentinel, so a
    bpftool child (or openssl) would get EPERM. bpftool is kept only as a fallback before enforcement arms."""

    def __init__(self, bpftool_fallback=None):
        if _SYS_BPF is None:
            raise OSError(f'bpf syscall backend: unsupported machine {os.uname().machine}')
        self.libc = ctypes.CDLL(None, use_errno=True)
        self.fds = {}
        self.fallback = bpftool_fallback if bpftool_fallback is not None else BpftoolBackend()

    def _bpf(self, cmd, attr):
        ctypes.set_errno(0)
        rc = self.libc.syscall(ctypes.c_long(_SYS_BPF), ctypes.c_int(cmd), ctypes.byref(attr),
                               ctypes.c_uint(ctypes.sizeof(attr)))
        return rc, ctypes.get_errno()

    def _fd(self, m):
        if m not in self.fds:
            pin = os.path.join(R.PIN_ROOT, R.MAPS[m][0])
            buf = ctypes.create_string_buffer(pin.encode())
            attr = _BpfObjAttr()
            attr.pathname = ctypes.addressof(buf)
            rc, err = self._bpf(_BPF_OBJ_GET, attr)
            if rc < 0:
                raise OSError(err, f'bpf OBJ_GET {pin} failed: {os.strerror(err)}')
            self.fds[m] = rc
        return self.fds[m]

    @staticmethod
    def _check_sizes(m, key, value=None):
        _, ks, vs = R.MAPS[m]
        if len(key) != ks or (value is not None and len(value) != vs):
            raise OSError(f'bpf map {m}: bad key/value size')

    def lookup(self, m, key):
        self._check_sizes(m, key)
        fd = self._fd(m)
        kbuf = ctypes.create_string_buffer(bytes(key), len(key))
        vbuf = ctypes.create_string_buffer(R.MAPS[m][2] + 8)   # sized for this CPU; kernel writes value_size bytes
        attr = _BpfAttr()
        attr.a, attr.b = fd, 0
        attr.c, attr.d = ctypes.addressof(kbuf), ctypes.addressof(vbuf)
        rc, err = self._bpf(_BPF_MAP_LOOKUP_ELEM, attr)
        if rc < 0:
            if err == errno.ENOENT:
                return None
            raise OSError(err, f'bpf lookup {m} failed: {os.strerror(err)}')
        return vbuf.raw[:R.MAPS[m][2]]

    def get_next_key(self, m, key=None):
        """Next key after key (None = first). Returns key bytes or None at the end."""
        fd = self._fd(m)
        ks = R.MAPS[m][1]
        kbuf = ctypes.create_string_buffer(bytes(key), ks) if key is not None else None
        nbuf = ctypes.create_string_buffer(ks + 8)
        attr = _BpfAttr()
        attr.a, attr.b = fd, 0
        attr.c = ctypes.addressof(kbuf) if kbuf is not None else 0
        attr.d = ctypes.addressof(nbuf)
        rc, err = self._bpf(4, attr)   # BPF_MAP_GET_NEXT_KEY
        if rc < 0:
            if err == errno.ENOENT:
                return None
            raise OSError(err, f'bpf get_next_key {m} failed: {os.strerror(err)}')
        return nbuf.raw[:ks]

    def keys(self, m):
        out, k = [], None
        while True:
            k = self.get_next_key(m, k)
            if k is None:
                return out
            out.append(k)
            if len(out) > 100000:
                raise OSError(f'bpf map {m}: iteration runaway')

    def update(self, m, key, value):
        self._check_sizes(m, key, value)
        fd = self._fd(m)
        kbuf = ctypes.create_string_buffer(bytes(key), len(key))
        vbuf = ctypes.create_string_buffer(bytes(value), len(value))
        attr = _BpfAttr()
        attr.a, attr.b = fd, 0
        attr.c, attr.d, attr.e = ctypes.addressof(kbuf), ctypes.addressof(vbuf), 0   # BPF_ANY
        rc, err = self._bpf(_BPF_MAP_UPDATE_ELEM, attr)
        if rc < 0:
            raise OSError(err, f'bpf update {m} failed: {os.strerror(err)}')

    def delete(self, m, key):
        self._check_sizes(m, key)
        fd = self._fd(m)
        kbuf = ctypes.create_string_buffer(bytes(key), len(key))
        attr = _BpfAttr()
        attr.a, attr.b = fd, 0
        attr.c = ctypes.addressof(kbuf)
        rc, err = self._bpf(_BPF_MAP_DELETE_ELEM, attr)
        if rc < 0:
            if err == errno.ENOENT:
                return False
            raise OSError(err, f'bpf delete {m} failed: {os.strerror(err)}')
        return True


class ProjectionMap:
    """Adapter giving P2.1 TransactionalProjector / recover() its update(key, value) / lookup(key) backend."""

    def __init__(self, backend):
        self.b = backend

    def update(self, key, value):
        self.b.update('foedus_projection', key, value)

    def lookup(self, key):
        return self.b.lookup('foedus_projection', key)


# ---------------------------------------------------------------- inputs
def load_manifest(path, generation, *, offline):
    m = json.loads(Path(path).read_text())
    if m.get('schema') != MANIFEST_SCHEMA:
        raise Refused('exec_manifest_schema')
    if m.get('generation') != generation:
        raise Refused('exec_manifest_generation_mismatch')
    files = m.get('files')
    if not isinstance(files, list) or not 1 <= len(files) <= 64:
        raise Refused('exec_manifest_files')
    out, seen = [], set()
    for f in files:
        try:
            path_, ino, dev, alg = f['path'], f['inode'], f['dev'], f['verity_alg']
            dg = bytes.fromhex(f['verity_digest'])
        except (KeyError, TypeError, ValueError):
            raise Refused('exec_manifest_entry_malformed')
        if not isinstance(path_, str) or not path_.startswith('/') or (ino, dev) in seen:
            raise Refused('exec_manifest_entry_malformed')
        seen.add((ino, dev))
        if not offline:
            st = os.stat(path_)
            if st.st_ino != ino or R.kernel_dev(st.st_dev) != dev:
                raise Refused(f'exec_identity_changed:{path_}')
            la, ld = measure_verity(path_)
            if (la, ld) != (alg, dg):
                raise Refused(f'exec_verity_mismatch:{path_}')
        out.append({'path': path_, 'inode': ino, 'dev': dev, 'alg': alg, 'digest': dg})
    return out, m


def measure_verity(path):
    """FS_IOC_MEASURE_VERITY: (alg, digest). Refuses a file without fs-verity enabled."""
    buf = bytearray(struct.pack('<HH', 0, 64) + bytes(64))
    fd = os.open(path, os.O_RDONLY)
    try:
        fcntl.ioctl(fd, FS_IOC_MEASURE_VERITY, buf, True)
    except OSError as e:
        raise Refused(f'fs_verity_not_enabled:{path}:{e.errno}')
    finally:
        os.close(fd)
    alg, size = struct.unpack_from('<HH', buf)
    return alg, bytes(buf[4:4 + size])


def load_pub(path, *, dry_run, qual_ok):
    p = Path(path)
    if not p.is_file():
        raise Refused('authority_pub_missing')
    if QUAL_PUB.is_file() and p.read_bytes().strip() == QUAL_PUB.read_bytes().strip():
        if not (dry_run and qual_ok):
            raise Refused('qualification_authority_key_not_allowed_in_production')
    return p


def boottime_ns():
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME)


# ---------------------------------------------------------------- core
class Ctx:
    def __init__(self, a):
        self.a = a
        self.dry = a.dry_run
        if self.dry == a.apply:
            raise Refused('choose exactly one of --dry-run / --apply')
        if a.apply:
            if os.geteuid() != 0:
                raise Refused('--apply needs root (runbook step S)')
            if a.now or a.boottime_ns is not None or getattr(a, 'offline_manifest', False) or a.qualification_key_ok:
                raise Refused('--now/--boottime-ns/--offline-manifest/--qualification-key-ok are dry-run only')
        self.now = dt.datetime.fromisoformat(a.now.replace('Z', '+00:00')) if a.now else dt.datetime.now(dt.timezone.utc)
        if self.now.tzinfo is None:
            raise Refused('now_without_timezone')
        self.boot = a.boottime_ns if a.boottime_ns is not None else boottime_ns()
        self.tmp = None
        if self.dry:
            self.tmp = tempfile.mkdtemp(prefix='sophia-foedus-dry-')
            state = Path(self.tmp)
            for n in ('replay.sqlite', 'journal.sqlite'):       # never consume the real ledger in a dry run
                src = Path(a.state_dir) / n
                if src.is_file():
                    shutil.copyfile(src, state / n)
            seed = json.loads(Path(a.assume_rows).read_text()) if getattr(a, 'assume_rows', None) else []
            self.backend = DryRunBackend(seed)
        else:
            state = Path(a.state_dir)
            state.mkdir(parents=True, exist_ok=True, mode=0o700)
            self.backend = BpfSyscallBackend()
        self.state = state
        self.receipts = Path(a.state_dir) / 'receipts'

    def close(self):
        if self.tmp:
            shutil.rmtree(self.tmp, ignore_errors=True)


def resolve_cgroup(a, ctx):
    if a.cgroup_path:
        cg, rel = R.check_cgroup_path(a.cgroup_path, a.cgroup_id, root=a.cgroup_root)
        return cg, rel
    if not ctx.dry:
        raise Refused('--apply needs --cgroup-path (the id is read from the live cgroup)')
    if a.cgroup_id is None:
        raise Refused('need --cgroup-path or (dry-run) --cgroup-id')
    try:
        return R.check_cgroup_id(a.cgroup_id), None
    except R.RowError as e:
        raise Refused(str(e))


def verified_projection(ctx, envelope_path, pub, cg, generation):
    env = json.loads(Path(envelope_path).read_text())
    ledger = ReplayLedger(ctx.state / 'replay.sqlite')
    try:
        proj = verify_envelope(env, pub, ledger, ctx.now, consume=False)
    except (VerificationError, KeyError, TypeError) as e:
        raise Refused(f'envelope:{e}')
    finally:
        ledger.db.close()
    core = {k: v for k, v in proj.items() if k != 'projection_sha256'}
    if proj.get('projection_sha256') != sha256_obj(core):
        raise Refused('projection_sha256_mismatch')
    if proj.get('cgroup_id') != cg:
        raise Refused('projection_cgroup_mismatch')
    if proj.get('generation') != generation:
        raise Refused('projection_generation_mismatch')
    try:
        packed = pack_kernel_projection(proj, ctx.now, ctx.boot)
        row = R.projection_row(packed['key'], packed['value'], cg=cg, generation=generation, boottime_ns=ctx.boot)
    except (KernelABIError, R.RowError, KeyError, TypeError, struct.error) as e:
        raise Refused(f'projection:{e}')
    return env, proj, row


def project_row(ctx, env, pub):
    ledger = ReplayLedger(ctx.state / 'replay.sqlite'); journal = IntentJournal(ctx.state / 'journal.sqlite')
    try:
        tp = TransactionalProjector(public_key_path=pub, ledger=ledger, journal=journal, backend=ProjectionMap(ctx.backend),
                                    verify_envelope=verify_envelope,
                                    pack_kernel_projection=lambda p, n, b: pack_kernel_projection(p, n, ctx.boot))
        return tp.project(env, now_utc=ctx.now, boottime_ns=ctx.boot)
    finally:
        ledger.db.close(); journal.close()


def build_arda_rows(cg, generation, files):
    try:
        rows = [R.measured_row(cg, generation, f['inode'], f['dev'], f['path']) for f in files]
        rows += [R.verity_row(cg, generation, f['alg'], f['digest'], f['path']) for f in files]
    except R.RowError as e:
        raise Refused(str(e))
    return rows


def write_rows(ctx, rows, written):
    for r in rows:
        ctx.backend.update(r.map, r.key, r.value)
        written.append(r)


def rollback(ctx, written):
    for r in reversed(written):
        with contextlib.suppress(Exception):
            ctx.backend.delete(r.map, r.key)


def emit_receipt(ctx, receipt):
    receipt['receipt_sha256'] = sha256_obj(receipt)
    if ctx.dry:
        if getattr(ctx.a, 'receipt_out', None):
            Path(ctx.a.receipt_out).write_text(json.dumps(receipt, indent=1, sort_keys=True))
        print('DRY-RUN receipt (not written):', json.dumps({k: receipt[k] for k in ('cgroup_id', 'generation', 'receipt_sha256')}))
    else:
        ctx.receipts.mkdir(parents=True, exist_ok=True, mode=0o700)
        p = ctx.receipts / f'sophia-{receipt["cgroup_id"]}-g{receipt["generation"]}.json'
        t = p.with_suffix('.tmp'); t.write_text(json.dumps(receipt, indent=1, sort_keys=True)); os.replace(t, p)
        print('receipt', p)
    return receipt


SOPHIA_LEAF_SUFFIX = 'arda.slice/arda-sophia.slice/arda-sophia.service'


def _live_cgroup_ids(root):
    ids = set()
    for dirpath, dirnames, _ in os.walk(root):
        for d in [dirpath] + [os.path.join(dirpath, x) for x in dirnames]:
            try:
                ids.add(os.stat(d).st_ino)
            except OSError:
                pass
    return ids


def stale_sophia_candidates(ctx, cg, rel, receipt_cgs):
    """Cgroup ids that may hold rows left by an earlier FAILED Sophia admit (e.g. the 07:05 run, whose in-cgroup
    bpftool rollback was itself denied by the LSM). Sources: this dedicated Sophia leaf's own id (a previous
    instance inode), plus ids recorded in Sophia admit receipts. Ring0 / forbidden ids are never candidates."""
    cands = set(int(x) for x in receipt_cgs if x is not None)
    if rel and rel.replace('/sys/fs/cgroup/', '').strip('/').endswith(SOPHIA_LEAF_SUFFIX) and hasattr(ctx.backend, 'keys'):
        for m in ('foedus_enrolment', 'active_generation', 'measured_exec', 'foedus_projection'):
            try:
                keys = ctx.backend.keys(m)
            except OSError:
                continue
            for k in keys:
                cands.add(struct.unpack_from('<Q', k)[0])
    cands.discard(cg)
    return {c for c in cands if c not in R.FORBIDDEN_CGROUP_IDS and c > 1}


def cleanup_stale_sophia(ctx, cg, rel, receipt_cgs=()):
    """Delete FOEDUS/ARDA rows of DEAD Sophia cgroups only (id not present as any live cgroup inode).
    Never touches ring0 (3303/3260), the current cgroup, or any live cgroup. Returns list of (map, cgroup)."""
    if not hasattr(ctx.backend, 'keys'):
        return []
    live = _live_cgroup_ids(getattr(ctx.a, 'cgroup_root', None) or R.CGROUP_ROOT)
    removed = []
    for old in sorted(stale_sophia_candidates(ctx, cg, rel, receipt_cgs)):
        if old in live:
            continue
        k8 = struct.pack('<Q', old)
        # Only ids that carry a Sophia FOEDUS row (enrolment or projection) or were recorded by a Sophia receipt.
        recorded = old in set(int(x) for x in receipt_cgs if x is not None)
        has_foedus = ctx.backend.lookup('foedus_enrolment', k8) is not None
        proj_keys = [k for k in ctx.backend.keys('foedus_projection') if struct.unpack_from('<Q', k)[0] == old]
        meas_keys = [k for k in ctx.backend.keys('measured_exec') if struct.unpack_from('<Q', k)[0] == old]
        # A failed admit can leave only measured/verity + active_generation rows (projection never written).
        partial = bool(meas_keys) and ctx.backend.lookup('active_generation', k8) is not None
        if not (recorded or has_foedus or proj_keys or partial):
            continue
        for m in ('foedus_enrolment',):
            if ctx.backend.delete(m, k8):
                removed.append((m, old))
        for k in proj_keys:
            if ctx.backend.delete('foedus_projection', k):
                removed.append(('foedus_projection', old))
        for m in ('measured_exec', 'verity_identity'):
            for k in ctx.backend.keys(m):
                if struct.unpack_from('<Q', k)[0] == old and ctx.backend.delete(m, k):
                    removed.append((m, old))
        if ctx.backend.delete('active_generation', k8):
            removed.append(('active_generation', old))
    return removed


def cmd_admit(a, ctx):
    cg, rel = resolve_cgroup(a, ctx)
    gen = R.u64('generation', a.generation)
    pub = load_pub(a.authority_pub, dry_run=ctx.dry, qual_ok=a.qualification_key_ok)
    files, manifest = load_manifest(a.exec_manifest, gen, offline=a.offline_manifest)
    env, proj, prow = verified_projection(ctx, a.envelope, pub, cg, gen)
    arda = build_arda_rows(cg, gen, files)
    act = R.active_generation_row(cg, gen); enrol = R.enrolment_row(cg)
    if not ctx.dry:
        receipt_cgs = []
        for rp in Path(ctx.receipts).glob('sophia-*.json') if Path(ctx.receipts).is_dir() else []:
            with contextlib.suppress(Exception):
                receipt_cgs.append(json.loads(rp.read_text()).get('cgroup_id'))
        stale = cleanup_stale_sophia(ctx, cg, rel, receipt_cgs)
        if stale:
            print('ADMIT stale dead-cgroup Sophia rows removed:', ', '.join(f'{m}:{c}' for m, c in stale))
    cur = ctx.backend.lookup('active_generation', act.key)
    if cur is not None and cur != act.value:
        raise Refused(f'active_generation_already_set:{struct.unpack("<Q", cur)[0]} (use flip)')
    if ctx.backend.lookup('foedus_enrolment', enrol.key) is not None:
        raise Refused('already_enrolled (retire first, or project/flip)')
    print(f'{"DRY-RUN " if ctx.dry else ""}ADMIT Sophia cgroup={cg} path={rel} generation={gen} files={len(files)} '
          f'boottime_ns={ctx.boot}. Writes, in order:')
    # Order: measured/verity -> projection (verify + write, openssl exec happens HERE, before enforcement arms)
    # -> readback -> enrolment -> active_generation LAST. Enforcement for this cgroup arms at the first of
    # {active_generation row, enrolment row without active_generation}; every map op uses the bpf(2) syscall
    # (no execve), and nothing after cmd_admit returns may exec until systemd execs sophia-sentinel.
    written = []
    try:
        write_rows(ctx, arda, written)
        txn = project_row(ctx, env, pub)
        written.append(prow)
        if ctx.backend.lookup('foedus_projection', prow.key) != prow.value:
            raise Refused('projection_readback_mismatch')
        write_rows(ctx, [enrol], written)
        if cur is None:
            write_rows(ctx, [act], written)
    except BaseException:
        print('ADMIT FAILED: rolling back this run\'s rows (reverse order); cgroup NOT enrolled', file=sys.stderr)
        rollback(ctx, written)
        raise
    rows = arda + [prow, enrol] + ([act] if cur is None else [])
    receipt = {'schema': RECEIPT_SCHEMA, 'action': 'admit', 'cgroup_id': cg, 'cgroup_path': rel, 'generation': gen,
               'principal_id': 1, 'exec_manifest_sha256': sha256_obj(manifest), 'decision_sha256': proj['decision_sha256'],
               'projection_sha256': proj['projection_sha256'], 'txid': txn['txid'], 'expires_at': proj['expires_at'],
               'expires_boottime_ns': struct.unpack_from('<Q', prow.value, 48)[0],
               'rows': [r.as_dict() for r in rows], 'active_generation_written': cur is None, 'mode': 'dry-run' if ctx.dry else 'apply'}
    emit_receipt(ctx, receipt)
    if a.rows_out:
        Path(a.rows_out).write_text(json.dumps([r.as_dict() for r in rows], indent=1))
    print(f'{"DRY-RUN " if ctx.dry else ""}ADMIT_OK cgroup={cg} generation={gen} rows={len(rows)} txid={txn["txid"][:16]}')
    return receipt


def retire_rows(ctx, rec):
    cg = rec['cgroup_id']
    try:
        R.check_cgroup_id(cg)
    except R.RowError as e:
        raise Refused(str(e))
    rows = {m: [] for m in R.MAPS}
    for r in rec['rows']:
        if r['map'] not in R.MAPS:
            raise Refused('receipt_unknown_map')
        k = bytes.fromhex(r['key_hex'])
        if len(k) != R.MAPS[r['map']][1] or struct.unpack_from('<Q', k)[0] != cg:
            raise Refused('receipt_row_not_this_cgroup')
        rows[r['map']].append((k, bytes.fromhex(r['value_hex']) if r.get('value_hex') else None))
    report = []
    for m in R.RETIRE_ORDER:
        for k, v in rows[m]:
            if m == 'active_generation':
                cur = ctx.backend.lookup(m, k)
                if cur is not None and v is not None and cur != v:
                    report.append((m, 'LEFT (holds another generation)')); continue
            report.append((m, 'deleted' if ctx.backend.delete(m, k) else 'absent'))
    return report


def seed_from_receipt(a, ctx, rec):
    """Dry-run without --assume-rows: assume the receipt's rows are live (so the plan shows every delete)."""
    if ctx.dry and not a.assume_rows:
        for r in rec.get('rows', []):
            if r.get('value_hex'):
                ctx.backend.rows[(r['map'], bytes.fromhex(r['key_hex']))] = bytes.fromhex(r['value_hex'])


def cmd_retire(a, ctx):
    rec = json.loads(Path(a.receipt).read_text())
    if rec.get('schema') != RECEIPT_SCHEMA:
        raise Refused('receipt_schema')
    body = {k: v for k, v in rec.items() if k != 'receipt_sha256'}
    if rec.get('receipt_sha256') != sha256_obj(body):
        raise Refused('receipt_sha256_mismatch')
    if a.cgroup_path:
        R.check_cgroup_path(a.cgroup_path, rec['cgroup_id'], root=a.cgroup_root, require_leaf=False)
    seed_from_receipt(a, ctx, rec)
    print(f'{"DRY-RUN " if ctx.dry else ""}RETIRE Sophia cgroup={rec["cgroup_id"]} generation={rec["generation"]}. Deletes, in order:')
    rep = retire_rows(ctx, rec)
    if not ctx.dry:
        p = ctx.receipts / f'sophia-{rec["cgroup_id"]}-g{rec["generation"]}.json'
        if p.is_file():
            os.replace(p, p.with_suffix('.retired.json'))
    print(f'{"DRY-RUN " if ctx.dry else ""}RETIRE_OK', ', '.join(f'{m}:{s}' for m, s in rep))
    return rep


def cmd_project(a, ctx):
    cg, rel = resolve_cgroup(a, ctx)
    gen = R.u64('generation', a.generation)
    pub = load_pub(a.authority_pub, dry_run=ctx.dry, qual_ok=a.qualification_key_ok)
    env, proj, prow = verified_projection(ctx, a.envelope, pub, cg, gen)
    cur = ctx.backend.lookup('active_generation', struct.pack('<Q', cg))
    if not a.pre_flip:
        if cur != struct.pack('<Q', gen):
            raise Refused('generation_is_not_active (use --pre-flip for the next generation)')
        if ctx.backend.lookup('foedus_enrolment', struct.pack('<Q', cg)) is None:
            raise Refused('not_enrolled (use admit)')
    elif cur == struct.pack('<Q', gen):
        raise Refused('pre_flip_generation_already_active')
    print(f'{"DRY-RUN " if ctx.dry else ""}PROJECT cgroup={cg} generation={gen}{" (pre-flip)" if a.pre_flip else ""}:')
    txn = project_row(ctx, env, pub)
    print(f'{"DRY-RUN " if ctx.dry else ""}PROJECT_OK txid={txn["txid"][:16]} expires_boottime_ns={struct.unpack_from("<Q", prow.value, 48)[0]}')
    return txn


def cmd_flip(a, ctx):
    old = json.loads(Path(a.receipt).read_text())
    body = {k: v for k, v in old.items() if k != 'receipt_sha256'}
    if old.get('schema') != RECEIPT_SCHEMA or old.get('receipt_sha256') != sha256_obj(body):
        raise Refused('receipt_invalid')
    seed_from_receipt(a, ctx, old)
    cg, rel = resolve_cgroup(a, ctx)
    if cg != old['cgroup_id']:
        raise Refused('receipt_cgroup_mismatch')
    new, prev = R.u64('generation', a.generation), old['generation']
    if new == prev:
        raise Refused('flip_to_same_generation')
    pub = load_pub(a.authority_pub, dry_run=ctx.dry, qual_ok=a.qualification_key_ok)
    files, manifest = load_manifest(a.exec_manifest, new, offline=a.offline_manifest)
    env, proj, prow = verified_projection(ctx, a.envelope, pub, cg, new)
    arda = build_arda_rows(cg, new, files)
    act_old, act_new = R.active_generation_row(cg, prev), R.active_generation_row(cg, new)
    if ctx.backend.lookup('active_generation', act_new.key) != act_old.value:
        raise Refused('active_generation_not_at_receipt_generation')
    print(f'{"DRY-RUN " if ctx.dry else ""}FLIP cgroup={cg} generation {prev} -> {new}. Writes, in order:')
    written = []
    try:
        write_rows(ctx, arda, written)
        txn = project_row(ctx, env, pub); written.append(prow)
        if ctx.backend.lookup('active_generation', act_new.key) != act_old.value:
            raise Refused('active_generation_changed_underneath')
        ctx.backend.update('active_generation', act_new.key, act_new.value)   # the generation flip
    except BaseException:
        print('FLIP FAILED before the generation flip: rolling back new-generation rows', file=sys.stderr)
        rollback(ctx, written)
        raise
    stale = dict(old, rows=[r for r in old['rows'] if r['map'] not in ('active_generation', 'foedus_enrolment')])
    print('  retiring generation', prev, 'rows:')
    rep = retire_rows(ctx, stale)
    enrol = R.enrolment_row(cg)
    rows = arda + [act_new, prow, enrol]
    receipt = dict({k: v for k, v in old.items() if k != 'receipt_sha256'}, action='flip', generation=new,
                   previous_generation=prev, exec_manifest_sha256=sha256_obj(manifest), decision_sha256=proj['decision_sha256'],
                   projection_sha256=proj['projection_sha256'], txid=txn['txid'], expires_at=proj['expires_at'],
                   expires_boottime_ns=struct.unpack_from('<Q', prow.value, 48)[0], rows=[r.as_dict() for r in rows],
                   active_generation_written=True, mode='dry-run' if ctx.dry else 'apply')
    emit_receipt(ctx, receipt)
    if a.rows_out:
        Path(a.rows_out).write_text(json.dumps([r.as_dict() for r in rows], indent=1))
    print(f'{"DRY-RUN " if ctx.dry else ""}FLIP_OK cgroup={cg} {prev}->{new}', ', '.join(f'{m}:{s}' for m, s in rep))
    return receipt


def cmd_recover(a, ctx):
    ledger = ReplayLedger(ctx.state / 'replay.sqlite'); journal = IntentJournal(ctx.state / 'journal.sqlite')
    try:
        out = txn_recover(journal=journal, ledger=ledger, backend=ProjectionMap(ctx.backend), now_utc=ctx.now)
    finally:
        ledger.db.close(); journal.close()
    print(f'{"DRY-RUN " if ctx.dry else ""}RECOVER_OK', json.dumps(out))
    return out


def parser():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    sub = ap.add_subparsers(dest='cmd', required=True)
    for name in ('admit', 'retire', 'project', 'flip', 'recover'):
        s = sub.add_parser(name)
        m = s.add_mutually_exclusive_group(required=True)
        m.add_argument('--dry-run', action='store_true'); m.add_argument('--apply', action='store_true')
        s.add_argument('--state-dir', default=DEFAULT_STATE)
        s.add_argument('--now', help='dry-run only: UTC verification time')
        s.add_argument('--boottime-ns', type=int, help='dry-run only: CLOCK_BOOTTIME')
        s.add_argument('--qualification-key-ok', action='store_true', help='dry-run only: accept the QUALIFICATION-ONLY key')
        s.add_argument('--assume-rows', help='dry-run only: JSON rows the dry-run backend starts with')
        s.add_argument('--cgroup-path'); s.add_argument('--cgroup-id', type=int)
        s.add_argument('--cgroup-root', default=R.CGROUP_ROOT)
        if name in ('admit', 'project', 'flip'):
            s.add_argument('--generation', type=int, required=True)
            s.add_argument('--envelope', required=True); s.add_argument('--authority-pub', required=True)
        if name in ('admit', 'flip'):
            s.add_argument('--exec-manifest', required=True)
            s.add_argument('--offline-manifest', action='store_true', help='dry-run only: trust manifest inode/dev/digest')
            s.add_argument('--rows-out')
            s.add_argument('--receipt-out', help='dry-run only: write the would-be receipt here')
        if name in ('retire', 'flip'):
            s.add_argument('--receipt', required=True)
        if name == 'project':
            s.add_argument('--pre-flip', action='store_true')
    return ap


def main(argv=None):
    a = parser().parse_args(argv)
    for f in ('offline_manifest', 'rows_out', 'receipt_out'):
        if not hasattr(a, f):
            setattr(a, f, None)
    if (a.assume_rows or a.receipt_out) and a.apply:
        raise Refused('--assume-rows/--receipt-out are dry-run only')
    ctx = Ctx(a)
    try:
        return {'admit': cmd_admit, 'retire': cmd_retire, 'project': cmd_project, 'flip': cmd_flip,
                'recover': cmd_recover}[a.cmd](a, ctx)
    finally:
        ctx.close()


if __name__ == '__main__':
    main()
