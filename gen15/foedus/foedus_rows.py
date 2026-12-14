#!/usr/bin/python3
"""Gen15 FOEDUS/ARDA map-row ABI for Sophia (principal 1). Pure functions: encode, decode, refuse.

Every row the Sophia tooling may write is built here and nowhere else. Sizes are the gen15 BPF struct sizes
(bpf/arda_physical_lsm.foedus-gen15.c), checked against the compiled C in tests/gen15-model/rows_harness.c.

  map (pin under /sys/fs/bpf/arda)  key                                              value
  measured_exec_map                 <QQQI4x  {cgroup, generation, inode, kernel dev}  <I 1
  verity_identity_map               <QQHH64s4x {cgroup, generation, alg, size, digest} <I 1
  active_generation_map             <Q cgroup                                         <Q generation
  foedus_projection_map             <QQQ {cgroup, generation, principal 1}            248 B P1.3 value
  foedus_enrolment_map              <Q cgroup                                         <II {abi 1, flags 1}
"""
import os, struct

PIN_ROOT = '/sys/fs/bpf/arda'
U64 = (1 << 64) - 1
MAPS = {   # logical name -> (pin name, key size, value size)
    'measured_exec': ('measured_exec_map', 32, 4),
    'verity_identity': ('verity_identity_map', 88, 4),
    'active_generation': ('active_generation_map', 8, 8),
    'foedus_projection': ('foedus_projection_map', 24, 248),
    'foedus_enrolment': ('foedus_enrolment_map', 8, 8),
}
WRITE_ORDER = ('measured_exec', 'verity_identity', 'active_generation', 'foedus_projection', 'foedus_enrolment')
RETIRE_ORDER = tuple(reversed(WRITE_ORDER))
PRINCIPAL_SOPHIA = 1
ABI_VERSION = 1
ENROL_FLAGS = 1                       # FOEDUS_ENROL_ENFORCE_EXEC_TOOL
REQUIRED_FLAGS = 7                    # SEALED | MANDOS_VALID | AUTHORITY_VALID
ABSOLUTE_DENY_MASK = 0x2f800          # FOEDUS_ABSOLUTE_DENY_MASK
EXEC_TOOL = 1 << 6                    # FOEDUS_EFFECT_EXEC_TOOL
VERITY_ALGS = {1: 32, 2: 64}          # FS_VERITY_HASH_ALG_SHA256 / SHA512; the only (alg, size) pairs gen15 admits
# Never enrolled, projected or retired by this tooling: 3260 = arda-ring0 (ring0 / gen15 admission scope),
# 3303 = the qualification/postboot cgroup used by the qualified rows, 0/1 = invalid / cgroup root.
FORBIDDEN_CGROUP_IDS = frozenset({0, 1, 3260, 3303})
CGROUP_ROOT = '/sys/fs/cgroup'
RING0_PATH = 'system.slice/arda-ring0.service'
ALLOWED_PARENTS = ('arda.slice/arda-sophia.slice',)
ALLOWED_EXACT = ('system.slice/arda-sophia.service',)
FORBIDDEN_COMPONENTS = ('init.scope', 'user.slice', 'arda-ring0.service', 'arda-ring0.slice')


class RowError(ValueError):
    pass


class Row:
    __slots__ = ('map', 'key', 'value', 'note')

    def __init__(self, m, key, value, note=''):
        if m not in MAPS:
            raise RowError(f'unknown_map:{m}')
        _, ks, vs = MAPS[m]
        if not isinstance(key, bytes) or len(key) != ks:
            raise RowError(f'{m}_key_size')
        if value is not None and (not isinstance(value, bytes) or len(value) != vs):
            raise RowError(f'{m}_value_size')
        self.map, self.key, self.value, self.note = m, key, value, note

    @property
    def pin(self):
        return os.path.join(PIN_ROOT, MAPS[self.map][0])

    def as_dict(self):
        return {'map': self.map, 'pin': self.pin, 'key_hex': self.key.hex(),
                'value_hex': None if self.value is None else self.value.hex(), 'note': self.note}


def u64(name, v, minimum=1):
    if isinstance(v, bool) or not isinstance(v, int):
        raise RowError(f'{name}_not_integer')
    if v < minimum or v > U64:
        raise RowError(f'{name}_out_of_range')
    return v


def check_cgroup_id(cg):
    u64('cgroup_id', cg, minimum=2)
    if cg in FORBIDDEN_CGROUP_IDS:
        raise RowError(f'cgroup_forbidden:{cg}')
    return cg


def kernel_dev(st_dev):
    """Same encoding as the released os_enforcement_service._kernel_device_value (kernel s_dev)."""
    return ((os.major(st_dev) & 0xFFF) << 20) | (os.minor(st_dev) & 0xFFFFF)


def measured_row(cg, generation, inode, kdev, note=''):
    check_cgroup_id(cg); u64('generation', generation); u64('inode', inode)
    u64('dev', kdev)
    if kdev > 0xFFFFFFFF:
        raise RowError('dev_out_of_range')
    return Row('measured_exec', struct.pack('<QQQI4x', cg, generation, inode, kdev), struct.pack('<I', 1), note)


def verity_row(cg, generation, alg, digest, note=''):
    check_cgroup_id(cg); u64('generation', generation)
    if alg not in VERITY_ALGS:
        raise RowError('verity_alg_unsupported')
    if not isinstance(digest, bytes) or len(digest) != VERITY_ALGS[alg]:
        raise RowError('verity_digest_size')
    if digest == bytes(len(digest)):
        raise RowError('verity_digest_zero')
    return Row('verity_identity', struct.pack('<QQHH64s4x', cg, generation, alg, len(digest), digest),
               struct.pack('<I', 1), note)


def active_generation_row(cg, generation):
    check_cgroup_id(cg); u64('generation', generation)
    return Row('active_generation', struct.pack('<Q', cg), struct.pack('<Q', generation), f'generation {generation}')


def enrolment_row(cg):
    check_cgroup_id(cg)
    return Row('foedus_enrolment', struct.pack('<Q', cg), struct.pack('<II', ABI_VERSION, ENROL_FLAGS), 'the flip')


PROJ_VALUE = struct.Struct('<IIQQQQQQ32s32s32s32s32s32s')


def check_projection_row(key, value, *, cg, generation, boottime_ns):
    """Refuse any projection the gen15 kernel would not admit (reasons 1-4), before anything is written."""
    if len(key) != 24 or len(value) != 248:
        raise RowError('projection_size')
    kc, kg, kp = struct.unpack('<QQQ', key)
    if (kc, kg, kp) != (cg, generation, PRINCIPAL_SOPHIA):
        raise RowError('projection_key_mismatch')
    f = PROJ_VALUE.unpack(value)
    abi, flags, allow, deny, absolute, _aa, _ad, expires = f[:8]
    if abi != ABI_VERSION:
        raise RowError('projection_abi')
    if flags & REQUIRED_FLAGS != REQUIRED_FLAGS:
        raise RowError('projection_flags')
    if absolute != ABSOLUTE_DENY_MASK:
        raise RowError('projection_absolute_deny_mask')
    if allow & absolute:
        raise RowError('projection_allow_overlaps_absolute_deny')
    if not allow & EXEC_TOOL or deny & EXEC_TOOL:
        raise RowError('projection_no_exec_tool')
    if expires <= boottime_ns:
        raise RowError('projection_expired')
    for i, h in enumerate(f[8:]):
        if h == bytes(32) and i != 0:
            raise RowError('projection_zero_hash')
    return {'allow_mask': allow, 'deny_mask': deny, 'expires_boottime_ns': expires}


def projection_row(key, value, *, cg, generation, boottime_ns):
    check_cgroup_id(cg); u64('generation', generation)
    meta = check_projection_row(key, value, cg=cg, generation=generation, boottime_ns=boottime_ns)
    return Row('foedus_projection', key, value, f'principal 1, expires_boottime_ns {meta["expires_boottime_ns"]}')


def check_cgroup_path(path, cg=None, *, root=CGROUP_ROOT, require_leaf=True):
    """A dedicated Sophia leaf cgroup only: never ring0, init.scope, user sessions, the root or a shared slice."""
    real = os.path.realpath(path)
    rroot = os.path.realpath(root)
    if not real.startswith(rroot + '/'):
        raise RowError('cgroup_path_outside_cgroupfs')
    rel = real[len(rroot) + 1:]
    parts = rel.split('/')
    for p in parts:
        if p in FORBIDDEN_COMPONENTS or p.startswith(('user-', 'session-')) or p.endswith('.scope'):
            raise RowError(f'cgroup_path_forbidden:{p}')
    if rel == RING0_PATH or 'ring0' in rel:
        raise RowError('cgroup_path_ring0')
    ok = rel in ALLOWED_EXACT or any(rel.startswith(a + '/') and rel.count('/') == a.count('/') + 1
                                      for a in ALLOWED_PARENTS)
    if not ok or not parts[-1].endswith('.service') or 'sophia' not in parts[-1]:
        raise RowError('cgroup_path_not_dedicated_sophia_service')
    if not os.path.isdir(real):
        raise RowError('cgroup_path_missing')
    st_id = os.stat(real).st_ino
    if cg is not None and st_id != cg:
        raise RowError('cgroup_id_path_mismatch')
    ring = os.path.join(rroot, RING0_PATH)
    if os.path.isdir(ring) and os.stat(ring).st_ino == st_id:
        raise RowError('cgroup_is_ring0')
    if require_leaf and any(os.path.isdir(os.path.join(real, d)) for d in os.listdir(real)):
        raise RowError('cgroup_has_children')   # a child cgroup has its own id and would escape enrolment
    return check_cgroup_id(st_id), rel


def decode_row(m, key, value):
    """Human-readable form of a row (dry-run output)."""
    if m == 'measured_exec':
        c, g, i, d = struct.unpack('<QQQI4x', key); return f'cgroup={c} generation={g} inode={i} dev={d:#x}'
    if m == 'verity_identity':
        c, g, a, s, dg = struct.unpack('<QQHH64s4x', key); return f'cgroup={c} generation={g} alg={a} size={s} digest={dg[:s].hex()}'
    if m == 'active_generation':
        return f'cgroup={struct.unpack("<Q", key)[0]}' + ('' if value is None else f' -> generation {struct.unpack("<Q", value)[0]}')
    if m == 'foedus_projection':
        c, g, p = struct.unpack('<QQQ', key); return f'cgroup={c} generation={g} principal={p}'
    if m == 'foedus_enrolment':
        return f'cgroup={struct.unpack("<Q", key)[0]}' + ('' if value is None else ' -> abi=%d flags=%d' % struct.unpack('<II', value))
    raise RowError('unknown_map')
