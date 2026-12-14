#!/usr/bin/env python3
"""Offline test of the gen15 arda_bpf_authority.py overlay with synthetic bpftool JSON (no bpftool, no root)."""
import importlib.util, os, sys, tempfile
p = sys.argv[1]
spec = importlib.util.spec_from_file_location('auth', p); A = importlib.util.module_from_spec(spec); spec.loader.exec_module(A)
ARDA = {n: 10 + i for i, n in enumerate(A.PINS)}; G15 = {n: 50 + i for i, n in enumerate(A.GEN15_PINS)}
def run(progs, links, with_gen15_pins):
    root = tempfile.mkdtemp()
    ids = dict(ARDA, **(G15 if with_gen15_pins else {}))
    for n in ids: open(os.path.join(root, n), 'w').close()
    def fake(*args):
        if args[:2] == ('prog', 'show'): return progs
        if args[:2] == ('link', 'show'): return links
        if args[:3] == ('map', 'show', 'pinned'): return {'id': ids[os.path.basename(args[3])]}
        raise ValueError(args)
    A._read_json = fake
    return A.verify_attachment(root)
g14_maps = [ARDA[n] for n in A.PROGRAM_MAP_PINS]
g15_maps = [ARDA[n] for n in A.PINS] + list(G15.values())
P32 = dict(type='lsm', name='arda_sovereign_ignition', id=32, tag='cdbb44aae863a8f0', map_ids=g14_maps)
P90 = dict(type='lsm', name='arda_sovereign_ignition', id=90, tag='gen15', map_ids=g15_maps)
L3 = dict(id=3, prog_id=32, prog_type='lsm', attach_type='lsm_mac'); L9 = dict(id=9, prog_id=90, prog_type='lsm', attach_type='lsm_mac')
fails = 0
def check(name, ev, want_prog):
    global fails
    got = ev['program_id'] if ev['verified'] else None
    print(('PASS' if got == want_prog else 'FAIL'), name, ev['reason'], got, ev.get('program_generation'))
    fails += got != want_prog
check('gen14 only (today, no gen15 pins)', run([P32], [L3], False), 32)
check('gen14 only, gen15 pins present (stacking prep)', run([P32], [L3], True), 32)
check('stacked gen14 + gen15: gen15 identity preferred', run([P32, P90], [L3, L9], True), 90)
check('gen15 only (after gen15 boot)', run([P90], [L9], True), 90)
check('gen15 program without its pins is rejected', run([P90], [L9], False), None)
bad = dict(P90, map_ids=g15_maps + [999])
check('gen15 program with an extra unrelated map is rejected', run([bad], [L9], True), None)
part = dict(P90, map_ids=g15_maps[:-1])
check('gen15 program with a missing map is rejected', run([part], [L9], True), None)
check('gen15 program without a link is rejected', run([P90], [], True), None)
print('AUTHORITY_OVERLAY_TEST=' + ('PASS' if not fails else 'FAIL')); sys.exit(1 if fails else 0)
