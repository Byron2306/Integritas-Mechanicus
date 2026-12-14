#!/usr/bin/env python3
"""Run the RELEASE test_arda_bpf_authority.py (+ test_arda_authority_boundary.py) against the released
arda_bpf_authority.py and against the gen15 overlay, each on a private /tmp copy of the release arda_os.
Read-only on /usr/lib/arda (copies only); no bpftool, no root, no network.

  python3 tests/gen15-authority/run_release_authority_tests.py [--release DIR/arda_os]

Known, documented state (14 Dec 2026):
  * the release test predates the release module's removal of EXPECTED_TAG, so it cannot even import its
    constant unmodified (1/8). A TEST-ONLY shim sets EXPECTED_TAG='cdbb44aae863a8f0' in the imported module.
  * with the shim, released module and overlay give the same result: 7/8, the only failure being
    test_wrong_program_tag_is_refused, because the RELEASED module no longer checks tags (not an overlay regression).
Exit 0 iff the overlay's failures are a subset of the released module's failures and both match the known set."""
import argparse, os, shutil, subprocess, sys, tempfile
from pathlib import Path
REPO = Path(__file__).resolve().parents[2]
OVERLAY = REPO / 'gen15/release-overlay/arda_os/backend/services/arda_bpf_authority.py'
DEFAULT = '/usr/lib/arda/releases/campaign-d-6e3159ece165402e/arda_os'
KNOWN_FAIL = {'test_arda_bpf_authority test_wrong_program_tag_is_refused'}
INNER = r'''
import importlib
ok = fail = 0
from backend.services import arda_bpf_authority as _a
if not hasattr(_a, 'EXPECTED_TAG'): _a.EXPECTED_TAG = 'cdbb44aae863a8f0'  # TEST-ONLY shim, see header
for modname in ('backend.tests.test_arda_bpf_authority', 'backend.tests.test_arda_authority_boundary'):
    m = importlib.import_module(modname)
    for n in sorted(k for k in dir(m) if k.startswith('test_')):
        try:
            getattr(m, n)(); ok += 1; print('PASS', modname.split('.')[-1], n)
        except Exception as e:
            fail += 1; print('FAIL', modname.split('.')[-1], n, type(e).__name__, str(e)[:160])
print(f'RESULT pass={ok} fail={fail}')
'''


def run(release, overlay):
    td = Path(tempfile.mkdtemp(prefix='g15-auth-'))
    try:
        dst = td / 'arda_os'
        shutil.copytree(release, dst, ignore=shutil.ignore_patterns('__pycache__', '*.pyc', 'node_modules', '.git'))
        if overlay:
            shutil.copyfile(OVERLAY, dst / 'backend/services/arda_bpf_authority.py')
        p = subprocess.run([sys.executable, '-B', '-c', INNER], cwd=dst, capture_output=True, text=True, timeout=300,
                           env=dict(os.environ, PYTHONPATH=str(dst), PYTHONDONTWRITEBYTECODE='1'))
        out = p.stdout + p.stderr
        fails = {' '.join(l.split()[1:3]) for l in out.splitlines() if l.startswith('FAIL ')}
        res = [l for l in out.splitlines() if l.startswith('RESULT')]
        return fails, (res[-1] if res else 'RESULT ? ' + out.strip()[-300:]), out
    finally:
        shutil.rmtree(td, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser(); ap.add_argument('--release', default=DEFAULT); a = ap.parse_args()
    base_f, base_r, _ = run(a.release, False)
    over_f, over_r, out = run(a.release, True)
    print('released module :', base_r, sorted(base_f))
    print('gen15 overlay   :', over_r, sorted(over_f))
    ok = over_f <= base_f and base_f == KNOWN_FAIL
    print('RELEASE_AUTHORITY_TESTS=' + ('PASS (overlay == released; only the known stale tag test fails)' if ok else 'FAIL'))
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
