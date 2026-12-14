#!/usr/bin/python3
"""Generate g15_collect.py / g15_collect_sim.py from the gen14 collector (~/arda-gen13-prep/g14_collect*.py).

    python3 make_g15_collect.py [--src ~/arda-gen13-prep] [--check]

Exact-string substitutions with exact counts (aborts on drift). The collector LOGIC is unchanged: the
same 120 s R13 window, stage guards, ready-first GitHub runs, offline --rehearse world. What moves:
host approval dir / launcher / status strings to gen15, the witness repo to a PATCHED gen15 checkout
(G15_WITNESS_REPO, default ~/arda-gen15-work/arda-pq-witnesses), output to ~/arda-gen15-prep/out.
GitHub workflow, environment and artifact names (arda-gen14-permit.yml, arda-gen14-permit-authority,
arda-gen14-admission-permit-*) are infrastructure identities and stay as they are.
The generated files are committed next to this script; rerun --check to prove they are current."""
import sys
from pathlib import Path
HERE = Path(__file__).resolve().parent
COLLECT = [
 ('"""GEN14 single-process quorum collector (G, 7 Dec 2026).', '"""GEN15 single-process quorum collector (generated from g14_collect.py by make_g15_collect.py).', 1),
 ('PREP = HOME / "arda-gen13-prep"', 'PREP = HOME / "arda-gen15-prep"', 1),
 ('os.environ.get("G14_COLLECT_OUT", str(PREP / "out"))', 'os.environ.get("G15_COLLECT_OUT", str(PREP / "out"))', 1),
 ('REPO_DEFAULT = HOME / "arda-gen14-work/arda-pq-witnesses"',
  'REPO_DEFAULT = Path(os.environ.get("G15_WITNESS_REPO", str(HOME / "arda-gen15-work/arda-pq-witnesses")))', 1),
 ('APPROVAL = Path("/etc/arda/gen14-admission")', 'APPROVAL = Path("/etc/arda/gen15-admission")', 1),
 ('LAUNCHER = "/usr/local/libexec/arda/gen14-host-bootstrap.py"', 'LAUNCHER = "/usr/local/libexec/arda/gen15-host-bootstrap.py"', 1),
 ('"ARDA-Gen14-Collector"', '"ARDA-Gen15-Collector"', 2),
 ('"GEN14_HOST_ACTIVATION_COMMITTED"', '"GEN15_HOST_ACTIVATION_COMMITTED"', 1),
 ('=== GEN14 collector timing', '=== GEN15 collector timing', 1),
 ('import g14_collect_sim as sim', 'import g15_collect_sim as sim', 1),
 ('LIVE ACTIVATION of gen14 on the running ring0.', 'LIVE ACTIVATION of gen15 on the running ring0.', 1),
 ('schema="arda.gen14.collector_state.v1"', 'schema="arda.gen15.collector_state.v1"', 1),
 ('then: g14-70-collect.py ready --state', 'then: g15_collect.py ready --state', 1),
 ('"G14_COLLECT_REFUSED ', '"G15_COLLECT_REFUSED ', 1),
]
SIM = [
 ('"""Offline rehearsal world for g14-70-collect.py (G, 7 Dec 2026).', '"""Offline rehearsal world for g15_collect.py (generated from g14_collect_sim.py by make_g15_collect.py).', 1),
 ('import g14_collect as collector', 'import g15_collect as collector', 1),
 ('prefix="g14-rehearse-"', 'prefix="g15-rehearse-"', 1),
]


def gen(src, edits):
    t = src.read_text()
    for old, new, n in edits:
        c = t.count(old)
        if c != n:
            raise SystemExit(f'{src.name}: expected {n} x {old[:50]!r}, found {c}')
        t = t.replace(old, new)
    return t


def main():
    a = sys.argv[1:]
    src = Path(a[a.index('--src') + 1]) if '--src' in a else Path.home() / 'arda-gen13-prep'
    out = {'g15_collect.py': gen(src / 'g14_collect.py', COLLECT), 'g15_collect_sim.py': gen(src / 'g14_collect_sim.py', SIM)}
    if '--check' in a:
        stale = [n for n, t in out.items() if not (HERE / n).exists() or (HERE / n).read_text() != t]
        print('G15_COLLECT_CURRENT' if not stale else 'G15_COLLECT_STALE ' + ' '.join(stale)); return 1 if stale else 0
    for n, t in out.items():
        (HERE / n).write_text(t)
    print('G15_COLLECT_GENERATED', ' '.join(out))


if __name__ == '__main__':
    raise SystemExit(main())
