#!/usr/bin/env python3
"""Derive g16_collect.py + g16_collect_sim.py from gen15/admission/g15_collect*.py by exact-count edits.

    python3 make_g16_collect.py [--check] [--src <dir>]
"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
GEN15_DIR = HERE.parent.parent / "gen15/admission"

COLLECT = [
    ('"""GEN15 single-process quorum collector (generated from g14_collect.py by make_g15_collect.py).',
     '"""GEN16 single-process quorum collector (generated from g15_collect.py by make_g16_collect.py).', 1),
    ('PREP = HOME / "arda-gen15-prep"', 'PREP = HOME / "arda-gen16-prep"', 1),
    ('os.environ.get("G15_COLLECT_OUT"', 'os.environ.get("G16_COLLECT_OUT"', 1),
    ('os.environ.get("G15_WITNESS_REPO", str(HOME / "arda-gen15-work/arda-pq-witnesses"))',
     'os.environ.get("G16_WITNESS_REPO", str(HOME / "arda-gen16-work/arda-pq-witnesses-collector"))', 1),
    ('APPROVAL = Path("/etc/arda/gen15-admission")', 'APPROVAL = Path("/etc/arda/gen16-admission")', 1),
    ('LAUNCHER = "/usr/local/libexec/arda/gen15-host-bootstrap.py"',
     'LAUNCHER = "/usr/local/libexec/arda/gen16-host-bootstrap.py"', 1),
    ('"ARDA-Gen15-Collector"', '"ARDA-Gen16-Collector"', 2),
    ('"GEN15_HOST_ACTIVATION_COMMITTED"', '"GEN16_HOST_ACTIVATION_COMMITTED"', 1),
    ("=== GEN15 collector timing", "=== GEN16 collector timing", 1),
    ("import g15_collect_sim as sim", "import g16_collect_sim as sim", 1),
    ("LIVE ACTIVATION of gen15 on the running ring0.", "LIVE ACTIVATION of gen16 on the running ring0.", 1),
    ('schema="arda.gen15.collector_state.v1"', 'schema="arda.gen16.collector_state.v1"', 1),
    ("then: g15_collect.py ready --state", "then: g16_collect.py ready --state", 1),
    ('"G15_COLLECT_REFUSED ', '"G16_COLLECT_REFUSED ', 1),
]

SIM = [
    ('"""Offline rehearsal world for g15_collect.py (generated from g14_collect_sim.py by make_g15_collect.py).',
     '"""Offline rehearsal world for g16_collect.py (generated from g15_collect_sim.py by make_g16_collect.py).', 1),
    ("import g15_collect as collector", "import g16_collect as collector", 1),
    ('prefix="g15-rehearse-"', 'prefix="g16-rehearse-"', 1),
]


def gen(src: Path, edits):
    t = src.read_text()
    for old, new, n in edits:
        c = t.count(old)
        if c != n:
            raise SystemExit(f"{src.name}: expected {n} x {old[:60]!r}, found {c}")
        t = t.replace(old, new)
    return t


def main():
    a = sys.argv[1:]
    src = Path(a[a.index("--src") + 1]) if "--src" in a else GEN15_DIR
    out = {
        "g16_collect.py": gen(src / "g15_collect.py", COLLECT),
        "g16_collect_sim.py": gen(src / "g15_collect_sim.py", SIM),
    }
    if "--check" in a:
        stale = [n for n, t in out.items() if not (HERE / n).exists() or (HERE / n).read_text() != t]
        print("G16_COLLECT_CURRENT" if not stale else "G16_COLLECT_STALE " + " ".join(stale))
        return 1 if stale else 0
    for n, t in out.items():
        (HERE / n).write_text(t)
    print("G16_COLLECT_GENERATED", " ".join(out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
