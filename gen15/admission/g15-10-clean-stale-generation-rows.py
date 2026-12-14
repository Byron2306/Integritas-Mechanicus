#!/usr/bin/python3
"""g15-10 (ROOT) — count, and optionally delete, ARDA map rows that belong to cgroups that no longer exist.

Why: post_boot_valinor_gate.py (arda-valinor-postboot.timer, every 5 min) runs in a fresh service cgroup each
time and _mirror_active_generation_for_current_cgroup() inserts active_generation_map[that cgroup] = 14 plus
measured_exec rows for it, and never deletes them. active_generation_map is a HASH with max_entries 1024, so
on boot 09a9bf12 (10 Dec 07:12 SAST) it filled at about Sun 13 Dec 20:38 SAST; since then every postboot run
fails with "[Errno 7] Failed to project active generation 14" (E2BIG). A full map also blocks any NEW
active_generation row: Sophia's enrolment and the gen15 headroom preflight. Run this before any enrolment or
activation.

Safety: a dead cgroup's id is never reused within a boot (cgroup v2 ids are 64-bit, monotonic), so a row keyed
by a dead cgroup id is unreachable by the kernel — deleting it changes no decision. A row is deleted only if its
cgroup id is absent from a fresh walk of /sys/fs/cgroup taken AFTER the map dump, and never the live ring0 scope.
Rows for live cgroups (ring0, arda services, user sessions) are kept.

  sudo python3 g15-10-clean-stale-generation-rows.py --count         read-only: rows / max / live / stale per map
  sudo python3 g15-10-clean-stale-generation-rows.py                 read-only dry run: lists stale keys
  sudo python3 g15-10-clean-stale-generation-rows.py --apply         deletes stale active_generation rows
  sudo python3 g15-10-clean-stale-generation-rows.py --apply --include-measured   also stale measured_exec/verity rows

Uses only /usr/sbin/bpftool (map dump / map show / map delete). Never writes state, policy, lockdown or deny maps.
The leak refills ~1 row per 5 min until the gate is fixed (FINDINGS-20261214.md) or the timer is stopped."""
import json, os, struct, subprocess, sys
BPFTOOL = '/usr/sbin/bpftool'
PIN = '/sys/fs/bpf/arda'
RING = '/sys/fs/cgroup/system.slice/arda-ring0.service'
MAPS = {'active_generation_map': 'u64', 'measured_exec_map': 'struct', 'verity_identity_map': 'struct'}


def bt(*a, js=True):
    p = subprocess.run([BPFTOOL, *(['-j'] if js else []), *a], capture_output=True, text=True, timeout=120)
    if p.returncode != 0:
        raise SystemExit(f'bpftool {" ".join(a)} failed: {p.stderr.strip()[:300]}')
    return json.loads(p.stdout) if js else p.stdout


def key_bytes(entry, kind):
    k = entry.get('key')
    if isinstance(k, list):
        return bytes(int(x, 16) for x in k)
    f = entry.get('formatted', {}).get('key', k)
    if kind == 'u64' and isinstance(f, int):
        return struct.pack('<Q', f)
    return None


def live_cgroups():
    ids = set()
    for root, dirs, _ in os.walk('/sys/fs/cgroup'):
        try: ids.add(os.stat(root).st_ino)
        except FileNotFoundError: pass
    return ids


def main():
    apply = '--apply' in sys.argv; count = '--count' in sys.argv; measured = '--include-measured' in sys.argv
    if os.geteuid() != 0:
        raise SystemExit('run as root (reads pinned maps)')
    dumps = {}
    for name, kind in MAPS.items():
        info = bt('map', 'show', 'pinned', f'{PIN}/{name}')
        dumps[name] = (info, bt('map', 'dump', 'pinned', f'{PIN}/{name}'))
    live = live_cgroups()                                  # taken AFTER the dumps
    ring = os.stat(RING).st_ino
    report = {}
    for name, (info, rows) in dumps.items():
        stale, unparsed = [], 0
        for e in rows:
            kb = key_bytes(e, MAPS[name])
            if kb is None or len(kb) < 8: unparsed += 1; continue
            cg = struct.unpack_from('<Q', kb, 0)[0]
            if cg not in live and cg != ring:
                stale.append((cg, kb))
        report[name] = dict(rows=len(rows), max_entries=info.get('max_entries'), stale=len(stale),
                            stale_distinct_cgroups=len({c for c, _ in stale}), unparsed=unparsed, _stale=stale)
    ag = {cg for cg, _ in report['active_generation_map']['_stale']}
    print(json.dumps(dict(ring0_scope=ring, live_cgroups=len(live), ring0_row_present=any(
        struct.unpack_from('<Q', key_bytes(e, 'u64'), 0)[0] == ring for e in dumps['active_generation_map'][1] if key_bytes(e, 'u64')),
        maps={k: {x: y for x, y in v.items() if not x.startswith('_')} for k, v in report.items()}), indent=1))
    if count:
        return 0
    if not apply:
        print('DRY RUN. stale active_generation cgroup ids (first 20):', sorted(ag)[:20])
        print('re-run with --apply to delete them' + ('' if measured else ' (add --include-measured for measured_exec/verity rows)'))
        return 0
    targets = ['active_generation_map'] + (['measured_exec_map', 'verity_identity_map'] if measured else [])
    done = {}
    for name in targets:
        n = 0
        for cg, kb in report[name]['_stale']:
            p = subprocess.run([BPFTOOL, 'map', 'delete', 'pinned', f'{PIN}/{name}', 'key', 'hex', *[f'{b:02x}' for b in kb]],
                               capture_output=True, text=True, timeout=30)
            if p.returncode == 0: n += 1
            else: print('delete failed', name, cg, p.stderr.strip()[:160])
        done[name] = n
    print(json.dumps(dict(G15_STALE_ROWS_DELETED=done), indent=1))
    after = bt('map', 'dump', 'pinned', f'{PIN}/active_generation_map')
    print(f'active_generation_map rows after: {len(after)}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
