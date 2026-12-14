#!/usr/bin/env python3
"""Compare gen15 decision-model output with live gen14 and the P3.1E3 qualification object.
Usage: compare.py equiv g14.txt g15.txt   |   compare.py foedus g14.txt g15.txt qual.txt"""
import sys
FOEDUS_NO_ARDA_SCOPE, FOEDUS_BAD_ENROLMENT = 6 + 1, 6
def rows(p):
    with open(p) as f:
        for line in f:
            a, b, c = line.rstrip('\n').split(' | ')
            yield a, b, c
def arda(b):  # ret, deny_count, last_deny_event, task-storage
    return b
def main():
    mode = sys.argv[1]
    fails = 0; n = 0; stats = {}
    def bad(msg):
        nonlocal fails
        fails += 1
        if fails <= 10: print('MISMATCH', msg)
    its = [rows(p) for p in sys.argv[2:]]
    for tup in zip(*its):
        n += 1
        (k14, b14, _), (k15, b15, f15) = tup[0], tup[1]
        if k14 != k15: print('FAIL case enumeration differs'); return 1
        r14 = int(b14.split()[0][4:]); r15 = int(b15.split()[0][4:])
        if r15 == 0 and r14 != 0: bad('gen15 admits what gen14 denies: ' + k15)   # stacking monotonicity
        if mode == 'equiv':
            if b14 != b15 or f15 != 'f=0,0': bad(k15 + ' | g14 ' + b14 + ' | g15 ' + b15 + ' ' + f15)
            continue
        kq, bq, _ = tup[2]
        en = int(k15.split(' en=')[1].split()[0]); st = int(k15.split(' st=')[1].split()[0]); ag = int(k15.split(' ag=')[1].split()[0])
        fcount, freason = map(int, f15[2:].split(','))
        if en == 0:   # valid FOEDUS enrolment == qualification gate selected
            if st == 3 and ag == 0 and r14 == 0:   # scoped_strict, cgroup outside ARDA scope (gen14 would admit)
                exp_b = b14.replace('ret=0', 'ret=-1', 1)
                if not (b15 == exp_b and fcount == 1 and freason == FOEDUS_NO_ARDA_SCOPE): bad('no-scope ' + k15 + ' ' + b15 + ' ' + f15)
                stats['no_arda_scope_deny'] = stats.get('no_arda_scope_deny', 0) + 1
            elif st == 3 and ag == 0:   # lockdown/redline already denied in gen14: identical ARDA veto, FOEDUS silent
                if b15 != b14 or fcount != 0: bad('no-scope-veto ' + k15 + ' g14 ' + b14 + ' g15 ' + b15 + ' ' + f15)
            elif b15 != bq: bad(k15 + ' | qual ' + bq + ' | g15 ' + b15)
            else:
                key = 'foedus_admit' if r15 == 0 and r14 == 0 and st in (2, 3) and ag >= 2 else None
                if key: stats[key] = stats.get(key, 0) + 1
                if r15 != 0 and r14 == 0: stats['foedus_or_concordia_deny'] = stats.get('foedus_or_concordia_deny', 0) + 1
        else:         # malformed enrolment row: fail closed wherever gen14 would admit under strict modes
            if r14 == 0 and st in (2, 3) and r15 == 0: bad('malformed enrolment admitted ' + k15)
            if r14 == 0 and st in (2, 3):
                exp_b = b14.replace('ret=0', 'ret=-1', 1)
                if not (b15 == exp_b and fcount == 1 and freason in (FOEDUS_BAD_ENROLMENT, FOEDUS_NO_ARDA_SCOPE)): bad('bad-enrol ' + k15 + ' ' + b15 + ' ' + f15)
                stats['bad_enrolment_deny'] = stats.get('bad_enrolment_deny', 0) + 1
            elif b15 != b14 or fcount != 0: bad('bad-enrol non-strict ' + k15 + ' g14 ' + b14 + ' g15 ' + b15)
    print('CASES=%d MISMATCHES=%d %s' % (n, fails, ' '.join('%s=%d' % kv for kv in sorted(stats.items()))))
    if mode == 'foedus' and not stats.get('foedus_admit'): print('FAIL vacuous: no lawful FOEDUS admission case'); return 1
    return 1 if fails else 0
sys.exit(main())
