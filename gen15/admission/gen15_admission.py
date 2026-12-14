#!/usr/bin/python3
"""gen15 admission tool (byron; no root, no network, no spend in every mode below).

  python3 gen15_admission.py pins              gen15 generation/hash pins and where each is enforced
  python3 gen15_admission.py verify-artifacts  recompute the pinned build/source/overlay hashes in this repo
  python3 gen15_admission.py derive            read-only derivable values for the draft (boot, scope, prior, restore)
  python3 gen15_admission.py selftest [--keep] full offline dry run of the chain (see below)
  python3 gen15_admission.py plan              the ordered ROOT/byron command list (prints only)

selftest = everything that can be proven without root or a provider:
  1 artifact pins match build-art / sources;
  2 the witness transform applies to a private copy of the reviewed gen14 tree (branch/HEAD checked);
  3 the patched tree's unit tests with the sealed rehearsal request installed (all gen14 literals ported):
    a) nothing fails beyond the unpatched baseline except tests bound to the recorded R13 fixture's boot;
    b) on a variant whose request carries that fixture boot id, nothing fails beyond the baseline;
  4 g15-40 --rehearsal: request sealed from the draft + gen14 manifest relabelled gen15, validated by the
    gen15 proposal.validate_request (574 artifacts, 137 entries, object binding, generation 15);
  5 g15-41 + g15-45: approved context checked by the gen15 admission_context; permit issued with a
    DISPOSABLE Ed25519 key by the patched signer and accepted by the gen15 host verifier; expired/future/
    other-scope/gen14-plan permits refused, and the signer refuses gen14 plans;
  6 g15_collect.py is current vs the gen14 collector, and 'collect --rehearse' runs the full offline
    capture -> 3 votes -> certificate -> Rekor -> permit -> activation world with the gen15 request;
  7 the audit hook refuses any network use and any write outside the temp dir for steps 4-5.
Nothing touches /etc/arda, /var/lib/arda, /usr/lib/arda, /sys/fs/bpf, a CF leaf, Rekor or GitHub."""
import json, os, subprocess, sys, tempfile, time
from pathlib import Path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gen15_common as c

ENFORCED = {
    'generation 15 / prior 12 / boot 12': 'arda_quorum/generation.py (proposal, production_admission, preflight), gen14_permit_authority TARGET/PRIOR_GENERATION',
    'artifacts 574 / entries 137': 'arda_quorum/generation.py -> proposal.validate_request',
    'object ca9aac7a…': 'generation.TARGET_OBJECT_SHA256 -> preflight host_target_bpf_not_attached; g15-30 receipt; draft candidate_object_sha256',
    'sealed request sha': 'generation.REVIEWED_REQUEST_SHA256 (PENDING until g15-40; g15-55 sets it)',
    'CF stage generation 15': 'cloudflare/release-config.mjs expected.generation===15 (gen15/witness-renewal/cf-gen15.patch)',
}


def cmd_pins(_):
    print(json.dumps(dict(generation=c.GEN, pins={k: v[1] for k, v in c.PINS.items()}, release_dir=c.RELEASE_DIR,
                          approval_dir=str(c.APPROVAL), cutover_receipt=c.CUTOVER_RECEIPT, enforced_by=ENFORCED), indent=1))


def cmd_verify(_):
    rows = c.verify_artifacts()
    for k, r in rows.items(): print(('PASS' if r['ok'] else 'FAIL'), k, r['actual'][:16], r['path'])
    return 0 if all(r['ok'] for r in rows.values()) else 1


def derive():
    r = c.restore_receipt()
    return dict(boot_id=c.boot_id(), ring0_scope=c.ring_scope(), restore=r,
                prior_generation=r['generation'],
                restore_matches_live=(r['boot_id'] == c.boot_id() and r['scope'] == c.ring_scope()),
                predecessor_request_sha256=c.sha((c.APPROVAL_G14 / 'reviewed-request.json').read_bytes()),
                current_enrollment_sha256=json.loads((c.APPROVAL_G14 / 'approved-context.json').read_bytes())['enrollment_sha256'])


def cmd_derive(_): print(json.dumps(derive(), indent=1))


# Every gen14 literal in the witness tests is ported by make_witness_gen15.TEST_EDITS, so no failure is
# excused by name. The only tests allowed to fail against the REHEARSAL request beyond the pre-existing baseline
# are those whose recorded R13 capture fixture is bound to the boot it was recorded on (tests/test_r13_bridge);
# they must then pass on a variant copy whose request carries that fixture boot id (step 3b).
R13_FIXTURE_SCRIPT = r"""
import sys,json,re,glob,os
sys.path[:0]=['tests','.']
import test_r13_bridge as m
m.R13BridgeTests.setUpClass()
ids=sorted(set(re.findall(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}',json.dumps(m.R13BridgeTests.capture))))
print(json.dumps(ids))
"""


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def cmd_selftest(a):
    results = []
    def step(name, ok, detail=''):
        results.append((name, ok)); print(('PASS ' if ok else 'FAIL ') + name + (('  ' + detail) if detail else ''), flush=True)
    rows = c.verify_artifacts(); step('artifact pins', all(r['ok'] for r in rows.values()), ','.join(k for k, r in rows.items() if not r['ok']))
    td = Path(tempfile.mkdtemp(prefix='g15-selftest-'))
    proposal, admission, code = c.gen15_code(td)
    step('witness transform on a private copy', (code / 'arda_quorum/generation.py').exists(), str(code))
    # 3. seal the REHEARSAL request first, install it in the private copy as the gen15 staging input with
    #    its sha as REVIEWED_REQUEST_SHA256 (what g15-55 does with the real sealed request), then run the
    #    patched tree's tests and compare with an unpatched private copy.
    now = int(time.time())
    staged = c.rehearsal_manifest(now)
    raw, b = c.build_request(proposal, c.DRAFT.read_bytes(), staged, boot=c.boot_id(), scope=staged['cgroup_kernel_id'], now=now)
    step('g15-40 --rehearsal: gen15 request sealed and validated', b['generation'] == 15 and b['manifest_id'] == staged['manifest_id'],
         f"sha={c.sha(raw)[:16]} manifest={b['manifest_id']} artifacts={len(json.loads(raw)['deployment']['artifacts'])}")
    (td / 'g15-request.REHEARSAL.json').write_bytes(raw)
    (code / 'inputs/generation15-staging-request.json').write_bytes(raw)
    mk = c.load_maker()
    _, src_mismatch = mk.regenerate_sources(code, raw, c.OVERLAY_FILE, strict=False)   # 27 files; reviewed tree's own
    # gen14-lineage entries do not match the request (as in the unpatched baseline); g15-60 is strict on the deployed lineage
    gp = code / 'arda_quorum/generation.py'
    gp.write_text(gp.read_text().replace('"PENDING_SEALED_GEN15_REQUEST_SHA256"', '"' + c.sha(raw) + '"'))
    import shutil
    def failing(path):
        t = run([sys.executable, '-m', 'unittest', 'discover', '-s', 'tests'], cwd=path, timeout=600)
        ran = [l for l in t.stderr.splitlines() if l.startswith('Ran ')]
        return sorted({l.split(' (')[1].split(')')[0] for l in t.stderr.splitlines() if l.startswith(('FAIL:', 'ERROR:')) and ' (' in l}), (ran[-1] if ran else '?')
    fails, ran = failing(code)
    base = td / 'base'; shutil.copytree(c.WITNESS_SRC, base, symlinks=True, ignore=shutil.ignore_patterns('.git', '__pycache__', '*.pyc'))
    bfails, bran = failing(base)
    # 3b. variant: same request with the R13 fixture's boot id (re-sealed, re-pinned) on a second private copy
    fx = run([sys.executable, '-c', R13_FIXTURE_SCRIPT], cwd=code, timeout=120)
    ids = json.loads(fx.stdout.strip().splitlines()[-1]) if fx.returncode == 0 else []
    vfails, vran = ['R13_FIXTURE_BOOT_UNREADABLE'], '?'
    if len(ids) == 1:
        var = td / 'variant'; shutil.copytree(code, var, ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
        vreq = json.loads(raw); vreq['boot_id'] = ids[0]
        sys.path.insert(0, str(code)); from arda_quorum.quorum import canonical as _canon; sys.path.pop(0)
        vraw = _canon(vreq) + b'\n'
        (var / 'inputs/generation15-staging-request.json').write_bytes(vraw)
        mk.regenerate_sources(var, vraw, c.OVERLAY_FILE, strict=False)
        vg = var / 'arda_quorum/generation.py'; vg.write_text(vg.read_text().replace(c.sha(raw), c.sha(vraw)))
        vfails, vran = failing(var)
    extra = sorted(set(fails) - set(bfails))
    unexplained = sorted(set(extra) & set(vfails))
    vnew = sorted(set(vfails) - set(bfails))
    (td / 'witness-test-failures.json').write_text(json.dumps(dict(patched=fails, baseline=bfails, variant_fixture_boot=vfails,
        r13_fixture_boot=ids, patched_only=extra, unexplained=unexplained, variant_new=vnew), indent=1))
    step('patched witness tests (rehearsal request): every failure beyond baseline is the R13 fixture boot binding', not unexplained,
         f"{ran}; baseline failing={len(bfails)}; patched-only={extra}; unexplained={unexplained}")
    step('patched witness tests (variant, R13 fixture boot): no failure beyond baseline', not vnew,
         f"{vran}; fixture boot={ids}; failing={len(vfails)}; beyond baseline={vnew}")
    c.offline_guard([td, tempfile.gettempdir()])
    pt = c.permit_tool(code)
    ctx = json.loads((c.APPROVAL_G14 / 'approved-context.json').read_bytes())
    res = c.rehearse_permit(admission, pt, raw, enrollment_sha256=ctx['enrollment_sha256'])
    step('g15-41/45: context + disposable-key permit accepted, negatives refused', len(res['checks']) == 8, ', '.join(res['checks']))
    try:
        open('/etc/arda/gen15-admission/should-not-exist', 'w')
        step('offline guard refuses /etc writes', False)
    except PermissionError:
        step('offline guard refuses /etc writes', True)
    try:
        import socket; socket.create_connection(('127.0.0.1', 9), timeout=1)
        step('offline guard refuses network', False)
    except PermissionError:
        step('offline guard refuses network', True)
    except OSError as e:
        step('offline guard refuses network', False, repr(e))
    # 6. collector (separate process: own guard, uses the patched tree)
    chk = run([sys.executable, str(c.HERE / 'make_g15_collect.py'), '--check'])
    step('g15_collect.py generated from the current gen14 collector', chk.returncode == 0, chk.stdout.strip())
    env = dict(os.environ, G15_COLLECT_OUT=str(td / 'collect-out'))
    col = run([sys.executable, str(c.HERE / 'g15_collect.py'), '--repo', str(code), 'collect', '--rehearse',
               '--request', str(td / 'g15-request.REHEARSAL.json'), '--stop-before', 'activate'], env=env, timeout=900)
    tail = (col.stdout + col.stderr).strip().splitlines()[-3:]
    step('g15_collect collect --rehearse --stop-before activate (offline world)', col.returncode == 0, ' | '.join(tail)[:400])
    col2 = run([sys.executable, str(c.HERE / 'g15_collect.py'), '--repo', str(code), 'collect', '--rehearse',
                '--request', str(td / 'g15-request.REHEARSAL.json')], env=env, timeout=900)
    tail2 = (col2.stdout + col2.stderr).strip().splitlines()[-3:]
    step('g15_collect collect --rehearse through guest activation (offline world)', col2.returncode == 0, ' | '.join(tail2)[:400])
    ok = all(r for _, r in results)
    print(f"GEN15_ADMISSION_SELFTEST={'PASS' if ok else 'FAIL'} ({sum(r for _, r in results)}/{len(results)})")
    if not a.keep: shutil.rmtree(td, ignore_errors=True)
    else: print('kept', td)
    return 0 if ok else 1


PLAN = """ordered gen15 admission (see ROOT-RUNBOOK-GEN15.md for the exact commands and gates)
 W  witness renewal (epoch 2, before 16 Dec 14:52 SAST or any time after; spends CF leaf 7)
 I  install release dir + checker overlay (ROOT)                     runbook C1-C3
 X  live cutover: stack gen15 links, write receipt (ROOT)            runbook C4 + g15-30
 G4 build+stage gen15 manifest (ROOT)                                 g15-22
 6a seal request (byron)                                              g15-40 --manifest
 6b context (byron)                                                   g15-41
 R  runtime package (byron) + install (ROOT)                          g15-55, runbook B4
 6d approval dir (ROOT)                                               g15-50
 P  provider rebind: CF config (gen15 stage), HF/GitHub configs       runbook B5
 7  collect: predispatch -> ready -> collect --activate  NEEDS BYRON'S GO (CF leaf 8, one Rekor entry)
 8  checkpoint (ROOT, read-only)                                      gen15-host-bootstrap.py checkpoint"""


def main():
    import argparse
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest='cmd', required=True)
    sub.add_parser('pins'); sub.add_parser('verify-artifacts'); sub.add_parser('derive'); sub.add_parser('plan')
    s = sub.add_parser('selftest'); s.add_argument('--keep', action='store_true')
    a = ap.parse_args()
    if os.geteuid() == 0:
        raise SystemExit('gen15_admission.py runs as byron, never root')
    return {'pins': cmd_pins, 'verify-artifacts': cmd_verify, 'derive': cmd_derive, 'selftest': cmd_selftest,
            'plan': lambda _: print(PLAN)}[a.cmd](a) or 0


if __name__ == '__main__':
    raise SystemExit(main())
