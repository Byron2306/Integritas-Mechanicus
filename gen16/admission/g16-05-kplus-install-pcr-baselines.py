#!/usr/bin/python3
"""GEN16 K+ PCR 11 re-baseline installer (port of gen15/admission/g15-05). ROOT for --apply; default is a read-only dry run
(the dry run needs read access to root-only files, so run it with sudo too). PREPARED, NOT RUN.
Package: ~/arda-gen16-prep/out/pcr11-rebaseline-gen16-*/ (g16-04b).
  observer  (BEFORE the reboot, together with installing the signed gen16-boot-r1 deployment):
            installs the package approved-pcrs.json (PCR 11 = 7c4919b6) where production-profile.json r13.approved_pcrs
            points (r13_observer requires NodePolicy(file).sha256 == the profile deployment's r13_policy_sha256).
            The profile's deployment envelope must already be the signed gen16 boot deployment pinning 85c6378c
            (or --allow-pending-deployment to stage the observer file before g16-71 --apply).
  baseline  (AFTER the reboot into "Valinor TPM log-budget test"): checks live PCR 11 == the forecast and that phase4 bound
            the gen16 row on THIS boot, then moves PCR 11 of /var/lib/arda/attestation/baselines/approved-pcr-baseline.json
            to it (history copy first). arda_generate_pcr_baseline.py REFUSES this host (Pluton EK), as in gen15.
Every --apply copies each touched file into the log dir snapshot, backs it up next to itself (.bak-g16kplus-<stamp>) and
writes a rollback stamp with the exact restore command.
  sudo python3 g16-05-kplus-install-pcr-baselines.py observer|baseline --pkg DIR [--apply] [--rollback MODE STAMP]"""
import argparse, hashlib, json, os, shutil, sys, time
from pathlib import Path
H = Path.home()
ap = argparse.ArgumentParser()
ap.add_argument('mode', choices=['observer', 'baseline'])
ap.add_argument('rest', nargs='*')
ap.add_argument('--pkg')
ap.add_argument('--profile', default='/etc/arda/production-profile.json')
ap.add_argument('--baseline', default='/var/lib/arda/attestation/baselines/approved-pcr-baseline.json')
ap.add_argument('--binding-state', default='/var/lib/arda/attestation/state/pcr11_binding_state.json')
ap.add_argument('--pcr-dir', default='/sys/class/tpm/tpm0/pcr-sha256')
ap.add_argument('--x-boot', default='50e1b035-fd3e-4bc9-bddc-aafbd3495525')
ap.add_argument('--stamp', default=time.strftime('%Y%m%dT%H%M%S'))
ap.add_argument('--logdir')
ap.add_argument('--allow-pending-deployment', action='store_true')
ap.add_argument('--apply', action='store_true')
ap.add_argument('--rollback', action='store_true')
a = ap.parse_args()
PRIOR11 = 'dce0368a731a95b811bca89db48318a0557098cd756f31068dd77d54f908a7f3'
MD16 = 'sha256:bb449535afa0cf7a1633f82088f684b51b3b769234395a2d4bc07362784356fe'
MANIFEST16 = 'measured-6524e9b6e6264525a57af8a4636cdda9'
POLICY_NEW = '85c6378cebc23241dab51a6ab204b086435d5444e542ca5b27b7b911c361f914'
OLD_FILES = {'420aa9d1716078125103f50834bd35bc36603a1e59168fb4f020c4b98501ef5c'}
LOGDIR = Path(a.logdir or H / f'gen16-pcr11-{a.stamp}')
def log(msg):
    print(msg, flush=True)
    try:
        LOGDIR.mkdir(parents=True, exist_ok=True)
        with open(LOGDIR / 'g16-05.log', 'a') as f: f.write(msg + '\n')
    except OSError:
        pass
log(f'=== g16-05 {a.mode} | {time.strftime("%Y-%m-%dT%H:%M:%S%z")} | uid={os.geteuid()} | apply={a.apply} | rollback={a.rollback} ===')
if (a.apply or a.rollback) and os.geteuid() != 0: sys.exit('--apply/--rollback needs root')
sha = lambda b: hashlib.sha256(b).hexdigest()
def need(ok, msg):
    if not ok: log('REFUSED: ' + msg); sys.exit(1)
def snapshot(p):
    snap = LOGDIR / 'snapshots'; snap.mkdir(parents=True, exist_ok=True)
    dst = snap / (Path(p).name + '.pre-' + a.stamp)
    shutil.copy2(p, dst); log(f'  snapshot {p} -> {dst} sha256 {sha(Path(p).read_bytes())}')
def stamp_rollback(target, bak):
    line = f'ROLLBACK=cp -a {bak} {target}'
    for f in (LOGDIR / f'g16-05.{a.mode}.ROLLBACK-STAMP', H / f'gen16-pcr11-ROLLBACK-STAMP-g16-05-{a.mode}'):
        f.write_text(f'STAMP={a.stamp}\nMODE={a.mode}\nTARGET={target}\nBACKUP={bak}\n{line}\n')
    log('  rollback stamp: ' + line)

if a.rollback:
    need(len(a.rest) == 1, 'usage: --rollback <STAMP>  (with mode observer|baseline)')
    if a.mode == 'observer':
        prof = json.loads(Path(a.profile).read_text()); r13 = prof.get('r13')
        if r13 is None: log('OBSERVER ROLLBACK SKIPPED: no r13 section'); sys.exit(0)
        target = Path(r13['approved_pcrs'])
    else:
        target = Path(a.baseline)
    bak = target.with_name(target.name + '.bak-g16kplus-' + a.rest[0])
    need(bak.exists(), f'backup not found: {bak}')
    shutil.copy2(bak, target); log(f'ROLLED BACK {target} from {bak} sha256 {sha(target.read_bytes())}'); sys.exit(0)

need(a.pkg, '--pkg DIR required')
pkg = Path(a.pkg); s = json.loads((pkg / 'summary.json').read_text())
NEW11 = s['pcr11_forecast_next_boot']; new_raw = (pkg / 'approved-pcrs.json').read_bytes()
need(NEW11 == '7c4919b6e8951898640fd7ec46fb2726fbeed3d0ef0b341a4cb8603fe3f15863', 'package forecast is not 7c4919b6')
need(sha(new_raw) == s['approved_pcrs_file_new'] and json.loads(new_raw)['11'] == NEW11, 'package approved-pcrs.json')
need(s['r13_policy_new'] == POLICY_NEW, 'package policy is not 85c6378c')
def replace(path, data):
    p = Path(path); st = p.stat(); bak = p.with_name(p.name + '.bak-g16kplus-' + a.stamp)
    need(not bak.exists(), f'{bak} exists')
    snapshot(p)
    shutil.copy2(p, bak); os.chown(bak, st.st_uid, st.st_gid)
    tmp = p.with_name('.' + p.name + '.g16kplus-tmp'); fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, st.st_mode & 0o777)
    with os.fdopen(fd, 'wb') as f: f.write(data); f.flush(); os.fsync(f.fileno())
    os.chown(tmp, st.st_uid, st.st_gid); os.replace(tmp, p)
    need(sha(p.read_bytes()) == sha(data), f'{p} post-write sha mismatch')
    log(f'  installed {p} sha256 {sha(data)} (backup {bak})')
    stamp_rollback(p, bak)

if a.mode == 'observer':
    prof = json.loads(Path(a.profile).read_text()); r13 = prof.get('r13')
    env = prof.get('deployment_envelope'); log(f'profile deployment_envelope -> {env}')
    envp = None
    if env:
        try:
            e = json.loads(Path(env).read_text()); pl = e.get('payload') or e
            envp = pl.get('r13_policy_sha256')
            log(f'  envelope generation={pl.get("generation")} manifest_id={pl.get("manifest_id")} r13_policy_sha256={envp}')
        except Exception as ex:
            log(f'  envelope not readable as JSON: {ex}')
    if envp == POLICY_NEW:
        log('  OK envelope pins the NEW gen16 R13 policy 85c6378c')
    elif a.allow_pending_deployment:
        log('  WARN envelope does not (yet) pin 85c6378c; continuing because --allow-pending-deployment')
    else:
        need(False, 'profile envelope does not pin the new R13 policy 85c6378c; install gen16-boot-r1 first (g16-71) or pass --allow-pending-deployment')
    if r13 is None:
        log('OBSERVER SKIPPED: production profile has no r13 section (no production observer on this host)'); sys.exit(0)
    t = Path(r13['approved_pcrs']); cur = t.read_bytes()
    log(f'r13.approved_pcrs -> {t} | current sha {sha(cur)}')
    need(sha(cur) in OLD_FILES | {sha(new_raw)}, 'installed file is not a known approved set (420aa9d1 or 9b779c62)')
    old = json.loads(cur); new = json.loads(new_raw)
    diff = sorted(k for k in set(old) | set(new) if old.get(k) != new.get(k)); log(f'  diff PCRs {diff}')
    need(diff in (['11'], []), 'unexpected diff')
    if not a.apply: log('DRY RUN: nothing written.'); sys.exit(0)
    if diff: replace(t, new_raw)
    log('OBSERVER_DONE'); sys.exit(0)

boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
need(boot != a.x_boot, 'still on the X boot 50e1b035: run baseline only after the reboot')
live11 = (Path(a.pcr_dir) / '11').read_text().strip().lower()
need(live11 == NEW11, f'live PCR 11 {live11[:8]} != forecast {NEW11[:8]} (row changed? phase4 not run yet? wrong GRUB entry?)')
st = json.loads(Path(a.binding_state).read_text())
need(st['boot_id'] == boot and st['manifest_id'] == MANIFEST16 and st['manifest_digest'] == MD16 and st['pcr_after'] == NEW11,
     'binding state is not gen16 on this boot')
live = {k: (Path(a.pcr_dir) / k).read_text().strip().lower() for k in ('0', '1', '7')}
bp = Path(a.baseline); base = json.loads(bp.read_text())
log(f"baseline {bp} | PCR11 now {base['pcrs']['11'][:8]} | approved_boot {base['approved_boot'].get('generation')} {base['approved_boot'].get('manifest_id')}")
need(base['pcrs']['11'] in (PRIOR11, NEW11), 'baseline PCR 11 is neither dce0368a nor the forecast')
need(all(base['pcrs'][k] == live[k] for k in live), 'baseline PCRs 0,1,7 differ from live (wrong GRUB entry?)')
nb = json.loads(json.dumps(base)); nb['pcrs']['11'] = NEW11
nb['approved_boot'].update(generation=16, manifest_id=st['manifest_id'], policy_generation=st['policy_generation'])
nb['baseline_name'] = 'arda-gen16-pcr11-kplus-' + a.stamp; nb['generated_at'] = time.strftime('%Y-%m-%dT%H:%M:%S+00:00', time.gmtime())
log(f"  new: PCR11 {NEW11[:8]} | approved_boot 16 {st['manifest_id']}")
if not a.apply: log('DRY RUN: nothing written.'); sys.exit(0)
hist = bp.parent / 'history' / f'approved-pcr-baseline-pre-g16kplus-{a.stamp}.json'
hist.write_bytes(bp.read_bytes()); os.chmod(hist, 0o600); log(f'  history copy: {hist}')
replace(bp, (json.dumps(nb, indent=2, sort_keys=True) + '\n').encode())
log('BASELINE_DONE')
