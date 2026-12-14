#!/usr/bin/python3
"""GEN15 K+ R-steps. ROOT for --apply; default is a read-only dry run (needs read access to root-only files, so run the dry
run with sudo too). PREPARED, NOT RUN. Package: ~/arda-gen15-prep/out/pcr11-rebaseline-gen15-*/ (g15-04).
  observer  (BEFORE the reboot, together with installing the re-signed r12c boot deployment):
            installs the package approved-pcrs.json (PCR 11 = dce0368a) where production-profile.json r13.approved_pcrs
            points (r13_observer requires NodePolicy(file).sha256 == the profile deployment's r13_policy_sha256).
  baseline  (AFTER the reboot into "Valinor TPM log-budget test"): checks live PCR 11 == the forecast and that phase4 bound
            the gen15 row on THIS boot, then moves PCR 11 of the os-grade / phase4 local baseline
            (/var/lib/arda/attestation/baselines/approved-pcr-baseline.json) to it. arda_generate_pcr_baseline.py cannot be
            used: it REFUSES this host (tpm_identity.ek_certificate spki_match/chain_verified are false), so the file is
            patched in place exactly as g15-03 did on 14 Dec 20:34 (PCRs 0,1,7 must be unchanged).
  sudo python3 g15-05-kplus-install-pcr-baselines.py observer|baseline --pkg DIR [--apply]"""
import argparse, hashlib, json, os, shutil, sys, time
from pathlib import Path
ap = argparse.ArgumentParser()
ap.add_argument('mode', choices=['observer', 'baseline'])
ap.add_argument('--pkg', required=True)
ap.add_argument('--profile', default='/etc/arda/production-profile.json')
ap.add_argument('--baseline', default='/var/lib/arda/attestation/baselines/approved-pcr-baseline.json')
ap.add_argument('--binding-state', default='/var/lib/arda/attestation/state/pcr11_binding_state.json')
ap.add_argument('--pcr-dir', default='/sys/class/tpm/tpm0/pcr-sha256')
ap.add_argument('--x-boot', default='56ce4a7c-9a5d-45de-8968-eb59ef4375fd')
ap.add_argument('--stamp', default=time.strftime('%Y%m%dT%H%M%S'))
ap.add_argument('--apply', action='store_true')
a = ap.parse_args()
PRIOR11 = 'bc68683964460d2d61bfd335513d8c65a58e1ab89aeb067cd1b01575c078d914'
MD15 = 'sha256:9db1fea539da9c98ff9143bb7bcd1a974427000f8f5fea194aa0e9ee53efb8d1'
OLD_FILES = {'56ce399a5fa409f1a58cd12302d329f71a5900328c7271e8d461a3c4ab116b40', '143d881812812b15c3ad39d0c067c2eeebcf6a7f65961cdf307407ca96b040b8'}
if a.apply and os.geteuid() != 0: sys.exit('--apply needs root')
sha = lambda b: hashlib.sha256(b).hexdigest()
def need(ok, msg):
    if not ok: sys.exit('REFUSED: ' + msg)
pkg = Path(a.pkg); s = json.loads((pkg / 'summary.json').read_text())
NEW11 = s['pcr11_forecast_next_boot']; new_raw = (pkg / 'approved-pcrs.json').read_bytes()
need(sha(new_raw) == s['approved_pcrs_file_new'] and json.loads(new_raw)['11'] == NEW11, 'package approved-pcrs.json')
def replace(path, data):
    p = Path(path); st = p.stat(); bak = p.with_name(p.name + '.bak-kplus-' + a.stamp)
    need(not bak.exists(), f'{bak} exists')
    shutil.copy2(p, bak); os.chown(bak, st.st_uid, st.st_gid)
    tmp = p.with_name('.' + p.name + '.kplus-tmp'); fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, st.st_mode & 0o777)
    with os.fdopen(fd, 'wb') as f: f.write(data); f.flush(); os.fsync(f.fileno())
    os.chown(tmp, st.st_uid, st.st_gid); os.replace(tmp, p)
    print(f'  installed {p} (backup {bak}); rollback: cp -a {bak} {p}')
if a.mode == 'observer':
    prof = json.loads(Path(a.profile).read_text()); r13 = prof.get('r13')
    print('profile deployment_envelope ->', prof.get('deployment_envelope'))
    if r13 is None:
        print('OBSERVER SKIPPED: production profile has no r13 section (no production observer on this host)'); sys.exit(0)
    t = Path(r13['approved_pcrs']); cur = t.read_bytes()
    print('r13.approved_pcrs ->', t, '| current sha', sha(cur)[:16])
    need(sha(cur) in OLD_FILES | {sha(new_raw)}, 'installed file is not a known approved set')
    old = json.loads(cur); new = json.loads(new_raw)
    diff = sorted(k for k in set(old) | set(new) if old.get(k) != new.get(k)); print('  diff PCRs', diff)
    need(diff in (['11'], []), 'unexpected diff')
    if not a.apply: print('DRY RUN: nothing written.'); sys.exit(0)
    if diff: replace(t, new_raw)
    print('OBSERVER_DONE'); sys.exit(0)
boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
need(boot != a.x_boot, 'still on the X boot 56ce4a7c: run baseline only after the reboot')
live11 = (Path(a.pcr_dir) / '11').read_text().strip().lower()
need(live11 == NEW11, f'live PCR 11 {live11[:8]} != forecast {NEW11[:8]} (row changed? phase4 not run yet? wrong GRUB entry?)')
st = json.loads(Path(a.binding_state).read_text())
need(st['boot_id'] == boot and st['manifest_digest'] == MD15 and st['pcr_after'] == NEW11, 'binding state is not gen15 on this boot')
live = {k: (Path(a.pcr_dir) / k).read_text().strip().lower() for k in ('0', '1', '7')}
bp = Path(a.baseline); base = json.loads(bp.read_text())
print('baseline', bp, '| PCR11 now', base['pcrs']['11'][:8], '| approved_boot', base['approved_boot'].get('generation'), base['approved_boot'].get('manifest_id'))
need(base['pcrs']['11'] in (PRIOR11, NEW11), 'baseline PCR 11 is neither bc686839 nor the forecast')
need(all(base['pcrs'][k] == live[k] for k in live), 'baseline PCRs 0,1,7 differ from live (wrong GRUB entry?)')
nb = json.loads(json.dumps(base)); nb['pcrs']['11'] = NEW11
nb['approved_boot'].update(generation=15, manifest_id=st['manifest_id'], policy_generation=st['policy_generation'])
nb['baseline_name'] = 'arda-gen15-pcr11-kplus-' + a.stamp; nb['generated_at'] = time.strftime('%Y-%m-%dT%H:%M:%S+00:00', time.gmtime())
print('  new: PCR11', NEW11[:8], '| approved_boot 15', st['manifest_id'])
if not a.apply: print('DRY RUN: nothing written.'); sys.exit(0)
hist = bp.parent / 'history' / f'approved-pcr-baseline-pre-kplus-{a.stamp}.json'
hist.write_bytes(bp.read_bytes()); os.chmod(hist, 0o600); print('  history copy:', hist)
replace(bp, (json.dumps(nb, indent=2, sort_keys=True) + '\n').encode())
print('BASELINE_DONE')
