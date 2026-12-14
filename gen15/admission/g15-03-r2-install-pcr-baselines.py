#!/usr/bin/python3
"""GEN15 D1(a) R2. ROOT for --apply; the default is a read-only dry run (needs read access to the profile). PREPARED, NOT RUN.
Installs the new approved-pcrs.json (143d8818…) where production-profile.json's r13.approved_pcrs points (r13_observer pins
policy.sha256 == the deployment's r13_policy_sha256), and moves PCR 11 of the os-grade / postboot local baseline
(/var/lib/arda/attestation/baselines/approved-pcr-baseline.json, which phase4_attestation_gate compares against) to bc686839…
  sudo python3 g15-03-r2-install-pcr-baselines.py            # dry run: prints paths, hashes and the exact diff
  sudo python3 g15-03-r2-install-pcr-baselines.py --apply    # backs up, then installs (atomic replace, owner and mode kept)
Run it BEFORE R1 repoints the profile (the observer needs file and deployment to agree) and before the reboot."""
import argparse, hashlib, json, os, shutil, sys, time
from pathlib import Path
ap = argparse.ArgumentParser()
ap.add_argument('--profile', default='/etc/arda/production-profile.json')
ap.add_argument('--new-approved', default='/home/byron/arda-gen15-prep/out/pcr11-rebaseline-20261214-v3/approved-pcrs.json')
ap.add_argument('--new-sha', default='143d881812812b15c3ad39d0c067c2eeebcf6a7f65961cdf307407ca96b040b8')
ap.add_argument('--old-sha', default='56ce399a5fa409f1a58cd12302d329f71a5900328c7271e8d461a3c4ab116b40')
ap.add_argument('--baseline', default='/var/lib/arda/attestation/baselines/approved-pcr-baseline.json')
ap.add_argument('--binding', default='/var/lib/arda/attestation/latest/02_software_state_binding.json')
ap.add_argument('--stamp', default=time.strftime('%Y%m%dT%H%M%S'))
ap.add_argument('--apply', action='store_true')
a = ap.parse_args()
OLD11 = 'b51e5ade4986f5d9e6a982a586ca01c08500b4695950e08dcded02a37e4ace7b'
NEW11 = 'bc68683964460d2d61bfd335513d8c65a58e1ab89aeb067cd1b01575c078d914'
if a.apply and os.geteuid() != 0: sys.exit('--apply needs root')
sha = lambda b: hashlib.sha256(b).hexdigest()
def need(ok, msg):
    if not ok: sys.exit('REFUSED: ' + msg)
def replace(path, data):
    p = Path(path); st = p.stat(); bak = p.with_name(p.name + '.bak-pcr11-' + a.stamp)
    need(not bak.exists(), f'{bak} exists')
    shutil.copy2(p, bak); os.chown(bak, st.st_uid, st.st_gid)
    tmp = p.with_name('.' + p.name + '.pcr11-tmp'); fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, st.st_mode & 0o777)
    with os.fdopen(fd, 'wb') as f: f.write(data); f.flush(); os.fsync(f.fileno())
    os.chown(tmp, st.st_uid, st.st_gid); os.replace(tmp, p)
    print(f'  installed {p} (backup {bak}); rollback: cp -a {bak} {p}')
prof = json.loads(Path(a.profile).read_text()); r13 = prof.get('r13')
new_raw = Path(a.new_approved).read_bytes()
need(sha(new_raw) == a.new_sha, 'new approved-pcrs.json does not hash to ' + a.new_sha[:8])
new = json.loads(new_raw); target = None
if r13 is None:
    print('R2a SKIPPED: production profile has no r13 section (no production observer on this host); the gen15 admission copy is installed by g15-50 in REDO step 12. profile deployment_envelope ->', prof['deployment_envelope'])
else:
    target = Path(r13['approved_pcrs']); cur = target.read_bytes()
    print('R2a profile r13.approved_pcrs ->', target, '| current sha', sha(cur)[:16], '| profile deployment_envelope ->', prof['deployment_envelope'])
    old = json.loads(cur)
    need(sha(cur) in (a.old_sha, a.new_sha) or old.get('11') == OLD11, 'installed approved-pcrs.json is neither the known old file nor the new one')
    changed = sorted(k for k in set(old) | set(new) if old.get(k) != new.get(k))
    print('   diff vs current: PCRs', changed, '(expected [11], or [] when already installed)')
    need(changed in (['11'], []), 'unexpected approved-pcrs diff')
bpath = Path(a.baseline); base = json.loads(bpath.read_text())
print('R2b baseline', bpath, '| PCR11 now', base['pcrs']['11'][:8], '| approved_boot', base['approved_boot'].get('generation'), base['approved_boot'].get('manifest_id'))
need(base['pcrs']['11'] in (OLD11, NEW11), 'baseline PCR 11 is neither the old nor the new value')
need(all(base['pcrs'][k] == new[k] for k in ('0', '1', '7')), 'baseline PCRs 0,1,7 differ from the approved set (0,1,7 must be unchanged)')
bind = json.loads(Path(a.binding).read_text()); need(bind['bound'] is True, 'software binding not bound')
nb = json.loads(json.dumps(base)); nb['pcrs']['11'] = NEW11
nb['approved_boot'].update(generation=bind['generation'], manifest_id=bind['manifest_id'], policy_generation=bind['policy_generation'])
nb['baseline_name'] = 'arda-gen14-pcr11-rebaseline-' + a.stamp; nb['generated_at'] = time.strftime('%Y-%m-%dT%H:%M:%S+00:00', time.gmtime())
print('   new baseline: PCR11', NEW11[:8], '| approved_boot', nb['approved_boot']['generation'], nb['approved_boot']['manifest_id'], '(PCRs 0,1,7 unchanged; the gate compares only "pcrs")')
if not a.apply:
    print('DRY RUN: nothing written. Re-run with --apply as root.'); sys.exit(0)
if target is not None and sha(cur) != a.new_sha: replace(target, new_raw)
hist = bpath.parent / 'history' / f"approved-pcr-baseline-pre-pcr11-rebaseline-{a.stamp}.json"
hist.write_bytes(bpath.read_bytes()); os.chmod(hist, 0o644); print('  history copy of the old baseline:', hist)
replace(bpath, (json.dumps(nb, indent=2, sort_keys=True) + '\n').encode())
print('R2_DONE')
