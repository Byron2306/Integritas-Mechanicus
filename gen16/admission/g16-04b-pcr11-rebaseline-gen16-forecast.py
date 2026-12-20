#!/usr/bin/python3
"""GEN16 K+ (post-X) PCR 11 re-baseline builder, FORECAST mode. Port of gen15/admission/g15-04 for generation 16.
Run as byron: read-only on the host, writes only OUT under ~/arda-gen16-prep/out. Spends nothing, signs nothing, needs no
root, touches no provider.

Gen16 activated 20 Dec 2026 03:03 SAST on boot 50e1b035. phase4_live_attestation then re-extended PCR 11 on the SAME boot
(binding-state row changed), so live PCR 11 = H(H(dce0368a||md16)||H(pg)) = 3b8ac2f2..., which no boot can reproduce.
This script:
  * proves the live value is exactly that double extend,
  * forecasts the next boot's fresh chain PCR11' = H(H(0^32||md16)||H(pg)) (= 7c4919b6... for md16 bb449535...),
  * checks the ledger (sqlite, immutable/read-only): max-generation active row is gen16, exactly one active row at
    generation >= 16, the gen16 boot manifest IS the gen16 row (same cgroup), arda_measured_generation == (16, md16),
  * builds every pinned artifact for PCR11': approved set, R13 policy JSON/sha, R13 enrollment, gen16 boot template
    re-pinned to the NEW R13 policy, gen16 request deployment-fields draft, Lenovo + Acer baseline forecasts.
  python3 g16-04b-pcr11-rebaseline-gen16-forecast.py [--out DIR]
If ANYTHING changes the active row before the reboot, the forecast is void: rebuild."""
import argparse, hashlib, json, sqlite3, sys, time
from pathlib import Path
H = Path.home()
ap = argparse.ArgumentParser()
ap.add_argument('--witness', default=str(H / 'arda-gen14-work/gen16-rebind-20261220T023755'))
ap.add_argument('--approval-dir', default='/etc/arda/gen16-admission')
ap.add_argument('--binding-state', default='/var/lib/arda/attestation/state/pcr11_binding_state.json')
ap.add_argument('--generation-db', default='/var/lib/arda/projection/arda_measured_generation.sqlite3')
ap.add_argument('--pcr-dir', default='/sys/class/tpm/tpm0/pcr-sha256')
ap.add_argument('--boot-template', default=str(H / 'arda-gen16-prep/out/gen16-boot-template.json'))
ap.add_argument('--evidence-bundle', default='/var/lib/arda/attestation/latest/07_sovereign_attestation.json')
ap.add_argument('--lenovo-pcr-policy', default='/etc/arda/attestation/pcr-policy.json')
ap.add_argument('--acer-pcr-policy-src', default=str(H / 'arda-foedus-gen14-work/gen16/attestation/policy/pcr-policy-gen16.json'))
ap.add_argument('--out', default=None)
a = ap.parse_args()
sys.path.insert(0, a.witness + '/r13-source')
import r13_v2 as r
from cryptography.hazmat.primitives import serialization
IDX = ['0', '1', '4', '7', '8', '9', '11']
PRIOR_PCR11 = 'dce0368a731a95b811bca89db48318a0557098cd756f31068dd77d54f908a7f3'   # gen15-row chain, boots up to X
EXPECTED_NEXT = '7c4919b6e8951898640fd7ec46fb2726fbeed3d0ef0b341a4cb8603fe3f15863'
PRIOR_FILE = '420aa9d1716078125103f50834bd35bc36603a1e59168fb4f020c4b98501ef5c'
PRIOR_POLICY = '073b99a8c8752bafb09985303efa87c4142a4df3124b77525334ce5f3d19f390'
PRIOR_ENROLLMENT = '583dda73fc76728ca6fbe7198fa303355ede6b97d9fab9553347a25127a40726'
PRIOR_TEMPLATE_PIN = '1b271e361b25174708ac33a5f7c682937a9410a7d1563614aaa91f38484fb1fc'
MD16 = 'sha256:bb449535afa0cf7a1633f82088f684b51b3b769234395a2d4bc07362784356fe'
MANIFEST16 = 'measured-6524e9b6e6264525a57af8a4636cdda9'
X_BOOT = '50e1b035-fd3e-4bc9-bddc-aafbd3495525'
sha = lambda b: hashlib.sha256(b).hexdigest()
canon = lambda o: json.dumps(o, sort_keys=True, separators=(',', ':')).encode()
def need(ok, msg):
    if not ok: sys.exit('REFUSED: ' + msg)
def extend(c, digests):
    c = bytes.fromhex(c)
    for d in digests: c = hashlib.sha256(c + d).digest()
    return c.hex()
def comps(md, pg): return [bytes.fromhex(md.removeprefix('sha256:')), hashlib.sha256(pg.encode()).digest()]
def fresh(md, pg): return extend('00' * 32, comps(md, pg))
def reextend(prev, md, pg): return extend(prev, comps(md, pg))

ad = Path(a.approval_dir)
raw_old = (ad / 'approved-pcrs.json').read_bytes(); old = json.loads(raw_old)
need(sha(raw_old) == PRIOR_FILE, 'installed gen16 approved-pcrs.json is not 420aa9d1')
need(sorted(old, key=int) == IDX and old['11'] == PRIOR_PCR11, 'approved set layout / PCR 11')
akpem = (ad / 'r13-ak-public.pem').read_bytes()
need(akpem == (Path(a.witness) / 'providers/public-r13/ak-public.pem').read_bytes(), 'AK differs between host and witness')
need(sha((Path(a.witness) / 'providers/public-r13/approved-pcrs.json').read_bytes()) == PRIOR_FILE, 'rebind public-r13 approved set is not 420aa9d1')
ak = serialization.load_pem_public_key(akpem)
po = r.NodePolicy(ak, old); need(po.sha256 == PRIOR_POLICY, 'current set does not hash to 073b99a8')

st = json.loads(Path(a.binding_state).read_text()); pg = st['policy_generation']
need(st['manifest_digest'] == MD16 and st['manifest_id'] == MANIFEST16, 'binding state is not the gen16 row')
need(st['boot_id'] == X_BOOT, 'not on the gen16 activation boot ' + X_BOOT)
live = {i: (Path(a.pcr_dir) / i).read_text().strip().lower() for i in IDX}
double = reextend(PRIOR_PCR11, MD16, pg); p11 = fresh(MD16, pg)
need(p11 == EXPECTED_NEXT, 'forecast differs from the g16-04 forecast 7c4919b6')
need(live['11'] == st['pcr_after'] == double, 'live PCR 11 is not the same-boot double extend dce0368a -> md16')
need([i for i in IDX if i != '11' and live[i] != old[i]] == [], 'live PCRs other than 11 differ from the approved set (wrong GRUB entry?)')

db = sqlite3.connect('file:' + a.generation_db + '?mode=ro&immutable=1', uri=True)
rows = [dict(zip(('manifest_id', 'generation', 'cgroup_id', 'manifest_digest', 'state'), x)) for x in
        db.execute('select manifest_id,generation,cgroup_id,manifest_digest,state from arda_measured_staging')]
gen_tbl = list(db.execute('select generation, manifest_digest from arda_measured_generation')); db.close()
act = [x for x in rows if x['state'] == 'active']; top = max(act, key=lambda x: x['generation'])
need(top['manifest_id'] == MANIFEST16 and top['manifest_digest'] == MD16, 'max-generation active row is not gen16')
need(len([x for x in act if x['generation'] >= 16]) == 1, 'more than one active row at generation >= 16 (ambiguous max)')
need(gen_tbl == [(16, MD16)], 'arda_measured_generation is not (16, md16)')

new = dict(old, **{'11': p11}); pn = r.NodePolicy(ak, new)
spki = ak.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
enroll = lambda p: r.canonical(dict(verifier_id='cloudflare-r13-v2', node_id='lenovo-valinor', ak_spki_b64=r.encode(spki),
                                    ak_spki_sha256=p.ak_sha256, pcrs=dict(p.pcrs)))
need(sha(enroll(po)) == PRIOR_ENROLLMENT, 'current enrollment does not hash to 583dda73')
polj = lambda p: r.canonical({"schema": "arda.r13.pcr_policy.v2", "ak_spki_sha256": p.ak_sha256,
                              "pcr_selection": r.PCR_SELECTION, "pcrs": dict(p.pcrs)})
need(sha(polj(po)) == po.sha256 and sha(polj(pn)) == pn.sha256, 'policy JSON does not reproduce NodePolicy.sha256')

t_raw = Path(a.boot_template).read_bytes(); t = json.loads(t_raw)
need(sha(t_raw) == PRIOR_TEMPLATE_PIN, 'gen16 boot template is not 1b271e36')
need(t_raw == canon(t), 'template is not canonical')
need(t['generation'] == 16 and t['manifest_id'] == MANIFEST16 and t['manifest_digest'] == MD16 and t['r13_policy_sha256'] == PRIOR_POLICY,
     'gen16 boot template fields')
t2 = dict(t, r13_policy_sha256=pn.sha256)
need([k for k in t if t[k] != t2[k]] == ['r13_policy_sha256'], 'template diff is not only r13_policy_sha256')

rr = json.loads((ad / 'reviewed-request.json').read_bytes()); d16 = rr['deployment']
need(d16['manifest_digest'] == MD16 and d16['generation'] == 16 and d16['r13_policy_sha256'] == PRIOR_POLICY, 'gen16 request deployment')
d16n = dict(d16, r13_policy_sha256=pn.sha256)

b = json.loads(Path(a.evidence_bundle).read_text()); q = b['tpm_pcr_quote']['pcr_values']
qv = {k: str(v).lower().removeprefix('0x') for k, v in q.items()}
need(all(qv[k] == old[k] for k in IDX if k != '11'), 'evidence bundle PCRs differ from approved set')
baseline_forecast = {'schema_version': 'arda.phase4.pcr_baseline.v1', 'pcr_selection': 'sha256:0,1,7,11',
                     'pcrs': {k: (p11 if k == '11' else qv[k]) for k in ('0', '1', '7', '11')},
                     'approved_boot': {'generation': 16, 'manifest_id': MANIFEST16, 'policy_generation': pg},
                     'note': 'FORECAST ONLY. Install with g16-05 after the reboot (it patches the live baseline file).'}
acer_baseline_forecast = {'schema_version': 'arda.phase4.pcr_baseline.v1', 'pcr_selection': 'sha256:0,1,4,7,8,9,11',
                          'pcrs': {k: (p11 if k == '11' else qv[k]) for k in IDX},
                          'approved_boot': {'generation': 16, 'manifest_id': MANIFEST16, 'policy_generation': pg},
                          'note': 'FORECAST for the Acer pinned baseline /etc/arda/gen16-verifier/approved-pcr-baseline.json. '
                                  'g16-06 patches only PCR 11 of the live Acer file and checks the other enforced PCRs are unchanged.'}
len_pol = Path(a.lenovo_pcr_policy).read_bytes(); acer_pol = Path(a.acer_pcr_policy_src).read_bytes()
for raw in (len_pol, acer_pol):
    pj = json.loads(raw); need(pj.get('schema_version') == 'arda.pcr_policy.v1' and 11 in pj.get('enforced_pcrs', []), 'pcr policy layout')

out = Path(a.out or H / f'arda-gen16-prep/out/pcr11-rebaseline-gen16-{time.strftime("%Y%m%dT%H%M%S")}')
out.mkdir(mode=0o700, parents=True, exist_ok=False)
raw_new = (json.dumps(new, indent=2, sort_keys=True) + '\n').encode()
J = lambda o: (json.dumps(o, indent=2, sort_keys=True) + '\n').encode()
files = {'approved-pcrs.json': raw_new, 'approved-pcrs.OLD.json': raw_old,
         'r13-policy.json': polj(pn) + b'\n', 'r13-policy.OLD.json': polj(po) + b'\n',
         'r13-enrollment.json': enroll(pn), 'r13-enrollment.OLD.json': enroll(po),
         'policy.sha256': (pn.sha256 + '\n').encode(),
         'gen16-boot-template.json': canon(t2), 'gen16-boot-template.OLD.json': t_raw,
         'gen16-boot-deployment-fields.DRAFT.json': canon(d16n),
         'pcr-baseline.FORECAST.json': J(baseline_forecast),
         'acer/approved-pcr-baseline.FORECAST.json': J(acer_baseline_forecast),
         'acer/pcr-policy.json': acer_pol, 'lenovo/pcr-policy.json': len_pol}
(out / 'acer').mkdir(); (out / 'lenovo').mkdir()
for n, bb in files.items(): (out / n).write_bytes(bb)
s = dict(built_on_boot=st['boot_id'], active_row=MANIFEST16, active_row_digest=MD16, policy_generation=pg,
         pcr11_prior_row_chain=PRIOR_PCR11, pcr11_live_same_boot_double_extend=double, pcr11_forecast_next_boot=p11,
         ak_spki_sha256=po.ak_sha256,
         approved_pcrs_file_old=PRIOR_FILE, approved_pcrs_file_new=sha(raw_new),
         r13_policy_old=po.sha256, r13_policy_new=pn.sha256,
         r13_enrollment_old=PRIOR_ENROLLMENT, r13_enrollment_new=sha(enroll(pn)),
         gen16_boot_template_pin_old=PRIOR_TEMPLATE_PIN, gen16_boot_template_pin_new=sha(canon(t2)),
         gen16_boot_template_r13_policy_pinned=pn.sha256,
         gen16_deployment_fields_draft_sha256=sha(canon(d16n)), gen16_deployment_id_in_request=d16['deployment_id'],
         ledger_active_rows=[(x['generation'], x['manifest_id']) for x in sorted(act, key=lambda x: x['generation'])],
         gen16_row_cgroup=top['cgroup_id'],
         files={n: sha(bb) for n, bb in files.items()})
(out / 'summary.json').write_text(json.dumps(s, indent=1) + '\n')
print(json.dumps(s, indent=1)); print('G16_KPLUS_OUT=' + str(out))
