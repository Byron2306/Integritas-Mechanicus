#!/usr/bin/python3
"""GEN15 K+ (post-X) PCR 11 re-baseline builder, FORECAST mode. As byron, read-only except OUT. Spends nothing, signs
nothing, needs no root, touches no provider. Design: gen15/PCR11-REBASELINE-DESIGN.md section 2 (corrected 14 Dec 21:50).

Why a new script: g15-02 asserts live PCR 11 == chain(active row). After the gen15 activation (21:33 SAST, boot 56ce4a7c)
phase4_live_attestation re-extended PCR 11 on the SAME boot because the active row changed (binding-state mismatch ->
extend again from the current value), so live PCR 11 is H(H(bc686839||md15)||H(pg)) = 57c99f0a..., which no boot can
reproduce. This script instead:
  * proves the live value is exactly that double extend (explains the os-grade REFUSE),
  * forecasts the next boot's fresh chain  PCR11' = H(H(0^32||md15)||H(pg))  (= dce0368a... for md15 9db1fea5...),
  * checks the measured-generation ledger (sqlite, opened immutable/read-only) so that the row phase4 will bind after the
    reboot (max-generation active row) really is md15, and that the gen12 boot restore will not deactivate it
    (activate_boot_manifest only supersedes active rows with the boot manifest's cgroup_id),
  * builds every pinned artifact for PCR11' (approved set, R13 policy/enrollment, gen12 boot template r12c, gen15 boot
    deployment template draft, os-grade baseline forecast).
  python3 g15-04-pcr11-rebaseline-gen15-forecast.py [--out DIR]
If ANYTHING changes the active row before the reboot, the forecast is void: rebuild."""
import argparse, hashlib, json, sqlite3, sys, time
from pathlib import Path
H = Path.home()
ap = argparse.ArgumentParser()
ap.add_argument('--witness', default=str(H / 'arda-gen15-work/arda-pq-witnesses'))
ap.add_argument('--approval-dir', default='/etc/arda/gen15-admission')
ap.add_argument('--binding-state', default='/var/lib/arda/attestation/state/pcr11_binding_state.json')
ap.add_argument('--generation-db', default='/var/lib/arda/projection/arda_measured_generation.sqlite3')
ap.add_argument('--pcr-dir', default='/sys/class/tpm/tpm0/pcr-sha256')
ap.add_argument('--r12-request', default=str(H / 'arda-gen15-prep/out/pcr11-rebaseline-20261214-v3/r12b-request.json'))
ap.add_argument('--evidence-bundle', default='/var/lib/arda/attestation/latest/07_sovereign_attestation.json')
ap.add_argument('--out', default=None)
a = ap.parse_args()
sys.path.insert(0, a.witness + '/r13-source')
import r13_v2 as r
from cryptography.hazmat.primitives import serialization
IDX = ['0', '1', '4', '7', '8', '9', '11']
PRIOR_PCR11 = 'bc68683964460d2d61bfd335513d8c65a58e1ab89aeb067cd1b01575c078d914'   # gen14-row chain, boots up to X
PRIOR_FILE = '143d881812812b15c3ad39d0c067c2eeebcf6a7f65961cdf307407ca96b040b8'
PRIOR_POLICY = 'a032e84c59dc06079531240121fd72a77ebf6fdbdffea3c86837b40dfb6cb82a'
PRIOR_ENROLLMENT = '3a53c7dec656331d767b34b5d3caa3e7ee69352ad82a8c496ec1cd2737edcc86'
PRIOR_TEMPLATE_PIN = '1b21d24b13ea0cfc2b326b2371a8d41ab2d6ffd78631a74f24816363ede99873'   # main 67eb38f
MD15 = 'sha256:9db1fea539da9c98ff9143bb7bcd1a974427000f8f5fea194aa0e9ee53efb8d1'
MANIFEST15 = 'measured-8cd67a5bd32a47cc9cfe98f2e705c399'
GEN12_BOOT_MANIFEST = 'measured-67a5074e86a440bc9afe62993fb0baf8'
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
need(sha(raw_old) == PRIOR_FILE, 'installed gen15 approved-pcrs.json is not 143d8818')
need(sorted(old, key=int) == IDX and old['11'] == PRIOR_PCR11, 'approved set layout / PCR 11')
akpem = (ad / 'r13-ak-public.pem').read_bytes()
need(akpem == (Path(a.witness) / 'providers/public-r13/ak-public.pem').read_bytes(), 'AK differs between host and witness')
ak = serialization.load_pem_public_key(akpem)
po = r.NodePolicy(ak, old); need(po.sha256 == PRIOR_POLICY, 'current set does not hash to a032e84c')

st = json.loads(Path(a.binding_state).read_text()); pg = st['policy_generation']
need(st['manifest_digest'] == MD15 and st['manifest_id'] == MANIFEST15, 'binding state is not the gen15 row')
live = {i: (Path(a.pcr_dir) / i).read_text().strip().lower() for i in IDX}
double = reextend(PRIOR_PCR11, MD15, pg); p11 = fresh(MD15, pg)
need(live['11'] == st['pcr_after'] == double, 'live PCR 11 is not the same-boot double extend bc686839 -> md15')
need([i for i in IDX if i != '11' and live[i] != old[i]] == [], 'live PCRs other than 11 differ from the approved set (wrong GRUB entry?)')

db = sqlite3.connect('file:' + a.generation_db + '?mode=ro&immutable=1', uri=True)
rows = [dict(zip(('manifest_id', 'generation', 'cgroup_id', 'manifest_digest', 'state'), x)) for x in
        db.execute('select manifest_id,generation,cgroup_id,manifest_digest,state from arda_measured_staging')]
gen_tbl = list(db.execute('select generation, manifest_digest from arda_measured_generation')); db.close()
act = [x for x in rows if x['state'] == 'active']; top = max(act, key=lambda x: x['generation'])
need(top['manifest_id'] == MANIFEST15 and top['manifest_digest'] == MD15, 'max-generation active row is not gen15')
need(len([x for x in act if x['generation'] >= 15]) == 1, 'more than one active row at generation >= 15 (ambiguous max)')
boot = next(x for x in rows if x['manifest_id'] == GEN12_BOOT_MANIFEST)
need(boot['cgroup_id'] != top['cgroup_id'], 'gen12 boot restore would supersede the gen15 row (same cgroup_id)')
need(gen_tbl == [(15, MD15)], 'arda_measured_generation is not (15, md15)')

new = dict(old, **{'11': p11}); pn = r.NodePolicy(ak, new)
spki = ak.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
enroll = lambda p: r.canonical(dict(verifier_id='cloudflare-r13-v2', node_id='lenovo-valinor', ak_spki_b64=r.encode(spki),
                                    ak_spki_sha256=p.ak_sha256, pcrs=dict(p.pcrs)))
need(sha(enroll(po)) == PRIOR_ENROLLMENT, 'current enrollment does not hash to 3a53c7de')

req_raw = Path(a.r12_request).read_bytes(); req = json.loads(req_raw); f = req['boot_deployment_fields']
need(sha(canon(f)) == PRIOR_TEMPLATE_PIN and f['r13_policy_sha256'] == PRIOR_POLICY, 'r12b template is not the signed one')
f2 = dict(f, r13_policy_sha256=pn.sha256)
need(req_raw.count(PRIOR_POLICY.encode()) == 1, 'r12b request policy occurrence')
r12c_raw = req_raw.replace(PRIOR_POLICY.encode(), pn.sha256.encode())
need(json.loads(r12c_raw)['boot_deployment_fields'] == f2, 'r12c request')

rr = json.loads((ad / 'reviewed-request.json').read_bytes()); d15 = rr['deployment']
need(d15['manifest_digest'] == MD15 and d15['generation'] == 15 and d15['r13_policy_sha256'] == PRIOR_POLICY, 'gen15 request deployment')
d15n = dict(d15, r13_policy_sha256=pn.sha256)

baseline_forecast = None
try:
    b = json.loads(Path(a.evidence_bundle).read_text()); q = b['tpm_pcr_quote']['pcr_values']
    baseline_forecast = {'schema_version': 'arda.phase4.pcr_baseline.v1', 'pcr_selection': 'sha256:0,1,7,11',
                         'pcrs': {k: (p11 if k == '11' else str(q[k]).lower().removeprefix('0x')) for k in ('0', '1', '7', '11')},
                         'approved_boot': {'generation': 15, 'manifest_id': MANIFEST15, 'policy_generation': pg},
                         'note': 'FORECAST ONLY. Install with g15-05 after the reboot (it patches the live baseline file).'}
    need(all(baseline_forecast['pcrs'][k] == old[k] for k in ('0', '1', '7')), 'evidence bundle PCRs 0,1,7 differ')
except FileNotFoundError:
    pass

out = Path(a.out or H / f'arda-gen15-prep/out/pcr11-rebaseline-gen15-{time.strftime("%Y%m%dT%H%M%S")}')
out.mkdir(mode=0o700, parents=True, exist_ok=False)
raw_new = (json.dumps(new, indent=2, sort_keys=True) + '\n').encode()
files = {'approved-pcrs.json': raw_new, 'approved-pcrs.OLD.json': raw_old,
         'r13-enrollment.json': enroll(pn), 'r13-enrollment.OLD.json': enroll(po),
         'policy.sha256': (pn.sha256 + '\n').encode(),
         'r12c-boot-template.json': canon(f2), 'r12c-request.json': r12c_raw,
         'gen15-boot-deployment-fields.DRAFT.json': canon(d15n)}
if baseline_forecast: files['pcr-baseline.FORECAST.json'] = (json.dumps(baseline_forecast, indent=2, sort_keys=True) + '\n').encode()
for n, bb in files.items(): (out / n).write_bytes(bb)
s = dict(built_on_boot=st['boot_id'], active_row=MANIFEST15, active_row_digest=MD15, policy_generation=pg,
         pcr11_prior_row_chain=PRIOR_PCR11, pcr11_live_same_boot_double_extend=double, pcr11_forecast_next_boot=p11,
         ak_spki_sha256=po.ak_sha256,
         approved_pcrs_file_old=PRIOR_FILE, approved_pcrs_file_new=sha(raw_new),
         r13_policy_old=po.sha256, r13_policy_new=pn.sha256,
         r13_enrollment_old=PRIOR_ENROLLMENT, r13_enrollment_new=sha(files['r13-enrollment.json']),
         gen12_template_pin_old=PRIOR_TEMPLATE_PIN, gen12_template_pin_new=sha(canon(f2)),
         r12c_request_sha256=sha(r12c_raw),
         gen15_deployment_fields_draft_sha256=sha(canon(d15n)), gen15_deployment_id_in_request=d15['deployment_id'],
         ledger_active_rows=[(x['generation'], x['manifest_id']) for x in sorted(act, key=lambda x: x['generation'])],
         files={n: sha(bb) for n, bb in files.items()})
(out / 'summary.json').write_text(json.dumps(s, indent=1) + '\n')
print(json.dumps(s, indent=1)); print('G15_KPLUS_OUT=' + str(out))
