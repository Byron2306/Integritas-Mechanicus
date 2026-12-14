#!/usr/bin/python3
"""GEN15 D1(a). As byron, read-only except OUT. Builds the PCR 11 re-baseline inputs offline (design:
gen15/PCR11-REBASELINE-DESIGN.md). Spends nothing, signs nothing, needs no root, touches no provider.
  python3 g15-02-pcr11-rebaseline-build.py [--forecast-manifest-digest sha256:<gen15 G4 digest>]
Writes ~/arda-gen15-prep/out/pcr11-rebaseline-<stamp>/:
  approved-pcrs.json   new 7-PCR baseline (public-r13 format: indent 2, sorted keys)
  r13-enrollment.json  canonical R13_ENROLLMENT for the arda-r13-verifier worker (public data only)
  r13-enrollment.OLD.json  the enrollment the worker holds today (rollback value)
  policy.sha256        new arda.r13.pcr_policy.v2 digest
  r12b-boot-template.json  gen12 boot-deployment template with only r13_policy_sha256 changed (canonical fields)
  r12b-request.json    out/r12-request.json byte-for-byte with only r13_policy_sha256 changed (input to encode-template)
  summary.json         every old/new hash
PCR 11 is recomputed from the active generation row (pcr11_binding_state.json) and must equal the live PCR."""
import argparse, hashlib, json, os, sys, time
from pathlib import Path
ap = argparse.ArgumentParser()
ap.add_argument('--witness', default=str(Path.home() / 'arda-gen15-work/arda-pq-witnesses'))
ap.add_argument('--binding-state', default='/var/lib/arda/attestation/state/pcr11_binding_state.json')
ap.add_argument('--pcr-dir', default='/sys/class/tpm/tpm0/pcr-sha256')
ap.add_argument('--r12-request', default=str(Path.home() / 'arda-gen13-prep/out/r12-request.json'))
ap.add_argument('--forecast-manifest-digest', default=None)
ap.add_argument('--out', default=None)
a = ap.parse_args()
sys.path.insert(0, a.witness + '/r13-source')
import r13_v2 as r
from cryptography.hazmat.primitives import serialization
IDX = ['0', '1', '4', '7', '8', '9', '11']
OLD_POLICY = 'b3e9b811e00eea0e27e20ae30ba555aee78fc1d3fae64fbad3a25ea129825f5e'
OLD_TEMPLATE_PIN = 'ae01a888e4dc9cc43f247c5b692a705b51850e58b50c34aefad60bc9b19af9a3'
sha = lambda b: hashlib.sha256(b).hexdigest()
canon = lambda o: json.dumps(o, sort_keys=True, separators=(',', ':')).encode()
def pcr11(manifest_digest, policy_generation):
    c = bytes(32)
    for d in (bytes.fromhex(manifest_digest.removeprefix('sha256:')), hashlib.sha256(policy_generation.encode()).digest()):
        c = hashlib.sha256(c + d).digest()
    return c.hex()
pub = Path(a.witness) / 'providers/public-r13'
ak = serialization.load_pem_public_key((pub / 'ak-public.pem').read_bytes())
raw_old = (pub / 'approved-pcrs.json').read_bytes(); old = json.loads(raw_old)
assert sorted(old, key=int) == IDX and (json.dumps(old, indent=2, sort_keys=True) + '\n').encode() == raw_old, 'public-r13 format'
po = r.NodePolicy(ak, old); assert po.sha256 == OLD_POLICY, 'public-r13 no longer hashes to b3e9b811'
st = json.loads(Path(a.binding_state).read_text())
p11 = pcr11(st['manifest_digest'], st['policy_generation'])
live = {i: (Path(a.pcr_dir) / i).read_text().strip().lower() for i in IDX}
assert p11 == live['11'] == st['pcr_after'], f'PCR 11 {live["11"][:12]} is not the chain of the active row {p11[:12]}'
new = dict(old, **{'11': p11})
bad = [i for i in IDX if live[i] != new[i]]
assert not bad, f'live PCRs {bad} differ from the approved set (wrong GRUB entry?)'
pn = r.NodePolicy(ak, new)
spki = ak.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
enroll = lambda p: r.canonical(dict(verifier_id='cloudflare-r13-v2', node_id='lenovo-valinor', ak_spki_b64=r.encode(spki),
                                    ak_spki_sha256=p.ak_sha256, pcrs=dict(p.pcrs)))
req_raw = Path(a.r12_request).read_bytes(); req = json.loads(req_raw); f = req['boot_deployment_fields']
assert sha(canon(f)) == OLD_TEMPLATE_PIN and f['r13_policy_sha256'] == OLD_POLICY, 'r12 template is not the signed gen12 template'
f2 = dict(f, r13_policy_sha256=pn.sha256)
out = Path(a.out or Path.home() / f'arda-gen15-prep/out/pcr11-rebaseline-{time.strftime("%Y%m%dT%H%M%S")}')
out.mkdir(mode=0o700, parents=True, exist_ok=False)
raw_new = (json.dumps(new, indent=2, sort_keys=True) + '\n').encode()
files = {'approved-pcrs.json': raw_new, 'r13-enrollment.json': enroll(pn), 'r13-enrollment.OLD.json': enroll(po),
         'policy.sha256': (pn.sha256 + '\n').encode(), 'r12b-boot-template.json': canon(f2),
         'r12b-request.json': req_raw.replace(OLD_POLICY.encode(), pn.sha256.encode())}
assert req_raw.count(OLD_POLICY.encode()) == 1 and json.loads(files['r12b-request.json'])['boot_deployment_fields'] == f2
for n, b in files.items(): (out / n).write_bytes(b)
s = dict(boot_id=st['boot_id'], active_row=st['manifest_id'], active_row_digest=st['manifest_digest'],
         pcr11_old=old['11'], pcr11_new=p11, ak_spki_sha256=po.ak_sha256,
         approved_pcrs_file_old=sha(raw_old), approved_pcrs_file_new=sha(raw_new),
         r13_policy_old=po.sha256, r13_policy_new=pn.sha256,
         r13_enrollment_old=sha(files['r13-enrollment.OLD.json']), r13_enrollment_new=sha(files['r13-enrollment.json']),
         gen12_template_pin_old=OLD_TEMPLATE_PIN, gen12_template_pin_new=sha(canon(f2)))
if a.forecast_manifest_digest:
    fp = pcr11(a.forecast_manifest_digest, st['policy_generation'])
    s.update(forecast_gen15_manifest_digest=a.forecast_manifest_digest, forecast_pcr11_after_gen15=fp,
             forecast_policy_after_gen15=r.NodePolicy(ak, dict(new, **{'11': fp})).sha256)
(out / 'summary.json').write_text(json.dumps(s, indent=1) + '\n')
print(json.dumps(s, indent=1)); print('G15_PCR11_REBASELINE_OUT=' + str(out))
