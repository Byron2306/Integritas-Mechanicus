#!/usr/bin/python3
"""Apply the gen15 Cloudflare witness change to a SCRATCH copy of the CF deploy repo
(~/arda-pq-witnesses-cf-review-20261117, branch candidate/cloudflare-hss-v5-20261115):

    python3 make_cf_gen15.py <copy> [--check] [--deploy-bundle]

  --deploy-bundle: the copy is the DEPLOYED bundle (~/arda-cf-hss-v5.XXzqCEWF/arda-cf-hss-v5), which ships no tests or
  test fixtures: release-fixtures.mjs is not edited and hss-renewal.test.mjs is not copied (runtime files identical).

  1. new cloudflare/hss-renewal.mjs + hss-renewal.test.mjs: POST /v1/renew-existing-cf, existing-key
     renewal of the enrolled HSS key under a fresh ceremony (one guarded leaf, explicit per-ceremony enable
     ARDA_CF_ALLOW_EXISTING_KEY_RENEWAL=<ceremony sha256>, idempotent replay, previous registration archived);
  2. route wiring in cloudflare/hss-enrollment.mjs and providers/cloudflare/worker.mjs;
  3. stage pin: cloudflare/release-config.mjs expected.generation 14 -> 15 (gen15 request), fixtures ported.
Exact-string edits with exact counts; aborts on drift. Never run against Byron's checkout."""
import shutil, sys
from pathlib import Path
HERE = Path(__file__).resolve().parent
EDITS = {
 'cloudflare/hss-enrollment.mjs': [
  ("import {encode64,registrationPayload,replaceOrphan,publicReceipt} from './hss-rotation.mjs';",
   "import {encode64,registrationPayload,replaceOrphan,publicReceipt} from './hss-rotation.mjs';\nimport {checkRenewalRequest,renewExisting} from './hss-renewal.mjs';", 1),
  ("['/v1/enroll-cf','/v1/self-test','/v1/replace-orphaned-key']", "['/v1/enroll-cf','/v1/self-test','/v1/replace-orphaned-key','/v1/renew-existing-cf']", 1),
  ("   if(path==='/v1/replace-orphaned-key')need(", "   if(path==='/v1/renew-existing-cf')checkRenewalRequest(input,c,this.env);\n   else if(path==='/v1/replace-orphaned-key')need(", 1),
  ("   if(path==='/v1/self-test'){",
   "   if(path==='/v1/renew-existing-cf'){\n"
   "    const oldConfig={...c,ceremony:input.old_ceremony,ceremony_sha256:await sha(canonical(input.old_ceremony))},raw=canonical(oldConfig);\n"
   "    await configuration({ARDA_CF_CONFIG_JSON:decode(raw),ARDA_CF_CONFIG_SHA256:await sha(raw)},this.wasmSha,this.clock(),{readOnly:true});\n"
   "    const out=await renewExisting({storage:this.storage,engine:this.engine,anchor:this.anchorFactory(c.anchor),c,input,clock:this.clock,validateCurrent:()=>configuration(this.env,this.wasmSha,this.clock())});\n"
   "    return reply(200,{registration:out.registration,receipt:out.receipt,receipt_sha256:await sha(canonical(out.receipt))});\n"
   "   }\n"
   "   if(path==='/v1/self-test'){", 1),
 ],
 'providers/cloudflare/worker.mjs': [
  ("['/v1/enroll-cf','/v1/self-test','/v1/replace-orphaned-key','/v1/review-vote']",
   "['/v1/enroll-cf','/v1/self-test','/v1/replace-orphaned-key','/v1/renew-existing-cf','/v1/review-vote']", 1),
 ],
 'cloudflare/release-config.mjs': [
  ("need(c.expected.generation===14&&", "need(c.expected.generation===15&&", 1),
 ],
}
NEW = ('cloudflare/hss-renewal.mjs', 'cloudflare/hss-renewal.test.mjs')
FIXTURE_EDITS = {   # the stage fixture the release-config tests share (generation 14 -> 15)
 'cloudflare/release-fixtures.mjs': [("const expected={generation:14,", "const expected={generation:15,", 1)],
}


def apply(root, check=False, bundle=False):
    root = Path(root); out = {}
    for rel, edits in ({**EDITS} if bundle else {**EDITS, **FIXTURE_EDITS}).items():
        t = (root / rel).read_text()
        for old, new, n in edits:
            c = t.count(old)
            if c != n: raise SystemExit(f'{rel}: expected {n} x {old[:60]!r}, found {c}')
            t = t.replace(old, new)
        out[rel] = t
    if check: print('CF_CHECK_OK', len(out)); return
    for rel, t in out.items(): (root / rel).write_text(t)
    for rel in NEW:
        if bundle and rel.endswith('.test.mjs'): continue
        shutil.copyfile(HERE / rel, root / rel)
    print('CF_GEN15_APPLIED', len(out) + len([r for r in NEW if not (bundle and r.endswith('.test.mjs'))]), 'files' + (' (deploy bundle)' if bundle else ''))


if __name__ == '__main__':
    apply(sys.argv[1], check='--check' in sys.argv[2:], bundle='--deploy-bundle' in sys.argv[2:])
