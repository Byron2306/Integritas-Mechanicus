#!/usr/bin/python3
"""GEN15 G6b. As byron. Build approved-context.json (+ .sha256) for the sealed gen15 request and self-check it
with the gen15 production_admission.admission_context(). (g14-41 equivalent.)

  python3 g15-41-make-context.py --request OUT/g15-request.json --permit-public-key OUT/gen15-permit-public.pem \
      --enrollment-sha256 <sha256 of the RENEWED enrollment.json>   (required: the epoch-1 policy expires 16 Dec 14:52 SAST)
      [--deployment-sha256 0bd6731a…]   (signed gen12 boot deployment re-signed for R13 policy a032e84c; default = gen15_common.G12_DEPLOYMENT_SHA256)
Writes OUT/g15-approved-context(.REHEARSAL).json and .sha256."""
import argparse, json, sys
sys.path.insert(0, __import__('os').path.dirname(__import__('os').path.abspath(__file__)))
from gen15_common import *
ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
ap.add_argument('--request', type=Path, required=True)
ap.add_argument('--permit-public-key', type=Path, required=True)
ap.add_argument('--enrollment-sha256', required=True)
ap.add_argument('--deployment-sha256', default=G12_DEPLOYMENT_SHA256)
a = ap.parse_args()
proposal, admission, code = gen15_code()
pt = permit_tool(code)
pem = a.permit_public_key.read_bytes(); pt.public_key_check(pem)
req_raw = a.request.read_bytes()
raw, pin, expected, plan = build_context(admission, req_raw, pem, enrollment_sha256=a.enrollment_sha256,
                                         deployment_sha256=a.deployment_sha256)
tag = '.REHEARSAL' if 'REHEARSAL' in a.request.name else ''
write_out(f'g15-approved-context{tag}.json', raw, 0o644)
write_out(f'g15-approved-context{tag}.sha256', (pin + '\n').encode(), 0o644)
print(json.dumps(dict(context=json.loads(raw), context_sha256=pin, plan_sha256=sha(canonical(plan)), boot_id=expected['boot_id'],
                      permit_env=dict(ARDA_GEN14_PERMIT_PLAN_SHA256=sha(canonical(plan)), ARDA_GEN14_PERMIT_CONTEXT_SHA256=pin,
                                      ARDA_GEN14_PERMIT_BOOT_ID=expected['boot_id'])), indent=1))
