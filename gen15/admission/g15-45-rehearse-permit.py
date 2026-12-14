#!/usr/bin/python3
"""GEN15 dry run. As byron. request -> context -> permit -> host verifier, offline, with a DISPOSABLE Ed25519
key in a temp dir (never the real permit key) and dummy certificate/Rekor digests (g14-45 equivalent).
  python3 g15-45-rehearse-permit.py OUT/g15-request.REHEARSAL.json"""
import json, sys
sys.path.insert(0, __import__('os').path.dirname(__import__('os').path.abspath(__file__)))
from gen15_common import *
proposal, admission, code = gen15_code()
pt = permit_tool(code)
ctx_now = json.loads((APPROVAL_G14 / 'approved-context.json').read_bytes())
res = rehearse_permit(admission, pt, Path(sys.argv[1]).read_bytes(), enrollment_sha256=ctx_now['enrollment_sha256'])
print(json.dumps(dict(result='GEN15_PERMIT_REHEARSAL=PASS', production_authorized=False, **res), indent=1))
