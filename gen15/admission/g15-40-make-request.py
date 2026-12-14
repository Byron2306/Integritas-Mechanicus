#!/usr/bin/python3
"""GEN15 G6a. As byron. Seal the gen15 request from the draft for the staged gen15 manifest, this boot and
the live ring0 scope (g14-40 equivalent). Validated by the gen15 witness/host request check.

  python3 g15-40-make-request.py --manifest /var/lib/arda/projection/measured-<gen15>.json
  python3 g15-40-make-request.py --rehearsal   # gen14 manifest relabelled gen15; output *.REHEARSAL.*, never for witnesses

Writes OUT/g15-request.json (or g15-request.REHEARSAL.json) and g15-plan(.REHEARSAL).json. Does not touch /etc/arda.
The live path also checks the ledger holds this manifest as 'staged' (from a private copy of the sqlite file)."""
import argparse, json, shutil, sqlite3, sys, tempfile, time
sys.path.insert(0, __import__('os').path.dirname(__import__('os').path.abspath(__file__)))
from gen15_common import *

ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
g = ap.add_mutually_exclusive_group(required=True)
g.add_argument('--manifest', type=Path); g.add_argument('--rehearsal', action='store_true')
a = ap.parse_args()
proposal, admission, code = gen15_code()
now = int(time.time())
if a.rehearsal:
    staged = rehearsal_manifest(now); scope = staged['cgroup_kernel_id']; boot = boot_id()
else:
    staged = json.loads(a.manifest.read_bytes()); scope = ring_scope(); boot = boot_id()
    r = restore_receipt()
    assert r['boot_id'] == boot and r['scope'] == scope and r['generation'] == GEN['prior'], f'restore receipt {r} does not match this boot/scope/prior'
    td = tempfile.mkdtemp(prefix='g15-ledger-')
    shutil.copy(PROJ / 'arda_measured_generation.sqlite3', td + '/l.sqlite3')
    row = sqlite3.connect(td + '/l.sqlite3').execute(
        'select generation,state,manifest_digest,cgroup_id from arda_measured_staging where manifest_id=?',
        (staged['manifest_id'],)).fetchone()
    shutil.rmtree(td)
    md = 'sha256:' + sha(canonical({k: staged[k] for k in proposal.MANIFEST_FIELDS}))
    assert row and row[0] == 15 and row[1] == 'staged' and row[2] == md, f'ledger record {row} != staged {md}'
raw, b = build_request(proposal, DRAFT.read_bytes(), staged, boot=boot, scope=scope, now=now)
tag = '.REHEARSAL' if a.rehearsal else ''
p = write_out(f'g15-request{tag}.json', raw)
plan = json.loads(raw)['activation_plan']
write_out(f'g15-plan{tag}.json', canonical(plan))
print(json.dumps(dict(request=str(p), request_sha256=sha(raw), plan=plan, plan_sha256=sha(canonical(plan)),
                      bindings=b, rehearsal=a.rehearsal,
                      next='set arda_quorum/generation.py REVIEWED_REQUEST_SHA256 to request_sha256 before building the runtime'), indent=1))
