
import json,sys,time
from pathlib import Path
from arda_quorum.crypto import Backends
from arda_quorum.enrollment import check_record
from arda_quorum.quorum import strict_load,sha,canonical,need
raw=Path('/v/ceremony.json').read_bytes();need(sha(raw)==sys.argv[1],'ceremony_pin');c=strict_load(raw)
exp={'github':'d6aaed60d09f77fd5bdfbc6b67e9831a12696cace8871330927072822baff09f','hf':'41750e2996a98bec74bb40db35bf9f370fcdbef26c02650e029085f7abee3fe1','cloudflare':'0718f17f402d9f4454eafd163fcecf79f984e5bbff4746e90b46c0fd21ce2df5'}
b=Backends()
for f in sys.argv[2:]:
    rr=Path('/v/'+f).read_bytes();r=strict_load(rr);need(rr==canonical(r),'canonical')
    w=check_record(r,c,now=int(time.time()),backends=b);p=r['payload']
    need(w['key_sha256']==exp[w['provider']],'key_mismatch_'+w['provider'])
    print('VERIFIED',w['provider'],w['key_sha256'][:16],'pin',sha(rr),'issued',p['issued_at'],'expires',p['expires_at'])
