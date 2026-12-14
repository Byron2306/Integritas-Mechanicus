
import sys,json,os,hashlib,re
from pathlib import Path
sys.path.insert(0,"/home/byron/arda-cf-hss-v5.XXzqCEWF/arda-cf-hss-v5/tools")
import cf_operator as cf
R=Path("/home/byron/arda-gen15-prep/out/w-renewal/run-20261214")
cf.PATHS["renew"]="/v1/renew-existing-cf"
c=cf.load_config(R/"cf-fresh-ceremony.8tojyn11/cf-config.json","cc05b933ca54d640bc7877b4ea6fd3e45859d3e195551a411bec7c534856e75f")
oldc=cf.strict_load(Path("/home/byron/arda-pq-enrollment-review.boSQi3bV/ceremony.json").read_bytes())
assert cf.digest(cf.canonical(oldc))=="ed506e9d31ce6eff9cbfb3c8ecc1d89308d3d61a7845111d0631a37f71759ec9"
oldreg=Path("/home/byron/arda-pq-enrollment-review.boSQi3bV/cloudflare-registration.json").read_bytes()
assert cf.digest(oldreg)=="f497b76d2806bec9557bdc5af7605ad318fb560ca70278b583fded710662beae" and oldreg==cf.canonical(json.loads(oldreg))
body={"action":"renew_existing_cloudflare_key","ceremony_sha256":c["ceremony_sha256"],"config_sha256":"cc05b933ca54d640bc7877b4ea6fd3e45859d3e195551a411bec7c534856e75f",
 "expected_key_sha256":"0718f17f402d9f4454eafd163fcecf79f984e5bbff4746e90b46c0fd21ce2df5","expected_next_leaf":7,"old_ceremony":oldc,
 "old_registration_sha256":"f497b76d2806bec9557bdc5af7605ad318fb560ca70278b583fded710662beae"}
assert len(cf.canonical(body))<=4096
D=R/"cf-renew-leaf7";D.mkdir(mode=0o700)   # fails if exists: guarantees a single attempt by this script
cf.save_response(D/"request-body.json",cf.canonical(body))
print("REQUEST_SHA256",cf.digest(cf.canonical(body)),flush=True)
token=Path("/home/byron/arda-cf-enrollment.WRmoy3G0/setup-client.token").read_text().strip()
res=cf.curl_request("/v1/renew-existing-cf",token,body)
cf.save_response(D/"response.json",res["body"])
meta={k:v for k,v in res.items() if k!="body"};cf.save_response(D/"transport.json",cf.canonical(meta));print(json.dumps(meta))
if res["http_status"]==200:
    out=cf.strict_load(res["body"]);cf.closed(out);rc=out["receipt"]
    cf.save_response(D/"cloudflare-registration.json",cf.canonical(out["registration"]))
    cf.save_response(D/"renewal-receipt.json",cf.canonical(rc))
    print("RECEIPT",json.dumps(rc,sort_keys=True));print("receipt_sha256",out.get("receipt_sha256"),cf.digest(cf.canonical(rc)))
    print("REG_SHA256",cf.digest(cf.canonical(out["registration"])))
else:
    print("BODY",res["body"][:300])
