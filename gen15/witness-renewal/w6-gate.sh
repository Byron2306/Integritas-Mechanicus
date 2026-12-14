set -eu
R=$HOME/arda-gen15-prep/out/w-renewal/run-20261214; cd $R
B=$HOME/arda-cf-hss-v5.XXzqCEWF/arda-cf-hss-v5; CS=8c3416c5a6fc7f27b03bb7d315653d794cd292aad3e520de122c72e57e9339f3
cp hfout/hf-renewal/hf-registration.json hf-registration.json
docker run --rm --pull=never --network none --read-only --user $(id -u):$(id -g) -w /app -e PYTHONPATH=/app --tmpfs /tmp:rw,size=32m --mount type=bind,src=$R,dst=/v,readonly --entrypoint python3 ghcr.io/byron2306/arda-pq-witness@sha256:02dc4bacda942f58d040cc9093174d2cd6fc84fafc098bf0263a4ff61bda99bd /v/verify_records.py $CS github-registration.json hf-registration.json
python3 $B/tools/cf_operator.py status --config cf-fresh-ceremony.8tojyn11/cf-config.json --config-sha256 cc05b933ca54d640bc7877b4ea6fd3e45859d3e195551a411bec7c534856e75f --output-parent $R --token-file $HOME/arda-cf-enrollment.WRmoy3G0/setup-client.token > gate-status.out 2>&1
D=$(sed -n "s/^PUBLIC_OUTPUT_DIR=//p" gate-status.out)
python3 - "$D/response.json" <<'PY'
import json,sys
s=json.load(open(sys.argv[1]));k=s["key"]
ok=(s["ceremony_sha256"]=="8c3416c5a6fc7f27b03bb7d315653d794cd292aad3e520de122c72e57e9339f3" and s["config_sha256"]=="cc05b933ca54d640bc7877b4ea6fd3e45859d3e195551a411bec7c534856e75f"
 and k["state"]=="ACTIVE" and k["key_sha256"]=="0718f17f402d9f4454eafd163fcecf79f984e5bbff4746e90b46c0fd21ce2df5" and k["next_leaf"]==7
 and k["ceremony_sha256"]=="ed506e9d31ce6eff9cbfb3c8ecc1d89308d3d61a7845111d0631a37f71759ec9" and s["cached_registration_present"] and s["anchor_read_check"]["ok"])
print("status:",k["state"],k["key_sha256"][:16],"next_leaf",k["next_leaf"],"key ceremony",k["ceremony_sha256"][:12],"anchor",s["anchor_read_check"]["reason"])
print("CF_STATUS_GATE", "PASS" if ok else "FAIL")
PY
echo "unauth renew route: $(curl -s -o /dev/null -w %{http_code} -X POST https://arda-pq-release-witness.dio-workflows.workers.dev/v1/renew-existing-cf)"
echo "now $(date +%s) window end 1797348599"
