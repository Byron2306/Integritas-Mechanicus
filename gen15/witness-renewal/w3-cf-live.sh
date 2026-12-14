#!/usr/bin/env bash
# W3 live (adapted g15-65): ARDA_CF_CONFIG_JSON/_SHA256 are SECRET bindings on the deployed worker, so they are
# updated with 'wrangler secret bulk' (public values, from file), not --var. The renewal enable is also a secret so W8
# can delete it cleanly. No token is read or printed here.
set -euo pipefail
R=$HOME/arda-gen15-prep/out/w-renewal/run-20261214
SRC=$HOME/arda-cf-hss-v5.XXzqCEWF/arda-cf-hss-v5
G=$HOME/arda-foedus-gen14-work/gen15
URL=https://arda-pq-release-witness.dio-workflows.workers.dev
D=$R/cf-deploy; B=$D/bundle; mkdir -p "$B"
( cd "$SRC" && tar cf - --exclude=node_modules --exclude=.wrangler . ) | tar xf - -C "$B"
python3 -B "$G/witness-renewal/make_cf_gen15.py" "$B" --deploy-bundle
grep -q "expected.generation===15" "$B/cloudflare/release-config.mjs"
grep -q "/v1/renew-existing-cf" "$B/cloudflare/hss-enrollment.mjs"
grep -q "/v1/renew-existing-cf" "$B/providers/cloudflare/worker.mjs"
test -f "$B/cloudflare/hss-renewal.mjs"
sha256sum "$B"/cloudflare/*.mjs "$B"/providers/cloudflare/worker.mjs > "$D/deployed-files.sha256"
ln -s "$SRC/providers/cloudflare/node_modules" "$B/providers/cloudflare/node_modules"
cd "$B/providers/cloudflare"; W=./node_modules/.bin/wrangler
echo "pre unauth POST renew route: $(curl -s -o /dev/null -w %{http_code} -X POST $URL/v1/renew-existing-cf)"
echo "== dry-run"; $W deploy --dry-run --keep-vars 2>&1 | tail -6
echo "== secret bulk"; $W secret bulk "$R/cf-renewal-secrets.json" 2>&1 | grep -v -i token | tail -6
echo "== deploy"; $W deploy --keep-vars 2>&1 | grep -iE "upload|deploy|version|error|https|binding" | tail -8
sleep 10
echo "post unauth POST renew route: $(curl -s -o /dev/null -w %{http_code} -X POST $URL/v1/renew-existing-cf)"
echo "post healthz: $(curl -s $URL/healthz | head -c 300)"
echo W3_DONE
