#!/usr/bin/env bash
# GEN15 Cloudflare deploy (g14-65 equivalent) of the cf-gen15 build: the deployed bundle + make_cf_gen15.py
# (/v1/renew-existing-cf route + release-config generation 15), with public variables from a JSON file.
#   bash g15-65-cf-deploy.sh <variables.json> --plan                       offline: builds the patched scratch copy in a
#                                                                           temp dir, checks it, prints the exact wrangler
#                                                                           commands, deletes the copy. Contacts nothing.
#   bash g15-65-cf-deploy.sh <variables.json> --provider-change-approved   **PROVIDER-CHANGING (Byron only)**
# Used twice: (W) renewal — variables ARDA_CF_CONFIG_JSON/_SHA256 (new ceremony) + ARDA_CF_ALLOW_EXISTING_KEY_RENEWAL;
#             (Q) review — g15-62's cf-review-variables.json (ARDA_CF_ENROLLMENT_JSON, ARDA_CF_RELEASE_*).
# Only allow-listed PUBLIC variable names are accepted; secrets are never passed as vars. The review client token is
# read from a file and piped to 'wrangler secret put' (never printed); the deployed bundle dir itself is not modified.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
V=$(readlink -f "${1:?variables.json}"); MODE=${2:?--plan or --provider-change-approved}
SRC=${G15_CF_BUNDLE:-$HOME/arda-cf-hss-v5.XXzqCEWF/arda-cf-hss-v5}
TOK=${G15_CF_REVIEW_TOKEN_FILE:-$HOME/arda-gen13-prep/out/cf-review-client.token}
URL=https://arda-pq-release-witness.dio-workflows.workers.dev
ALLOW="ARDA_CF_CONFIG_JSON ARDA_CF_CONFIG_SHA256 ARDA_CF_ENROLLMENT_JSON ARDA_CF_RELEASE_CONFIG_JSON ARDA_CF_RELEASE_CONFIG_SHA256 ARDA_CF_RELEASE_ENABLED ARDA_CF_ALLOW_EXISTING_KEY_RENEWAL"
python3 -I -B - "$V" "$ALLOW" <<'PY'
import json, sys, hashlib, re
v = json.load(open(sys.argv[1])); allow = set(sys.argv[2].split())
bad = sorted(set(v) - allow); assert not bad, f"non-allow-listed variables: {bad}"
assert all(type(x) is str and len(x.encode()) <= 5120 for x in v.values()), "variable type/size"
for j, s in (("ARDA_CF_RELEASE_CONFIG_JSON", "ARDA_CF_RELEASE_CONFIG_SHA256"), ("ARDA_CF_CONFIG_JSON", "ARDA_CF_CONFIG_SHA256")):
    if j in v: assert hashlib.sha256(v[j].encode()).hexdigest() == v.get(s), f"{s} mismatch"
if "ARDA_CF_RELEASE_CONFIG_JSON" in v:
    assert json.loads(v["ARDA_CF_RELEASE_CONFIG_JSON"])["expected"]["generation"] == 15, "release config is not generation 15"
if "ARDA_CF_ALLOW_EXISTING_KEY_RENEWAL" in v:
    assert re.fullmatch("[0-9a-f]{64}", v["ARDA_CF_ALLOW_EXISTING_KEY_RENEWAL"]), "renewal enable must be the ceremony sha256"
print("G15_CF_VARIABLES_OK", ", ".join(sorted(v)))
PY
STAMP=$(date +%Y%m%dT%H%M%S)
if [ "$MODE" = --plan ]; then D=$(mktemp -d /tmp/g15-cf-plan-XXXXXX); trap 'rm -rf "$D"' EXIT
elif [ "$MODE" = --provider-change-approved ]; then D=${G15_OUT:-$HOME/arda-gen15-prep/out}/cf-deploy-$STAMP; mkdir -p "$D"
else echo "mode must be --plan or --provider-change-approved"; exit 1; fi
B=$D/bundle; mkdir -p "$B"
( cd "$SRC" && tar cf - --exclude=node_modules --exclude=.wrangler . ) | tar xf - -C "$B"
python3 -B "$HERE/../witness-renewal/make_cf_gen15.py" "$B" --deploy-bundle
grep -q "expected.generation===15" "$B/cloudflare/release-config.mjs" || { echo "release-config not generation 15"; exit 1; }
grep -q "/v1/renew-existing-cf" "$B/cloudflare/hss-enrollment.mjs" || { echo "renewal route missing"; exit 1; }
ln -s "$SRC/providers/cloudflare/node_modules" "$B/providers/cloudflare/node_modules"
W="./node_modules/.bin/wrangler"
ARGS=$(python3 -c 'import json,sys,shlex;v=json.load(open(sys.argv[1]));print(" ".join("--var "+shlex.quote(k+":"+v[k]) for k in sorted(v)))' "$V")
SHOW=$(python3 -c 'import json,sys;v=json.load(open(sys.argv[1]));print(" ".join("--var "+k+":<"+str(len(v[k]))+" bytes from variables.json>" for k in sorted(v)))' "$V")
if [ "$MODE" = --plan ]; then
  echo "G15_CF_DEPLOY_PLAN (nothing contacted). Patched bundle verified (route + generation 15). PROVIDER-CHANGING commands:"
  echo "  [PROVIDER] cd <cf-deploy-dir>/bundle/providers/cloudflare"
  echo "  [PROVIDER] $W secret put ARDA_CF_REVIEW_CLIENT_TOKEN < $TOK      (only if the review token changes; never printed)"
  echo "  [PROVIDER] $W deploy --dry-run --keep-vars $SHOW"
  echo "  [PROVIDER] $W deploy --keep-vars $SHOW"
  echo "  [PROVIDER] curl -fsS $URL/healthz"
  exit 0
fi
cd "$B/providers/cloudflare"
echo "pre healthz: $(curl -s $URL/healthz | head -c 400)"
umask 077; [ -e "$TOK" ] || openssl rand -hex 32 > "$TOK"
$W secret put ARDA_CF_REVIEW_CLIENT_TOKEN < "$TOK" 2>&1 | tail -2
eval "$W deploy --dry-run --keep-vars $ARGS" 2>&1 | tail -4
eval "$W deploy --keep-vars $ARGS" 2>&1 | grep -iE "upload|deploy|version|error|https" | tail -6
sleep 8
echo "post healthz: $(curl -s $URL/healthz | head -c 600)"
echo "deployed from $B"
