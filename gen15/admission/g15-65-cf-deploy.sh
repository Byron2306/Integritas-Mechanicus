#!/usr/bin/env bash
# GEN15 Cloudflare deploy (g14-65 equivalent) of the cf-gen15 build: the deployed bundle + make_cf_gen15.py
# (/v1/renew-existing-cf route + release-config generation 15), with public values from a JSON file.
#   bash g15-65-cf-deploy.sh <variables.json> --plan                       offline: builds the patched scratch copy in a
#                                                                           temp dir, checks it, prints the exact wrangler
#                                                                           commands, deletes the copy. Contacts nothing.
#   bash g15-65-cf-deploy.sh <variables.json> --provider-change-approved   **PROVIDER-CHANGING (Byron only)**
# v2 (14 Dec 2026, after the W run): values go in with 'wrangler secret bulk <file>' plus 'wrangler deploy --keep-vars';
# no per-name command-line variables. The live worker binds ARDA_CF_CONFIG_JSON/_SHA256 as SECRETS, and a command-line
# var of the same name collides. Names still bound as plain_text vars (gen14 left ARDA_CF_ENROLLMENT_JSON/ARDA_CF_RELEASE_*
# as vars) can't be turned into secrets in place: if any target is plain_text, the script first deploys WITHOUT
# --keep-vars (drops the plain vars; secrets and the Durable Object are kept) and then runs secret bulk, and only if the
# file covers EVERY plain var.
# Spend-path enables (ARDA_CF_ALLOW_EXISTING_KEY_RENEWAL, ARDA_CF_RELEASE_ENABLED other than "false") are refused in live
# mode unless G15_CF_ALLOW_SPEND_PATH_ENABLE=1 (needs Byron's explicit go for the spend that path allows).
# Only allow-listed PUBLIC names are accepted. No token is read or printed (the review client token is re-put only
# when G15_CF_PUT_REVIEW_TOKEN=1, piped from its file). The deployed bundle dir itself is not modified.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
V=$(readlink -f "${1:?variables.json}"); MODE=${2:?--plan or --provider-change-approved}
case "$MODE" in --plan|--provider-change-approved) ;; *) echo "mode must be --plan or --provider-change-approved"; exit 1;; esac
[ -f "$V" ] || { echo "no variables file: $V"; exit 1; }
SRC=${G15_CF_BUNDLE:-$HOME/arda-cf-hss-v5.XXzqCEWF/arda-cf-hss-v5}
TOK=${G15_CF_REVIEW_TOKEN_FILE:-$HOME/arda-gen13-prep/out/cf-review-client.token}
URL=https://arda-pq-release-witness.dio-workflows.workers.dev
ALLOW="ARDA_CF_CONFIG_JSON ARDA_CF_CONFIG_SHA256 ARDA_CF_ENROLLMENT_JSON ARDA_CF_RELEASE_CONFIG_JSON ARDA_CF_RELEASE_CONFIG_SHA256 ARDA_CF_RELEASE_ENABLED ARDA_CF_ALLOW_EXISTING_KEY_RENEWAL"
SPEND=$(python3 -I -B - "$V" "$ALLOW" <<'PY'
import json, sys, hashlib, re
v = json.load(open(sys.argv[1])); allow = set(sys.argv[2].split())
assert type(v) is dict and v, "variables file must be a non-empty JSON object"
bad = sorted(set(v) - allow); assert not bad, f"non-allow-listed variables: {bad}"
assert all(type(x) is str and len(x.encode()) <= 5120 for x in v.values()), "variable type/size"
for j, s in (("ARDA_CF_RELEASE_CONFIG_JSON", "ARDA_CF_RELEASE_CONFIG_SHA256"), ("ARDA_CF_CONFIG_JSON", "ARDA_CF_CONFIG_SHA256")):
    if j in v or s in v: assert j in v and s in v and hashlib.sha256(v[j].encode()).hexdigest() == v[s], f"{s} mismatch"
if "ARDA_CF_RELEASE_CONFIG_JSON" in v:
    assert json.loads(v["ARDA_CF_RELEASE_CONFIG_JSON"])["expected"]["generation"] == 15, "release config is not generation 15"
if "ARDA_CF_ALLOW_EXISTING_KEY_RENEWAL" in v:
    assert re.fullmatch("[0-9a-f]{64}", v["ARDA_CF_ALLOW_EXISTING_KEY_RENEWAL"]), "renewal enable must be the ceremony sha256"
if "ARDA_CF_RELEASE_ENABLED" in v:
    assert v["ARDA_CF_RELEASE_ENABLED"] in ("true", "false"), "ARDA_CF_RELEASE_ENABLED must be true or false"
spend = sorted(k for k in v if k == "ARDA_CF_ALLOW_EXISTING_KEY_RENEWAL" or (k == "ARDA_CF_RELEASE_ENABLED" and v[k] != "false"))
print("G15_CF_VARIABLES_OK", ", ".join(sorted(v)), file=sys.stderr)
print(" ".join(spend))
PY
)
if [ -n "$SPEND" ]; then
  echo "G15_CF_SPEND_PATH_ENABLE: $SPEND (this deploy would open a CF HSS signing path)"
  if [ "$MODE" = --provider-change-approved ] && [ "${G15_CF_ALLOW_SPEND_PATH_ENABLE:-0}" != 1 ]; then
    echo "REFUSED: spend-path enable needs Byron's explicit go; set G15_CF_ALLOW_SPEND_PATH_ENABLE=1 only then"; exit 3
  fi
fi
STAMP=$(date +%Y%m%dT%H%M%S)
if [ "$MODE" = --plan ]; then D=$(mktemp -d /tmp/g15-cf-plan-XXXXXX); trap 'rm -rf "$D"' EXIT
else D=${G15_OUT:-$HOME/arda-gen15-prep/out}/cf-deploy-$STAMP; mkdir -p "$D"; fi
B=$D/bundle; mkdir -p "$B"
( cd "$SRC" && tar cf - --exclude=node_modules --exclude=.wrangler . ) | tar xf - -C "$B"
python3 -B "$HERE/../witness-renewal/make_cf_gen15.py" "$B" --deploy-bundle
grep -q "expected.generation===15" "$B/cloudflare/release-config.mjs" || { echo "release-config not generation 15"; exit 1; }
grep -q "/v1/renew-existing-cf" "$B/cloudflare/hss-enrollment.mjs" || { echo "renewal route missing"; exit 1; }
ln -s "$SRC/providers/cloudflare/node_modules" "$B/providers/cloudflare/node_modules"
W="./node_modules/.bin/wrangler"
SIZES=$(python3 -c 'import json,sys;v=json.load(open(sys.argv[1]));print(" ".join(k+"=<"+str(len(v[k]))+" bytes>" for k in sorted(v)))' "$V")
if [ "$MODE" = --plan ]; then
  echo "G15_CF_DEPLOY_PLAN (nothing contacted). Patched bundle verified (route + generation 15). PROVIDER-CHANGING commands:"
  echo "  [PROVIDER] cd <cf-deploy-dir>/bundle/providers/cloudflare"
  echo "  [PROVIDER] $W versions view <current> --json   (binding names/types only; decides keep-vars vs migrate)"
  echo "  [PROVIDER] $W deploy --dry-run --keep-vars"
  echo "  [PROVIDER] no target is a plain_text var: $W secret bulk <variables.json>  then  $W deploy --keep-vars"
  echo "  [PROVIDER] targets are plain_text vars (file must cover all of them): $W deploy  then  $W secret bulk <variables.json>"
  echo "  [PROVIDER]   secret bulk values: $SIZES"
  echo "  [PROVIDER] $W versions view <new> --json   (every target must be secret_text)"
  echo "  [PROVIDER] curl -fsS $URL/healthz"
  exit 0
fi
cd "$B/providers/cloudflare"
bindings() {   # names and types only, never values
  local id; id=$($W deployments status --json 2>/dev/null | python3 -c 'import json,sys;d=json.load(sys.stdin);print(d["versions"][0]["version_id"])')
  $W versions view "$id" --json 2>/dev/null | python3 -c 'import json,sys;d=json.load(sys.stdin);r=d.get("resources",d);print(json.dumps({"version":sys.argv[1],"bindings":{b["name"]:b["type"] for b in r.get("bindings",[])}}))' "$id"
}
bindings > "$D/bindings-before.json"
MIG=$(python3 - "$D/bindings-before.json" "$V" <<'PY'
import json, sys
b = json.load(open(sys.argv[1]))["bindings"]; v = json.load(open(sys.argv[2]))
plain = {k for k, t in b.items() if t == "plain_text"}; hit = plain & set(v)
if hit:
    assert plain <= set(v), "plain vars %s would be dropped by the migrating deploy; add them to the file" % sorted(plain - set(v))
    print("migrate")
else: print("keep")
PY
)
echo "pre healthz: $(curl -s $URL/healthz | head -c 300)"
echo "binding mode: $MIG (before: $(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["bindings"])' "$D/bindings-before.json"))"
if [ "${G15_CF_PUT_REVIEW_TOKEN:-0}" = 1 ]; then umask 077; [ -e "$TOK" ] || openssl rand -hex 32 > "$TOK"; $W secret put ARDA_CF_REVIEW_CLIENT_TOKEN < "$TOK" 2>&1 | tail -1; fi
$W deploy --dry-run --keep-vars 2>&1 | tail -3
if [ "$MIG" = migrate ]; then
  $W deploy 2>&1 | grep -iE "upload|deploy|version|error" | tail -4
  $W secret bulk "$V" 2>&1 | grep -iE "success|error|created" | tail -8
else
  $W secret bulk "$V" 2>&1 | grep -iE "success|error|created" | tail -8
  $W deploy --keep-vars 2>&1 | grep -iE "upload|deploy|version|error" | tail -4
fi
sleep 8
bindings > "$D/bindings-after.json"
python3 - "$D/bindings-after.json" "$V" <<'PY'
import json, sys
b = json.load(open(sys.argv[1])); v = json.load(open(sys.argv[2]))
wrong = {k: b["bindings"].get(k) for k in v if b["bindings"].get(k) != "secret_text"}
assert not wrong, "targets not bound as secrets: %s" % wrong
print("G15_CF_DEPLOY_BINDINGS_OK version=%s %s" % (b["version"], sorted(b["bindings"])))
PY
echo "post healthz: $(curl -s $URL/healthz | head -c 600)"
echo "deployed from $B"
