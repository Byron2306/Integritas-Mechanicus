#!/usr/bin/env bash
# GEN16 Cloudflare deploy (g15-65 equivalent) of the cf-gen16 build: live quorum bundle + make_cf_gen16.py
# (preserving /v1/renew-existing-cf and /v1/quorum-vote, updating release-config to generation 16).
#   bash g16-65-cf-deploy.sh <variables.json> --plan                       offline: builds scratch copy, checks it, deletes it.
#   bash g16-65-cf-deploy.sh <variables.json> --provider-change-approved   **PROVIDER-CHANGING (Byron only)**
# Spend-path enables (ARDA_CF_ALLOW_EXISTING_KEY_RENEWAL, ARDA_CF_RELEASE_ENABLED other than "false") are refused
# in live mode unless G16_CF_ALLOW_SPEND_PATH_ENABLE=1.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
V=$(readlink -f "${1:?variables.json}"); MODE=${2:?--plan or --provider-change-approved}
case "$MODE" in --plan|--provider-change-approved) ;; *) echo "mode must be --plan or --provider-change-approved"; exit 1;; esac
[ -f "$V" ] || { echo "no variables file: $V"; exit 1; }
SRC=${G16_CF_BUNDLE:-$HOME/arda-gen16-quorum-rollout-20261220T003915/cf-deploy/bundle}
NODE_MODS_SRC=${G16_CF_NODE_MODULES:-$HOME/arda-cf-hss-v5.XXzqCEWF/arda-cf-hss-v5/providers/cloudflare/node_modules}
TOK=${G16_CF_REVIEW_TOKEN_FILE:-$HOME/arda-gen13-prep/out/cf-review-client.token}
URL=https://arda-pq-release-witness.dio-workflows.workers.dev
ALLOW="ARDA_CF_CONFIG_JSON ARDA_CF_CONFIG_SHA256 ARDA_CF_ENROLLMENT_JSON ARDA_CF_RELEASE_CONFIG_JSON ARDA_CF_RELEASE_CONFIG_SHA256 ARDA_CF_RELEASE_ENABLED ARDA_CF_ALLOW_EXISTING_KEY_RENEWAL"
SPEND=$(python3 -I -B - "$V" "$ALLOW" <<'PY'
import hashlib, json, re, sys
v = json.load(open(sys.argv[1])); allow = set(sys.argv[2].split())
assert type(v) is dict and v, "variables file must be a non-empty JSON object"
bad = sorted(set(v) - allow); assert not bad, f"non-allow-listed variables: {bad}"
assert all(type(x) is str and len(x.encode()) <= 5120 for x in v.values()), "variable type/size"
for j, s in (("ARDA_CF_RELEASE_CONFIG_JSON", "ARDA_CF_RELEASE_CONFIG_SHA256"), ("ARDA_CF_CONFIG_JSON", "ARDA_CF_CONFIG_SHA256")):
    if j in v or s in v:
        assert j in v and s in v and hashlib.sha256(v[j].encode()).hexdigest() == v[s], f"{s} mismatch"
if "ARDA_CF_RELEASE_CONFIG_JSON" in v:
    assert json.loads(v["ARDA_CF_RELEASE_CONFIG_JSON"])["expected"]["generation"] == 16, "release config is not generation 16"
if "ARDA_CF_ALLOW_EXISTING_KEY_RENEWAL" in v:
    assert re.fullmatch("[0-9a-f]{64}", v["ARDA_CF_ALLOW_EXISTING_KEY_RENEWAL"]), "renewal enable must be the ceremony sha256"
if "ARDA_CF_RELEASE_ENABLED" in v:
    assert v["ARDA_CF_RELEASE_ENABLED"] in ("true", "false"), "ARDA_CF_RELEASE_ENABLED must be true or false"
spend = sorted(k for k in v if k == "ARDA_CF_ALLOW_EXISTING_KEY_RENEWAL" or (k == "ARDA_CF_RELEASE_ENABLED" and v[k] != "false"))
print("G16_CF_VARIABLES_OK", ", ".join(sorted(v)), file=sys.stderr)
print(" ".join(spend))
PY
)
if [ -n "$SPEND" ]; then
  echo "G16_CF_SPEND_PATH_ENABLE: $SPEND (this deploy would open a CF HSS signing path)"
  if [ "$MODE" = --provider-change-approved ] && [ "${G16_CF_ALLOW_SPEND_PATH_ENABLE:-0}" != 1 ]; then
    echo "REFUSED: spend-path enable needs Byron's explicit go; set G16_CF_ALLOW_SPEND_PATH_ENABLE=1 only then"; exit 3
  fi
fi
STAMP=$(date +%Y%m%dT%H%M%S)
if [ "$MODE" = --plan ]; then D=$(mktemp -d /tmp/g16-cf-plan-XXXXXX); trap 'rm -rf "$D"' EXIT
else D=${G16_OUT:-$HOME/arda-gen16-prep/out}/cf-deploy-$STAMP; mkdir -p "$D"; fi
B=$D/bundle; mkdir -p "$B"
( cd "$SRC" && tar cf - --exclude=node_modules --exclude=.wrangler . ) | tar xf - -C "$B"
python3 -B "$HERE/make_cf_gen16.py" "$B" --deploy-bundle
grep -q "expected.generation===16" "$B/cloudflare/release-config.mjs" || { echo "release-config not generation 16"; exit 1; }
grep -q "/v1/renew-existing-cf" "$B/cloudflare/hss-enrollment.mjs" || { echo "renewal route missing"; exit 1; }
grep -q "/v1/quorum-vote" "$B/providers/cloudflare/worker.mjs" || { echo "quorum-vote route missing"; exit 1; }
if [ -d "$SRC/providers/cloudflare/node_modules" ]; then
  ln -s "$SRC/providers/cloudflare/node_modules" "$B/providers/cloudflare/node_modules"
elif [ -d "$NODE_MODS_SRC" ]; then
  ln -s "$NODE_MODS_SRC" "$B/providers/cloudflare/node_modules"
fi
W="./node_modules/.bin/wrangler"
SIZES=$(python3 -c 'import json,sys;v=json.load(open(sys.argv[1]));print(" ".join(k+"=<"+str(len(v[k]))+" bytes>" for k in sorted(v)))' "$V")
if [ "$MODE" = --plan ]; then
  echo "G16_CF_DEPLOY_PLAN (nothing contacted). Patched bundle verified (/v1/renew-existing-cf + /v1/quorum-vote + generation 16). PROVIDER-CHANGING commands:"
  echo "  [PROVIDER] cd <cf-deploy-dir>/bundle/providers/cloudflare"
  echo "  [PROVIDER] $W secret bulk $V   ($SIZES)"
  echo "  [PROVIDER] $W deploy --keep-vars"
  exit 0
fi
cd "$B/providers/cloudflare"
bindings() {
  local id; id=$($W versions list --json 2>/dev/null | python3 -c 'import json,sys;d=json.load(sys.stdin);print(d[-1]["id"] if d else "")')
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
echo "binding mode: $MIG"
if [ "${G16_CF_PUT_REVIEW_TOKEN:-0}" = 1 ]; then umask 077; [ -e "$TOK" ] || openssl rand -hex 32 > "$TOK"; $W secret put ARDA_CF_REVIEW_CLIENT_TOKEN < "$TOK" 2>&1 | tail -1; fi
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
print("G16_CF_DEPLOY_BINDINGS_OK version=%s %s" % (b["version"], sorted(b["bindings"])))
PY
echo "post healthz: $(curl -s $URL/healthz | head -c 600)"
echo "deployed from $B"
