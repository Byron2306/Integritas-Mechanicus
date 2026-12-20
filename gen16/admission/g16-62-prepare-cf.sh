#!/usr/bin/env bash
# GEN16 Cloudflare review variables for a rebind (g15-62 equivalent). As byron, NO root, NO network, no deploy.
#   bash g16-62-prepare-cf.sh <g16-60 worktree> <g16-60 out dir>
set -euo pipefail
WT=$(readlink -f "${1:?rebind worktree}"); RO=$(readlink -f "${2:?rebind out dir}")
[ -f "$RO/policy.json" ] || { echo "missing $RO/policy.json (run g16-60 first)"; exit 1; }
OUT=$RO/cf-review; [ -e "$OUT" ] && { echo "$OUT exists"; exit 1; }
mkdir -m 700 -p "$OUT"
cp "$RO/policy.json" "$OUT/policy.json"
POLICY_SHA=$(sha256sum "$OUT/policy.json" | cut -d' ' -f1)
CF_CFG=${G16_CF_CONFIG:-$HOME/arda-gen15-prep/out/cf-config-epoch2.json}
[ -f "$CF_CFG" ] || CF_CFG=$(find "$HOME/arda-gen15-prep/out" -maxdepth 3 -name "cf-config*.json" 2>/dev/null | head -n 1 || true)
[ -n "$CF_CFG" ] && [ -f "$CF_CFG" ] || { echo "missing CF config json (set G16_CF_CONFIG)"; exit 1; }
CF_SHA=$(sha256sum "$CF_CFG" | cut -d' ' -f1)
DOCKER=0
if command -v docker >/dev/null 2>&1 && docker image inspect ghcr.io/byron2306/arda-pq-witness@sha256:02dc4bacda942f58d040cc9093174d2cd6fc84fafc098bf0263a4ff61bda99bd >/dev/null 2>&1; then
  DOCKER=1
fi
IMG=ghcr.io/byron2306/arda-pq-witness@sha256:02dc4bacda942f58d040cc9093174d2cd6fc84fafc098bf0263a4ff61bda99bd
CF_MOUNT=""; CF_IN="$CF_CFG"
case "$CF_CFG" in /*) CF_MOUNT="--mount type=bind,src=$CF_CFG,dst=/cf-config.json,readonly"; CF_IN=/cf-config.json;; esac
if [ $DOCKER = 1 ]; then
  chmod 777 "$OUT"
  docker run --rm --pull=never --network=none --read-only --tmpfs /tmp --user "$(id -u):$(id -g)" \
    --mount "type=bind,src=$WT,dst=/workspace,readonly" --mount "type=bind,src=$OUT,dst=/out" $CF_MOUNT -w /workspace \
    --entrypoint python3 "$IMG" tools/prepare_cf_review.py --policy /out/policy.json --policy-sha256 "$POLICY_SHA" \
    --cf-config "$CF_IN" --cf-config-sha256 "$CF_SHA" --output-parent /out | tee "$OUT/prepare.log"
else
  ( cd "$WT" && python3 -B tools/prepare_cf_review.py --policy "$OUT/policy.json" --policy-sha256 "$POLICY_SHA" \
      --cf-config "$CF_CFG" --cf-config-sha256 "$CF_SHA" --output-parent "$OUT" ) | tee "$OUT/prepare.log"
fi
chmod 700 "$OUT"
DIR=$OUT/$(basename "$(sed -n 's/^CF_REVIEW_CONFIG_DIR=//p' "$OUT/prepare.log")")
V=$DIR/cf-review-variables.json
[ -f "$V" ] || { echo "no variables file"; exit 1; }
python3 -I -B - "$V" "$WT/inputs/generation16-staging-request.json" <<'PY'
import hashlib, json, sys
v = json.load(open(sys.argv[1])); req = json.load(open(sys.argv[2]))
cfg = json.loads(v["ARDA_CF_RELEASE_CONFIG_JSON"])
assert hashlib.sha256(v["ARDA_CF_RELEASE_CONFIG_JSON"].encode()).hexdigest() == v["ARDA_CF_RELEASE_CONFIG_SHA256"]
assert cfg["expected"]["generation"] == 16 == req["generation"], "CF release config is not generation 16"
assert cfg["production_authorized"] is False
print("G16_CF_REVIEW_CONFIG generation=%s manifest=%s config_sha256=%s" % (cfg["expected"]["generation"], cfg["expected"]["manifest_id"], v["ARDA_CF_RELEASE_CONFIG_SHA256"]))
print("variables:", ", ".join(sorted(v)), "| sizes:", {k: len(str(x)) for k, x in v.items()})
PY
echo "G16_CF_VARIABLES=$V"
echo "deploy (PROVIDER-CHANGING, Byron): bash g16-65-cf-deploy.sh $V --plan   then   --provider-change-approved"
