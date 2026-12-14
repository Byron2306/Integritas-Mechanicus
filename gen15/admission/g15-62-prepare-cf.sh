#!/usr/bin/env bash
# GEN15 Cloudflare release-review configuration for a rebind (g14-62 equivalent). As byron, NO root, no deploy,
# NO network (the policy comes from the g15-60 out dir, not from 'gh api').
#   bash g15-62-prepare-cf.sh <g15-60 worktree> <g15-60 out dir> [--cf-config FILE --cf-config-sha256 HEX] [--no-docker]
# Runs tools/prepare_cf_review.py FROM THE REBIND COMMIT (reads inputs/generation15-staging-request.json and the
# gen15 proposal check) inside the pinned witness image with --network=none --pull=never (or with the host python
# for rehearsals: --no-docker). Needs the request's fresh 7-day manifest window. The CF worker's own stage pin
# (release-config.mjs expected.generation===15) comes from cf-gen15.patch, deployed by g15-65.
# After the epoch-2 renewal pass the RENEWED CF enrollment config (--cf-config, its sha256) if it changed.
set -euo pipefail
WT=$(readlink -f "${1:?rebind worktree}"); RO=$(readlink -f "${2:?rebind out dir}"); shift 2
IMG=ghcr.io/byron2306/arda-pq-witness@sha256:02dc4bacda942f58d040cc9093174d2cd6fc84fafc098bf0263a4ff61bda99bd
CF_CFG=registration-candidates/cloudflare-config.json
CF_SHA=385a0602f4a9f1a7a3ddc04ef15f61c3495e6128cdde6a78e229deb537d25b9f
DOCKER=1
while [ $# -gt 0 ]; do case "$1" in
  --cf-config) CF_CFG=$2; shift 2;; --cf-config-sha256) CF_SHA=$2; shift 2;; --no-docker) DOCKER=0; shift;;
  *) echo "unknown $1"; exit 1;; esac; done
[ -f "$RO/policy.json" ] && [ -f "$RO/github.json" ] || { echo "run g15-60 first"; exit 1; }
POLICY_SHA=$(sha256sum < "$RO/policy.json" | cut -d' ' -f1)
python3 -c 'import json,sys;g=json.load(open(sys.argv[1]));assert g["policy_file_sha256"]==sys.argv[2],"policy.json != github.json policy"' "$RO/github.json" "$POLICY_SHA"
OUT=$RO/cf-live; [ -e "$OUT" ] && { echo "$OUT exists"; exit 1; }
mkdir -p "$OUT"; cp "$RO/policy.json" "$OUT/policy.json"; chmod 644 "$OUT/policy.json"
# An absolute --cf-config (e.g. the renewed epoch-2 CF config) is outside the worktree: mount it read-only (fix 14 Dec 2026).
CF_IN=$CF_CFG; CF_MOUNT=""
case "$CF_CFG" in /*) [ -f "$CF_CFG" ] || { echo "no cf config $CF_CFG"; exit 1; }; CF_MOUNT="--mount type=bind,src=$CF_CFG,dst=/cf-config.json,readonly"; CF_IN=/cf-config.json;; esac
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
python3 -I -B - "$V" "$WT/inputs/generation15-staging-request.json" <<'PY'
import json, sys, hashlib
v = json.load(open(sys.argv[1])); req = json.load(open(sys.argv[2]))
cfg = json.loads(v["ARDA_CF_RELEASE_CONFIG_JSON"])
assert hashlib.sha256(v["ARDA_CF_RELEASE_CONFIG_JSON"].encode()).hexdigest() == v["ARDA_CF_RELEASE_CONFIG_SHA256"]
assert cfg["expected"]["generation"] == 15 == req["generation"], "CF release config is not generation 15"
assert cfg["production_authorized"] is False
print("G15_CF_REVIEW_CONFIG generation=%s manifest=%s config_sha256=%s" % (cfg["expected"]["generation"], cfg["expected"]["manifest_id"], v["ARDA_CF_RELEASE_CONFIG_SHA256"]))
print("variables:", ", ".join(sorted(v)), "| sizes:", {k: len(str(x)) for k, x in v.items()})
PY
echo "G15_CF_VARIABLES=$V"
echo "deploy (PROVIDER-CHANGING, Byron): bash g15-65-cf-deploy.sh $V --plan   then   --provider-change-approved"
