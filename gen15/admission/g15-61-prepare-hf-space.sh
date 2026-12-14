#!/usr/bin/env bash
# GEN15 HF review Space files for a rebind (g14-61 equivalent). As byron, NO root, NO network, no deploy.
#   bash g15-61-prepare-hf-space.sh <g15-60 worktree> <g15-60 out dir>
# The pinned witness image (02dc4bac) bakes the OLD gen14 code and request, so the HF voter overlays the rebind
# commit's Python sources, the gen15 staging input, REVIEWED_SOURCE_FILES.json and the public R13 pins on the
# unchanged base image, every overlaid file pinned by sha256 (checked again at image build). Checks that the
# overlay's generation.py pins the same request as hf.json and that policy.json is the policy hf.json names.
# Output: <out>/hf-space/{Dockerfile,README.md,overlay/}. Deploying it is g15-64 (PROVIDER-CHANGING).
set -euo pipefail
WT=$(readlink -f "${1:?rebind worktree}"); RO=$(readlink -f "${2:?rebind out dir}")
BASE=ghcr.io/byron2306/arda-pq-witness@sha256:02dc4bacda942f58d040cc9093174d2cd6fc84fafc098bf0263a4ff61bda99bd
for f in hf.json policy.json; do [ -f "$RO/$f" ] || { echo "missing $RO/$f (run g15-60 first)"; exit 1; }; done
SP=$RO/hf-space; [ -e "$SP" ] && { echo "$SP exists"; exit 1; }
mkdir -m 700 -p "$SP/overlay"
cd "$WT"
FILES=$(git ls-files arda_quorum tools/serve_hf.py tools/provider_vote.py tools/host_preflight.py \
        providers/public-r13 inputs/generation15-staging-request.json REVIEWED_SOURCE_FILES.json | grep -v '/__pycache__/')
echo "$FILES" | grep -qx 'arda_quorum/generation.py' || { echo "worktree is not a gen15 rebind (no arda_quorum/generation.py)"; exit 1; }
echo "$FILES" | grep -qx 'inputs/generation15-staging-request.json' || { echo "no committed gen15 staging input"; exit 1; }
for f in $FILES; do install -D -m 644 "$f" "$SP/overlay/$f"; done
( cd "$SP/overlay" && find . -type f ! -name OVERLAY.SHA256SUMS | sort | xargs sha256sum > OVERLAY.SHA256SUMS )
cat > "$SP/Dockerfile" <<EOD
# ARDA HF review witness: gen15 rebind overlay on the unchanged reviewed base image.
FROM $BASE
COPY --chown=1000:1000 overlay/ /app/
RUN cd /app && sha256sum --check --quiet OVERLAY.SHA256SUMS
WORKDIR /app
USER 1000:1000
ENV ARDA_IMAGE_DIGEST=${BASE##*@}
EXPOSE 7860
CMD ["python3", "tools/serve_hf.py"]
EOD
cat > "$SP/README.md" <<'EOD'
---
title: ARDA PQ Policy Witness
sdk: docker
app_port: 7860
---

Authenticated SLH-DSA review witness (Gen15 rebind overlay). Runtime secrets live in Space settings only.
EOD
python3 -I -B - "$RO" "$SP/overlay" <<'PY'
import json, re, sys, hashlib
from pathlib import Path
ro, ov = Path(sys.argv[1]), Path(sys.argv[2]); H = lambda b: hashlib.sha256(b).hexdigest()
hf = json.loads((ro / "hf.json").read_bytes()); pol = (ro / "policy.json").read_bytes()
assert hf["provider"] == "hf" and hf["runtime_identity"] == {"space_id": "Byron230686/arda-pq-policy-witness"}
assert H(pol) == hf["policy_file_sha256"], "policy.json is not the policy hf.json names"
stage = (ov / "inputs/generation15-staging-request.json").read_bytes()
assert H(stage) == hf["stage_request_sha256"], "overlay staging input != hf.json stage_request_sha256"
g = (ov / "arda_quorum/generation.py").read_text()
assert re.search(r'^REVIEWED_REQUEST_SHA256 = "%s"$' % hf["stage_request_sha256"], g, re.M), "generation.py pin != hf.json"
assert H((ov / "REVIEWED_SOURCE_FILES.json").read_bytes()) == hf["source_manifest_sha256"], "source manifest != hf.json"
assert json.loads(stage)["generation"] == 15
for line in (ov / "OVERLAY.SHA256SUMS").read_text().splitlines():
    h, f = line.split(None, 1); assert H((ov / f.strip()).read_bytes()) == h
print("HF Space variables (public), set by g15-64:")
print("  ARDA_PROVIDER_CONFIG_JSON   = contents of", ro / "hf.json")
print("  ARDA_PROVIDER_CONFIG_SHA256 =", H((ro / "hf.json").read_bytes()))
print("  ARDA_ENROLLMENT_JSON        = contents of", ro / "policy.json", "(sha256", H(pol) + ")")
print("HF Space secrets (keep, never re-create or print): the fingerprint-named HF signer secret, ARDA_HF_CLIENT_TOKEN")
PY
echo "G15_HF_SPACE_READY $SP (overlay files: $(wc -l < "$SP/overlay/OVERLAY.SHA256SUMS"))"
echo "optional local image check (pulls the pinned base image if not cached = network; not run here):"
echo "  docker build -q -t arda-hf-g15-check:local $SP"
