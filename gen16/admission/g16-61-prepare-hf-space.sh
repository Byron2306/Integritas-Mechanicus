#!/usr/bin/env bash
# GEN16 HF review Space files for a rebind (g15-61 equivalent). As byron, NO root, NO network, no deploy.
#   bash g16-61-prepare-hf-space.sh <g16-60 worktree> <g16-60 out dir>
# CRITICAL: Preserves the live gen16 /v1/quorum-vote route and quorum files on HF Space
# Byron230686/arda-pq-policy-witness (arda_quorum/gen16/*, arda_quorum/quorum_route.py,
# providers/quorum/pins-{admission,routine}.json, and provider_http.py /v1/quorum-vote dispatch).
# Output: <out>/hf-space/{Dockerfile,README.md,overlay/}. Deploying it is g16-64 (PROVIDER-CHANGING).
set -euo pipefail
WT=$(readlink -f "${1:?rebind worktree}"); RO=$(readlink -f "${2:?rebind out dir}")
QUORUM_OV=${G16_QUORUM_HF_OVERLAY:-$HOME/arda-gen16-quorum-rollout-20261220T003915/hf-space/overlay}
BASE=ghcr.io/byron2306/arda-pq-witness@sha256:02dc4bacda942f58d040cc9093174d2cd6fc84fafc098bf0263a4ff61bda99bd
for f in hf.json policy.json; do [ -f "$RO/$f" ] || { echo "missing $RO/$f (run g16-60 first)"; exit 1; }; done
[ -d "$QUORUM_OV" ] || { echo "missing gen16 quorum HF overlay at $QUORUM_OV (set G16_QUORUM_HF_OVERLAY)"; exit 1; }
SP=$RO/hf-space; [ -e "$SP" ] && { echo "$SP exists"; exit 1; }
mkdir -m 700 -p "$SP/overlay"
cd "$WT"
FILES=$(git ls-files arda_quorum tools/serve_hf.py tools/provider_vote.py tools/host_preflight.py \
        providers/public-r13 inputs/generation16-staging-request.json REVIEWED_SOURCE_FILES.json | grep -v '/__pycache__/')
echo "$FILES" | grep -qx 'arda_quorum/generation.py' || { echo "worktree is not a gen16 rebind (no arda_quorum/generation.py)"; exit 1; }
echo "$FILES" | grep -qx 'inputs/generation16-staging-request.json' || { echo "no committed gen16 staging input"; exit 1; }
for f in $FILES; do install -D -m 644 "$f" "$SP/overlay/$f"; done

# Preserve live gen16 quorum route + witness core + pinned policies from QUORUM_OV
for qf in \
  arda_quorum/gen16/verdict_quorum.py \
  arda_quorum/gen16/witness_core.py \
  arda_quorum/quorum_route.py \
  providers/quorum/pins-admission.json \
  providers/quorum/pins-routine.json; do
  [ -f "$QUORUM_OV/$qf" ] || { echo "missing quorum file $QUORUM_OV/$qf"; exit 1; }
  install -D -m 644 "$QUORUM_OV/$qf" "$SP/overlay/$qf"
done

# Wire /v1/quorum-vote into overlay/arda_quorum/provider_http.py (idempotent, exact check)
python3 -I -B - "$SP/overlay/arda_quorum/provider_http.py" <<'PY'
import sys
from pathlib import Path
p = Path(sys.argv[1])
s = p.read_text()
if "/v1/quorum-vote" not in s:
    repls = [
        ("from .quorum import strict_load,canonical,need\n",
         "from .quorum import strict_load,canonical,need\nfrom .quorum_route import handle_quorum_vote,MAX_QUORUM_BODY\n"),
        ("if self.path!='/v1/review-vote':return self.refuse(404)",
         "if self.path not in ('/v1/review-vote','/v1/quorum-vote'):return self.refuse(404)"),
        ("if size>MAX_BODY:return self.refuse(413)",
         "limit=MAX_QUORUM_BODY if self.path=='/v1/quorum-vote' else MAX_BODY\n            if size>limit:return self.refuse(413)"),
        ("if len(raw)!=size:return self.refuse(400)\n                request=strict_load(raw)",
         "if len(raw)!=size:return self.refuse(400)\n                if self.path=='/v1/quorum-vote':\n                    code,body=handle_quorum_vote(raw,witness)\n                    return self.reply(code,body)\n                request=strict_load(raw)"),
    ]
    for old, new in repls:
        assert s.count(old) == 1, f"provider_http.py quorum patch anchor not found: {old!r}"
        s = s.replace(old, new, 1)
    p.write_text(s)
assert "/v1/quorum-vote" in p.read_text() and "handle_quorum_vote" in p.read_text()
PY

( cd "$SP/overlay" && find . -type f ! -name OVERLAY.SHA256SUMS | sort | xargs sha256sum > OVERLAY.SHA256SUMS )
cat > "$SP/Dockerfile" <<EOD
# ARDA HF review witness: gen16 rebind overlay (preserving /v1/quorum-vote) on the unchanged reviewed base image.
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

Authenticated SLH-DSA review & quorum witness (Gen16 rebind overlay, preserving /v1/quorum-vote). Runtime secrets live in Space settings only.
EOD
python3 -I -B - "$RO" "$SP/overlay" <<'PY'
import hashlib, json, re, sys
from pathlib import Path
ro, ov = Path(sys.argv[1]), Path(sys.argv[2]); H = lambda b: hashlib.sha256(b).hexdigest()
hf = json.loads((ro / "hf.json").read_bytes()); pol = (ro / "policy.json").read_bytes()
assert hf["provider"] == "hf" and hf["runtime_identity"] == {"space_id": "Byron230686/arda-pq-policy-witness"}
assert H(pol) == hf["policy_file_sha256"], "policy.json is not the policy hf.json names"
stage = (ov / "inputs/generation16-staging-request.json").read_bytes()
assert H(stage) == hf["stage_request_sha256"], "overlay staging input != hf.json stage_request_sha256"
g = (ov / "arda_quorum/generation.py").read_text()
assert re.search(r'^REVIEWED_REQUEST_SHA256 = "%s"$' % hf["stage_request_sha256"], g, re.M), "generation.py pin != hf.json"
assert H((ov / "REVIEWED_SOURCE_FILES.json").read_bytes()) == hf["source_manifest_sha256"], "source manifest != hf.json"
assert json.loads(stage)["generation"] == 16
# Verify quorum route preservation
for req_file in ("arda_quorum/quorum_route.py", "arda_quorum/gen16/witness_core.py", "providers/quorum/pins-routine.json", "providers/quorum/pins-admission.json"):
    assert (ov / req_file).is_file(), f"missing preserved quorum file: {req_file}"
assert "/v1/quorum-vote" in (ov / "arda_quorum/provider_http.py").read_text(), "provider_http.py missing /v1/quorum-vote"
for line in (ov / "OVERLAY.SHA256SUMS").read_text().splitlines():
    h, f = line.split(None, 1); assert H((ov / f.strip()).read_bytes()) == h
print("G16_HF_SPACE_READY (with /v1/quorum-vote preserved):", ov.parent)
print("  ARDA_PROVIDER_CONFIG_SHA256 =", H((ro / "hf.json").read_bytes()))
print("  ARDA_ENROLLMENT_JSON sha256 =", H(pol))
PY
