#!/usr/bin/env bash
# GEN15 witness rebind (g14-60 + g14-60b equivalent). As byron, NO root, NO network, NO provider call.
#   bash g15-60-rebind-witnesses.sh <sealed g15-request.json> <epoch-2 enrollment.json> [--dry-run]
#   (rehearsal: any *REHEARSAL* request, with --dry-run)
# Creates a LOCAL worktree on a NEW branch off the DEPLOYED gen14 provider lineage
#   $G15_REBIND_BASE (default arda/gen14-quorum-rebind-20261207T011753-r2 @ 52d11b9; local ref, no fetch)
# then, in that worktree only:
#   1. make_witness_gen15.py --provider-tree      (gen15 generation profile, GEN-driven proposal, input rename)
#   2. inputs/generation15-staging-request.json  := the sealed request (canonical JSON + newline)
#   3. arda_quorum/generation.py REVIEWED_REQUEST_SHA256 := its sha256
#   4. REVIEWED_SOURCE_FILES.json REGENERATED: every existing reviewed-runtime entry re-checked against the NEW
#      request's artifacts; the gen15 authority overlay added as reviewed-runtime/backend/services/
#      arda_bpf_authority.py -> <release_directory>/arda_os/backend/services/arda_bpf_authority.py;
#      request_sha256 := the new sha
#   5. tools/github_review_config.py (+ its test) re-pinned to the new branch's workflow ref (g14-60b)
#   6. validate_request + the provider/proposal/config tests; one local commit
#   (D1a) providers/public-r13/approved-pcrs.json := the PCR 11 re-baselined set (143d8818), checked against the request r13 policy
# and writes the public provider configs github.json / hf.json (policy = the epoch-2 enrollment) to
# $G15_OUT/rebind-<stamp>/. It never pushes, fetches, sets a variable, deploys or touches a secret.
# PROVIDER-CHANGING follow-ups are only PRINTED (push, environment branch policy, gh variables, HF, CF).
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=${G15_WITNESS_REPO:-$HOME/arda-gen14-work/arda-pq-witnesses}
BASE=${G15_REBIND_BASE:-arda/gen14-quorum-rebind-20261207T011753-r2}
OUTP=${G15_OUT:-$HOME/arda-gen15-prep/out}
OVERLAY=$HERE/../release-overlay/arda_os/backend/services/arda_bpf_authority.py
REQ=$(readlink -f "${1:?sealed request path}"); POL=$(readlink -f "${2:?epoch-2 enrollment.json}"); DRY=${3:-}
[ -f "$REQ" ] && [ -f "$POL" ] || { echo "missing request or policy"; exit 1; }
case "$REQ" in *REHEARSAL*) [ "$DRY" = --dry-run ] || { echo "REHEARSAL request: use --dry-run"; exit 1; };; esac
SHA=$(sha256sum "$REQ" | cut -d' ' -f1); POLICY_SHA=$(sha256sum "$POL" | cut -d' ' -f1)
STAMP=${G15_STAMP:-$(date +%Y%m%dT%H%M%S)}
BR=arda/gen15-quorum-rebind-$STAMP; [ "$DRY" = --dry-run ] && BR=dryrun/gen15-rebind-$STAMP
WT=${G15_WORKTREE:-$(dirname "$REPO")/gen15-rebind-$STAMP}
OLD_REF=${G15_REBIND_OLD_REF:-arda/gen14-quorum-rebind-20261207T011753-r2}
git -C "$REPO" rev-parse -q --verify "$BASE^{commit}" >/dev/null || { echo "base $BASE not found locally (fetch it yourself first)"; exit 1; }
git -C "$REPO" worktree add -q "$WT" -b "$BR" "$BASE"
cd "$WT"
python3 -B "$HERE/witness-gen15/make_witness_gen15.py" "$WT" --provider-tree
cp "$REQ" inputs/generation15-staging-request.json
# D1(a) PCR 11 re-baseline (14 Dec 2026): providers/public-r13/approved-pcrs.json := the reviewed new set (policy a032e84c), so the
# PinnedR13 gate of every provider (provider_runtime.py, prepare_cf_review.py, HF overlay) matches the request's deployment.r13_policy_sha256.
APPROVED_PCRS=${G15_APPROVED_PCRS:-$HOME/arda-gen15-prep/out/pcr11-rebaseline-20261214-v3/approved-pcrs.json}
APPROVED_PCRS_SHA=${G15_APPROVED_PCRS_SHA256:-143d881812812b15c3ad39d0c067c2eeebcf6a7f65961cdf307407ca96b040b8}
[ "$(sha256sum "$APPROVED_PCRS" | cut -d' ' -f1)" = "$APPROVED_PCRS_SHA" ] || { echo "approved-pcrs $APPROVED_PCRS is not $APPROVED_PCRS_SHA"; exit 1; }
PREV_PCRS_SHA=$(sha256sum providers/public-r13/approved-pcrs.json | cut -d' ' -f1)
cp "$APPROVED_PCRS" providers/public-r13/approved-pcrs.json
[ -f SHA256SUMS.json ] && sed -i "s/$PREV_PCRS_SHA/$APPROVED_PCRS_SHA/" SHA256SUMS.json
python3 -I -B - "$SHA" "$OVERLAY" "$BR" "$OLD_REF" "$HERE/witness-gen15/make_witness_gen15.py" <<'PY'
import json, re, sys, hashlib, shutil
from pathlib import Path
sha, overlay, br, old, _mk = sys.argv[1:]
H = lambda b: hashlib.sha256(b).hexdigest()
canon = lambda o: json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode()
raw = Path("inputs/generation15-staging-request.json").read_bytes()
assert H(raw) == sha
req = json.loads(raw)
assert raw == canon(req) + b"\n", "request must be canonical JSON + newline (g15-40 writes it that way)"
assert req["generation"] == 15 and req["activation_plan"]["prior_generation"] == 12, "not a 12->15 request"
sys.path.insert(0, "r13-source")
import r13_v2
from cryptography.hazmat.primitives import serialization
_pol = r13_v2.NodePolicy(serialization.load_pem_public_key(Path("providers/public-r13/ak-public.pem").read_bytes()),
                         json.loads(Path("providers/public-r13/approved-pcrs.json").read_bytes()))
assert _pol.sha256 == req["deployment"]["r13_policy_sha256"], "public-r13 policy %s != request deployment.r13_policy_sha256 %s" % (_pol.sha256[:8], req["deployment"]["r13_policy_sha256"][:8])
sys.path.pop(0)
g = Path("arda_quorum/generation.py"); s = g.read_text()
s2, n = re.subn(r'^REVIEWED_REQUEST_SHA256 = "[^"]+"$', f'REVIEWED_REQUEST_SHA256 = "{sha}"', s, flags=re.M)
assert n == 1, "generation.REVIEWED_REQUEST_SHA256 not found exactly once"; g.write_text(s2)
# --- REVIEWED_SOURCE_FILES.json regeneration (shared with the selftest: make_witness_gen15.regenerate_sources)
import importlib.util
spec = importlib.util.spec_from_file_location("mk", sys.argv[5]); mk = importlib.util.module_from_spec(spec); spec.loader.exec_module(mk)
srcraw, _ = mk.regenerate_sources(Path("."), raw, overlay, strict=True)
src = json.loads(srcraw); files = src["files"]
# --- workflow ref pin (g14-60b)
for f in ("tools/github_review_config.py", "tests/test_github_review_config.py"):
    p = Path(f); t = p.read_text(); k = t.count(f"refs/heads/{old}'")
    assert k >= 1, f"{f}: old workflow ref not found"
    p.write_text(t.replace(f"refs/heads/{old}'", f"refs/heads/{br}'"))
sys.path.insert(0, ".")
from arda_quorum.proposal import validate_request, REVIEWED_REQUEST_SHA256
b = validate_request(raw, sha); assert REVIEWED_REQUEST_SHA256 == sha
print("REBIND_OK request_sha256=%s generation=%s boot_id=%s manifest=%s sources=%d" % (sha, b["generation"], b["boot_id"], b["manifest_id"], len(files)))
print("SOURCE_MANIFEST_SHA256=" + H(canon(src)))
PY
# github_review_config.py also pins the enrollment policy sha; re-pin it to the policy being bound (fix 14 Dec 2026: the
# Q run left the epoch-1 pin 30f2dd83 in place, so the ready run would refuse GITHUB_PUBLIC_CONFIGURATION).
sed -i -E "s/^POLICY='[0-9a-f]{64}'/POLICY='$POLICY_SHA'/" tools/github_review_config.py
grep -q "^POLICY='$POLICY_SHA'" tools/github_review_config.py || { echo "github_review_config POLICY re-pin failed"; exit 1; }
BUILD_SRC=${G15_BUILD_SRC:-$REPO/build}; { [ -x build/hss-verify ] && [ -x build/test-hss-sign ]; } || cp -a "$BUILD_SRC" . 2>/dev/null || true
T=$(python3 -B -m unittest discover -s tests -p 'test_pro*.py' 2>&1 | tail -1 || true); echo "provider/proposal tests: $T"
G=$(python3 -B -m unittest discover -s tests -p 'test_github_review_config.py' 2>&1 | tail -1 || true); echo "github_review_config tests: $G"
git add -A inputs/generation15-staging-request.json arda_quorum REVIEWED_SOURCE_FILES.json reviewed-runtime tools tests providers/public-r13 SHA256SUMS.json
git -c user.name=Byron2306 -c user.email=132565250+Byron2306@users.noreply.github.com \
  commit -q -m "Gen15: rebind witnesses to staging request $SHA (generation 12->15)"
C=$(git rev-parse HEAD); SM=$(sha256sum REVIEWED_SOURCE_FILES.json | cut -d' ' -f1)
IMG=sha256:02dc4bacda942f58d040cc9093174d2cd6fc84fafc098bf0263a4ff61bda99bd
RO=$OUTP/rebind-$STAMP; mkdir -p "$RO"; chmod 700 "$RO"; cp "$POL" "$RO/policy.json"
python3 -I -B - "$C" "$BR" "$SHA" "$SM" "$POLICY_SHA" "$IMG" "$RO" <<'PY'
import json, sys, hashlib
from pathlib import Path
c, br, sha, sm, pol, img, out = sys.argv[1:]
canon = lambda o: json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
R = "Byron2306/arda-pq-witnesses"
gh = dict(schema="arda.pq.provider_config.v1", provider="github", policy_file_sha256=pol, stage_request_sha256=sha,
          source_manifest_sha256=sm, image_digest=img,
          runtime_identity=dict(repository=R, workflow_ref=f"{R}/.github/workflows/arda-pq-review.yml@refs/heads/{br}", commit_sha=c))
hf = dict(gh, provider="hf", runtime_identity=dict(space_id="Byron230686/arda-pq-policy-witness"))
for name, cfg in (("github.json", gh), ("hf.json", hf)):
    Path(out, name).write_bytes(canon(cfg)); print(f"{name} sha256={hashlib.sha256(canon(cfg)).hexdigest()}")
PY
echo "G15_REBIND worktree=$WT branch=$BR commit=$C out=$RO"
if [ "$DRY" = --dry-run ]; then
  echo "DRY RUN: nothing pushed. Clean up: git -C $REPO worktree remove --force $WT && git -C $REPO branch -D $BR"
  exit 0
fi
cat <<EON
NEXT (Byron; review first; nothing below has run). Each line is PROVIDER-CHANGING:
  [PROVIDER] git -C $WT push -u origin $BR          (new branch; never main, never force)
  [PROVIDER] gh api -X POST repos/Byron2306/arda-pq-witnesses/environments/arda-pq-review/deployment-branch-policies -f name=$BR -f type=branch
  [PROVIDER] gh variable set ARDA_ENROLLMENT_JSON      -R Byron2306/arda-pq-witnesses --body "\$(cat $RO/policy.json)"
  [PROVIDER] gh variable set ARDA_GITHUB_CONFIG_JSON   -R Byron2306/arda-pq-witnesses --body "\$(cat $RO/github.json)"
  [PROVIDER] gh variable set ARDA_GITHUB_CONFIG_SHA256 -R Byron2306/arda-pq-witnesses --body \$(sha256sum < $RO/github.json | cut -d' ' -f1)
  [PROVIDER] gh variable set ARDA_APPROVED_COMMIT_SHA  -R Byron2306/arda-pq-witnesses --body $C
  then (local): bash g15-61-prepare-hf-space.sh $WT $RO ; bash g15-62-prepare-cf.sh $WT $RO
  then [PROVIDER]: g15-64-hf-deploy.py $RO --provider-change-approved ; bash g15-65-cf-deploy.sh <variables.json> --provider-change-approved
EON
