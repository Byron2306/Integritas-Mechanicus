#!/usr/bin/env bash
# GEN16 witness rebind (g15-60 equivalent). As byron, NO root, NO network, NO provider call.
#   bash g16-60-rebind-witnesses.sh <sealed g16-request.json> <epoch-2 enrollment.json> [--dry-run]
# Creates a LOCAL worktree on a NEW branch off the DEPLOYED gen14 provider lineage
#   $G16_REBIND_BASE (default arda/gen14-quorum-rebind-20261207T011753-r2; local ref, no fetch)
# then, in that worktree only:
#   1. make_witness_gen16.py --provider-tree
#   2. inputs/generation16-staging-request.json := the sealed request (canonical JSON + newline)
#   3. arda_quorum/generation.py REVIEWED_REQUEST_SHA256 := its sha256
#   4. providers/public-r13/approved-pcrs.json := gen15 live R13 policy set (420aa9d1... -> policy 073b99a8...)
#   5. REVIEWED_SOURCE_FILES.json regenerated (27 files)
#   6. tools/github_review_config.py (+ test) re-pinned to the new branch ref + POLICY_SHA
#   7. validate_request + provider/proposal/config tests; one local commit
# Writes public provider configs github.json / hf.json / policy.json to $G16_OUT/rebind-<stamp>/.
# Never pushes, fetches, sets a variable, deploys, or touches a secret.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=${G16_WITNESS_REPO:-$HOME/arda-gen14-work/arda-pq-witnesses}
BASE=${G16_REBIND_BASE:-arda/gen14-quorum-rebind-20261207T011753-r2}
OUTP=${G16_OUT:-$HOME/arda-gen16-prep/out}
OVERLAY=$HERE/../../gen15/release-overlay/arda_os/backend/services/arda_bpf_authority.py
REQ=$(readlink -f "${1:?sealed request path}"); POL=$(readlink -f "${2:?epoch-2 enrollment.json}"); DRY=${3:-}
[ -f "$REQ" ] && [ -f "$POL" ] || { echo "missing request or policy"; exit 1; }
case "$REQ" in *REHEARSAL*) [ "$DRY" = --dry-run ] || { echo "REHEARSAL request: use --dry-run"; exit 1; };; esac
SHA=$(sha256sum "$REQ" | cut -d' ' -f1); POLICY_SHA=$(sha256sum "$POL" | cut -d' ' -f1)
STAMP=${G16_STAMP:-$(date +%Y%m%dT%H%M%S)}
BR=arda/gen16-quorum-rebind-$STAMP; [ "$DRY" = --dry-run ] && BR=dryrun/gen16-rebind-$STAMP
WT=${G16_WORKTREE:-$(dirname "$REPO")/gen16-rebind-$STAMP}
OLD_REF=${G16_REBIND_OLD_REF:-arda/gen14-quorum-rebind-20261207T011753-r2}
git -C "$REPO" rev-parse -q --verify "$BASE^{commit}" >/dev/null || { echo "base $BASE not found locally"; exit 1; }
git -C "$REPO" worktree add -q "$WT" -b "$BR" "$BASE"
cd "$WT"
python3 -B "$HERE/witness-gen16/make_witness_gen16.py" "$WT" --provider-tree
cp "$REQ" inputs/generation16-staging-request.json
APPROVED_PCRS=${G16_APPROVED_PCRS:-$HOME/arda-gen15-prep/out/pcr11-rebaseline-gen15-20261214T214604/approved-pcrs.json}
APPROVED_PCRS_SHA=${G16_APPROVED_PCRS_SHA256:-420aa9d1716078125103f50834bd35bc36603a1e59168fb4f020c4b98501ef5c}
[ "$(sha256sum "$APPROVED_PCRS" | cut -d' ' -f1)" = "$APPROVED_PCRS_SHA" ] || { echo "approved-pcrs $APPROVED_PCRS is not $APPROVED_PCRS_SHA"; exit 1; }
PREV_PCRS_SHA=$(sha256sum providers/public-r13/approved-pcrs.json | cut -d' ' -f1)
cp "$APPROVED_PCRS" providers/public-r13/approved-pcrs.json
[ -f SHA256SUMS.json ] && sed -i "s/$PREV_PCRS_SHA/$APPROVED_PCRS_SHA/" SHA256SUMS.json
python3 -I -B - "$SHA" "$OVERLAY" "$BR" "$OLD_REF" "$HERE/witness-gen16/make_witness_gen16.py" <<'PY'
import hashlib, importlib.util, json, re, sys
from pathlib import Path
sha, overlay, br, old, mk_path = sys.argv[1:]
H = lambda b: hashlib.sha256(b).hexdigest()
canon = lambda o: json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode()
raw = Path("inputs/generation16-staging-request.json").read_bytes()
assert H(raw) == sha
req = json.loads(raw)
assert raw == canon(req) + b"\n", "request must be canonical JSON + newline"
assert req["generation"] == 16 and req["activation_plan"]["prior_generation"] == 15, "not a 15->16 request"
sys.path.insert(0, "r13-source")
import r13_v2
from cryptography.hazmat.primitives import serialization
_pol = r13_v2.NodePolicy(
    serialization.load_pem_public_key(Path("providers/public-r13/ak-public.pem").read_bytes()),
    json.loads(Path("providers/public-r13/approved-pcrs.json").read_bytes()),
)
assert _pol.sha256 == req["deployment"]["r13_policy_sha256"], (
    "public-r13 policy %s != request deployment.r13_policy_sha256 %s"
    % (_pol.sha256[:8], req["deployment"]["r13_policy_sha256"][:8])
)
sys.path.pop(0)
g = Path("arda_quorum/generation.py"); s = g.read_text()
s2, n = re.subn(r'^REVIEWED_REQUEST_SHA256 = "[^"]+"$', f'REVIEWED_REQUEST_SHA256 = "{sha}"', s, flags=re.M)
assert n == 1, "generation.REVIEWED_REQUEST_SHA256 not found exactly once"; g.write_text(s2)
spec = importlib.util.spec_from_file_location("mk", mk_path); mk = importlib.util.module_from_spec(spec); spec.loader.exec_module(mk)
srcraw, _ = mk.regenerate_sources(Path("."), raw, overlay, strict=True)
src = json.loads(srcraw); files = src["files"]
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
sed -i -E "s/^POLICY='[0-9a-f]{64}'/POLICY='$POLICY_SHA'/" tools/github_review_config.py
grep -q "^POLICY='$POLICY_SHA'" tools/github_review_config.py || { echo "github_review_config POLICY re-pin failed"; exit 1; }
BUILD_SRC=${G16_BUILD_SRC:-$REPO/build}; { [ -x build/hss-verify ] && [ -x build/test-hss-sign ]; } || cp -a "$BUILD_SRC" . 2>/dev/null || true
T=$(python3 -B -m unittest discover -s tests -p 'test_pro*.py' 2>&1 | tail -1 || true); echo "provider/proposal tests: $T"
G=$(python3 -B -m unittest discover -s tests -p 'test_github_review_config.py' 2>&1 | tail -1 || true); echo "github_review_config tests: $G"
git add -A inputs/generation16-staging-request.json arda_quorum REVIEWED_SOURCE_FILES.json reviewed-runtime tools tests providers/public-r13 SHA256SUMS.json
git -c user.name=Byron2306 -c user.email=132565250+Byron2306@users.noreply.github.com \
  commit -q -m "Rebind gen16 review witnesses to sealed request ${SHA:0:12}"
OUT=$OUTP/rebind-$STAMP; mkdir -m 700 -p "$OUT"
cp "$POL" "$OUT/policy.json"
COMMIT=$(git rev-parse HEAD)
python3 -I -B - "$OUT" "$BR" "$POLICY_SHA" "$COMMIT" <<'PY'
import hashlib, json, sys
from pathlib import Path
out, br, pol_sha, commit = Path(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
assert len(commit) == 40 and all(c in "0123456789abcdef" for c in commit), "rebind commit sha"
H = lambda b: hashlib.sha256(b).hexdigest()
canon = lambda o: json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode()
stage = Path("inputs/generation16-staging-request.json").read_bytes()
src = Path("REVIEWED_SOURCE_FILES.json").read_bytes()
img = "sha256:02dc4bacda942f58d040cc9093174d2cd6fc84fafc098bf0263a4ff61bda99bd"
base = dict(schema="arda.pq.provider_config.v1", policy_file_sha256=pol_sha,
            stage_request_sha256=H(stage), source_manifest_sha256=H(src),
            image_digest=img)
gh = dict(base, provider="github", runtime_identity=dict(repository="Byron2306/arda-pq-witnesses",
          workflow_ref=f"Byron2306/arda-pq-witnesses/.github/workflows/arda-pq-review.yml@refs/heads/{br}",
          commit_sha=commit))
hf = dict(base, provider="hf", runtime_identity=dict(space_id="Byron230686/arda-pq-policy-witness"))
for name, obj in (("github.json", gh), ("hf.json", hf)):
    raw = canon(obj); (out / name).write_bytes(raw)
    print(f"WROTE {out / name} sha256={H(raw)}")
PY
echo "G16_REBIND_WORKTREE=$WT"
echo "G16_REBIND_BRANCH=$BR"
echo "G16_REBIND_OUT=$OUT"
echo "NEXT (offline): bash g16-61-prepare-hf-space.sh $WT $OUT && bash g16-62-prepare-cf.sh $WT $OUT"
