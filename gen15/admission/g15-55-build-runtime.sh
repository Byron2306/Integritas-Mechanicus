#!/bin/bash
# GEN15 runtime package (byron, PREPARED, NOT RUN). Builds the gen15 host runtime from a private patched copy of
# the reviewed witness tree with the sealed request pin set, using the tree's own build_gen14_host_package.py.
#   bash g15-55-build-runtime.sh <sealed-request-sha256> <sigstore-python>   (the same sigstore venv python gen14's G3 used)
# Prints GEN15_RUNTIME_STAGE / _MANIFEST_SHA256 / _BOOTSTRAP_SHA256; root then installs the stage under
# /usr/lib/arda/gen15-admission/releases/<pin>, the launcher at /usr/local/libexec/arda/gen15-host-bootstrap.py and
# the pins in /etc/arda/gen15-admission/{runtime,activation-runtime,activation-bootstrap}.sha256 (runbook B4).
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); SEALED=$1; SIGPY=$2
[[ "$SEALED" =~ ^[0-9a-f]{64}$ ]] || { echo "sealed request sha256 required"; exit 1; }
OUT=$HOME/arda-gen15-prep/out; mkdir -p -m 700 "$OUT"
W=$(/usr/bin/python3 - "$HERE" <<'PY'
import sys; sys.path.insert(0, sys.argv[1])
import gen15_common as c
print(c.patched_witness())
PY
)
sed -i "s/^REVIEWED_REQUEST_SHA256 = .*/REVIEWED_REQUEST_SHA256 = \"$SEALED\"/" "$W/arda_quorum/generation.py"
cp "$OUT/g15-request.json" "$W/inputs/generation15-staging-request.json"
[ "$(sha256sum "$W/inputs/generation15-staging-request.json" | cut -d' ' -f1)" = "$SEALED" ] || { echo "OUT/g15-request.json is not the sealed request"; exit 1; }
/usr/bin/python3 -I -B - "$HERE" "$W" <<'PY'   # REVIEWED_SOURCE_FILES.json: 27 files, request_sha256 = sealed (non-strict here)
import sys; sys.path.insert(0, sys.argv[1]); import gen15_common as c
raw, bad = c.load_maker().regenerate_sources(sys.argv[2], open(sys.argv[2] + '/inputs/generation15-staging-request.json', 'rb').read(), c.OVERLAY_FILE, strict=False)
print('REVIEWED_SOURCE_FILES regenerated (27); entries not matching this request (reviewed-tree lineage):', len(bad))
PY
(cd "$W" && /usr/bin/python3 -m unittest discover -s tests 2>&1 | tail -3)
(cd "$W" && /usr/bin/python3 tools/build_gen14_host_package.py --sigstore-python "$SIGPY" --out-parent "$OUT")
