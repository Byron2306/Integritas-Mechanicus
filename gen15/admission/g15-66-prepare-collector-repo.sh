#!/bin/bash
# GEN15 collector witness repo (B, offline; no provider, no spend). Builds the patched gen15 witness tree for g15_collect.py for a
# sealed request, at ~/arda-gen15-work/arda-pq-witnesses (G15_WITNESS_REPO). An existing copy is moved aside, never deleted.
#   bash g15-66-prepare-collector-repo.sh <sealed-request-sha256>
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); SEALED=$1; OUT=$HOME/arda-gen15-prep/out; DEST=$HOME/arda-gen15-work
[[ "$SEALED" =~ ^[0-9a-f]{64}$ ]] || { echo "sealed request sha256 required"; exit 1; }
[ "$(sha256sum "$OUT/g15-request.json" | cut -d' ' -f1)" = "$SEALED" ] || { echo "OUT/g15-request.json is not the sealed request"; exit 1; }
mkdir -p -m 700 "$DEST"
[ -e "$DEST/arda-pq-witnesses" ] && mv "$DEST/arda-pq-witnesses" "$DEST/arda-pq-witnesses.old-$(date +%Y%m%dT%H%M%S)"
W=$(/usr/bin/python3 - "$HERE" "$DEST" <<'PY' | tail -n 1
import sys; sys.path.insert(0, sys.argv[1])
import gen15_common as c
print(c.patched_witness(sys.argv[2]))
PY
)
sed -i "s/^REVIEWED_REQUEST_SHA256 = .*/REVIEWED_REQUEST_SHA256 = \"$SEALED\"/" "$W/arda_quorum/generation.py"
cp "$OUT/g15-request.json" "$W/inputs/generation15-staging-request.json"
/usr/bin/python3 -I -B - "$HERE" "$W" <<'PY'
import sys; sys.path.insert(0, sys.argv[1]); import gen15_common as c
raw, bad = c.load_maker().regenerate_sources(sys.argv[2], open(sys.argv[2] + '/inputs/generation15-staging-request.json', 'rb').read(), c.OVERLAY_FILE, strict=False)
print('REVIEWED_SOURCE_FILES regenerated; entries not matching this request (reviewed-tree lineage):', len(bad))
PY
mv "$W" "$DEST/arda-pq-witnesses"; rmdir "$(dirname "$W")"
echo "G15_COLLECTOR_REPO=$DEST/arda-pq-witnesses sealed=$SEALED"
