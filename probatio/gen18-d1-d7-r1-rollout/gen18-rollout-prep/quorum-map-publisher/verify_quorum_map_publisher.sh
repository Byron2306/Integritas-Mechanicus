#!/usr/bin/env bash
# ARDA GEN18 quorum BPF map publisher -- read-only verification (run after install; map readback needs root).
#   sudo bash verify_quorum_map_publisher.sh
# Checks: installed sha256 == package, installed writer exposes `publish`, hook calls `publish --apply`,
# /var/lib/arda/gen18/quorum_state_v1.{bin,json} receipt (map_publish), and -- if the pin exists --
# bpftool read-only `map show` + `map lookup` of key 0 compared with quorum_state_v1.bin.
# Never writes /sys/fs/bpf, never loads BPF, never restarts services.
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

PKG_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GEN18_DST="/usr/local/libexec/arda/foedus/gen18"
STATE_DIR="/var/lib/arda/gen18"
MAP_PIN="/sys/fs/bpf/arda/arda_quorum_state_map"
BPFTOOL="/usr/sbin/bpftool"
FAIL=0

echo "=== ARDA GEN18 QUORUM MAP PUBLISHER VERIFY === now_local=$(date '+%F %T %Z') user=$(id -un)"
(cd "$PKG_DIR" && sha256sum -c --quiet SHA256SUMS) && echo "PACKAGE_SEAL=PASS" || { echo "PACKAGE_SEAL=FAIL"; FAIL=1; }
for f in arda_quorum_state_writer.py gen18_quorum_state_hook.py; do
  a="$(sha256sum "$PKG_DIR/$f" | cut -d' ' -f1)"
  b="$(sha256sum "$GEN18_DST/$f" 2>/dev/null | cut -d' ' -f1 || echo unreadable)"
  if [ "$a" = "$b" ]; then echo "INSTALLED_SHA256=MATCH $f $b"; else echo "INSTALLED_SHA256=MISMATCH $f installed=$b package=$a"; FAIL=1; fi
done
if python3 -B "$GEN18_DST/arda_quorum_state_writer.py" publish --help 2>/dev/null | grep -q -- '--apply'; then echo "WRITER_PUBLISH=PRESENT"; else echo "WRITER_PUBLISH=MISSING"; FAIL=1; fi
if grep -q '"publish"' "$GEN18_DST/gen18_quorum_state_hook.py" && grep -q '"--apply"' "$GEN18_DST/gen18_quorum_state_hook.py"; then echo "HOOK_PUBLISH_CALL=PRESENT"; else echo "HOOK_PUBLISH_CALL=MISSING"; FAIL=1; fi
systemctl list-timers arda-quorum-routine.timer --no-pager 2>/dev/null | sed -n 2p || true
journalctl -u arda-quorum-routine.service -n 4 --no-pager -o short-iso 2>/dev/null | sed 's/^/  journal: /' || true

echo "--- state files ---"
BIN="$STATE_DIR/quorum_state_v1.bin"
if [ -r "$BIN" ]; then
  python3 -B - "$GEN18_DST" "$BIN" "$STATE_DIR/quorum_state_v1.json" <<'PY'
import json, sys, pathlib
sys.path.insert(0, sys.argv[1])
import arda_quorum_state_writer as q
raw = pathlib.Path(sys.argv[2]).read_bytes()
print("state_bin bytes=%d hex=%s" % (len(raw), raw.hex()))
print("state_bin decoded=" + json.dumps(q.unpack_quorum_state_v1(raw), sort_keys=True))
try:
    r = json.loads(pathlib.Path(sys.argv[3]).read_text())
    print("receipt payload_source=%s bridge_matches_writer=%s c_abi_verified=%s quorum_outcome=%s approvals=%s" % (
        r.get("payload_source"), r.get("bridge_matches_writer"), r.get("c_abi_verified"), r.get("quorum_outcome"), r.get("approvals")))
    mp = r.get("map_publish")
    print("receipt map_publish=" + json.dumps(mp, sort_keys=True))
except Exception as exc:
    print("receipt unreadable: %s" % exc.__class__.__name__)
PY
else
  echo "state_bin not readable at $BIN (run as root)"
fi

echo "--- pinned map: $MAP_PIN ---"
if [ -e "$MAP_PIN" ]; then
  "$BPFTOOL" -j map show pinned "$MAP_PIN" || { echo "MAP_SHOW=FAIL"; FAIL=1; }
  LOOKUP="$("$BPFTOOL" -j map lookup pinned "$MAP_PIN" key hex 00 00 00 00)" || { echo "MAP_LOOKUP=FAIL"; FAIL=1; LOOKUP=""; }
  if [ -n "$LOOKUP" ]; then
    echo "$LOOKUP"
    if [ -r "$BIN" ]; then
      printf '%s' "$LOOKUP" | python3 -B -c '
import json, sys, pathlib
sys.path.insert(0, sys.argv[1])
import arda_quorum_state_writer as q
d = json.loads(sys.stdin.read())
got = q.parse_bpftool_lookup_value(json.dumps(d))
ref = pathlib.Path(sys.argv[2]).read_bytes()
print("map_value_hex=%s" % (got.hex() if got is not None else None))
print("MAP_READBACK_MATCHES_STATE_BIN=%s" % (got == ref))
if got is not None and len(got) == 56:
    try:
        print("map_value_decoded=" + json.dumps(q.unpack_quorum_state_v1(got), sort_keys=True))
    except Exception as exc:
        print("map_value_decode_error=%s (all-zero means nothing published yet)" % exc)
' "$GEN18_DST" "$BIN"
    fi
  fi
elif [ -r /sys/fs/bpf ]; then
  echo "PIN_STATE=absent (Wave 1 cutover has not pinned $MAP_PIN yet; publisher stays non-fatal)"
else
  echo "PIN_STATE=unknown (cannot inspect /sys/fs/bpf as $(id -un); run with sudo)"
fi

if [ "$FAIL" -eq 0 ]; then echo "QUORUM_MAP_PUBLISHER_VERIFY=PASS"; else echo "QUORUM_MAP_PUBLISHER_VERIFY=FAIL"; exit 1; fi
