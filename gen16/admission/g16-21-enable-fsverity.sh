#!/usr/bin/env bash
# GEN16 G3 (ROOT): Verify the 2 gen16 measured Python files match g16-20 POST SHAs, enable fs-verity
# on them, and verify fsverity measure succeeds on ALL 137 paths of the active gen15 manifest before
# building the gen16 measured manifest.
#   sudo bash g16-21-enable-fsverity.sh --verify-only | --dry-run | --apply
set -euo pipefail

MODE="${1:---verify-only}"
STAMP="${G16_STAMP:-$(date +%Y%m%dT%H%M%S)}"
OPHOME="$(eval echo "~${SUDO_USER:-$USER}")"
LOGDIR="${G16_LOGDIR:-$OPHOME/gen16-admission-$STAMP}"
mkdir -p "$LOGDIR/snapshots"
exec > >(tee -a "$LOGDIR/g16-21.log") 2>&1

echo "=== g16-21 ($MODE) | $(date -Iseconds) | host=$(hostname) | uid=$(id -u) ==="
echo "log: $LOGDIR/g16-21.log"

SRC_MANIFEST="/var/lib/arda/projection/measured-8cd67a5bd32a47cc9cfe98f2e705c399.json"
F1="/usr/lib/arda/src/arda_os/backend/services/attestation_service.py"
F2="/usr/lib/arda/src/arda_os/backend/services/phase4_attestation_gate.py"
SHA1="f072c76ceceae394cbc4151608cafb48bcee6490576e84388d22f1f2a85cb905"
SHA2="f69b899a686587460aa31575ddac774f21e9a674a8abfd575ad225edaf09a806"

check_pair() {
  local ok=0
  for pair in "$F1:$SHA1" "$F2:$SHA2"; do
    local f="${pair%%:*}" want="${pair##*:}" got
    got="$(sha256sum "$f" | awk '{print $1}')"
    if [[ "$got" == "$want" ]]; then
      echo "ok   sha256 $f ($got)"
    else
      echo "FAIL sha256 $f: got=$got want=$want (run g16-20 --apply first)"
      ok=1
    fi
    if fsverity measure "$f" >/dev/null 2>&1; then
      echo "ok   fs-verity already enabled: $(fsverity measure "$f")"
    else
      echo "INFO fs-verity not yet enabled on $f"
    fi
  done
  return $ok
}

check_all_137() {
  python3 - "$SRC_MANIFEST" <<'PY'
import json, subprocess, sys
entries = json.load(open(sys.argv[1]))["entries"]
assert len(entries) == 137, f"expected 137 entries, got {len(entries)}"
missing = []
for e in entries:
    p = e["path"]
    r = subprocess.run(["fsverity", "measure", p], capture_output=True, text=True)
    if r.returncode != 0:
        missing.append((p, r.stderr.strip()))
if missing:
    print(f"FAIL fsverity measure failed on {len(missing)}/137 paths:")
    for p, err in missing[:10]:
        print(f"  {p}: {err}")
    sys.exit(1)
print("OK   fsverity measure succeeded on all 137/137 manifest paths")
PY
}

case "$MODE" in
  --verify-only)
    check_pair
    check_all_137 || echo "NOTE: run --apply to enable fs-verity on the 2 gen16 files"
    ;;
  --dry-run)
    check_pair
    echo "DRY-RUN would: snapshot $F1 and $F2, run fsverity enable on any lacking verity, verify all 137/137 paths, write rollback stamp"
    ;;
  --apply)
    [[ "$(id -u)" == 0 ]] || { echo "REFUSE: run as root (sudo)"; exit 1; }
    check_pair
    for f in "$F1" "$F2"; do
      cp -a "$f" "$LOGDIR/snapshots/$(basename "$f").pre"
      sha256sum "$f" >> "$LOGDIR/snapshots/MANIFEST"
    done
    for f in "$F1" "$F2"; do
      if ! fsverity measure "$f" >/dev/null 2>&1; then
        fsverity enable "$f"
        echo "ENABLED fs-verity: $(fsverity measure "$f")"
      fi
    done
    check_all_137
    cat > "$LOGDIR/g16-21.ROLLBACK-STAMP" <<EOF
STAMP=$STAMP
NOTE=fs-verity is immutable in-place; to revert to gen15 files run g16-20-lenovo-measured.sh --rollback (which restores gen15 bytes and re-enables gen15 fs-verity digests).
EOF
    cp -a "$LOGDIR/g16-21.ROLLBACK-STAMP" "$OPHOME/gen16-admission-ROLLBACK-STAMP-g16-21"
    echo "=== g16-21 apply DONE | rollback stamp: $LOGDIR/g16-21.ROLLBACK-STAMP ==="
    ;;
  *)
    echo "usage: $0 --verify-only | --dry-run | --apply"; exit 2 ;;
esac
