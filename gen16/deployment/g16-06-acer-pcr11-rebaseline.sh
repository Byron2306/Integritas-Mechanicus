#!/usr/bin/env bash
# g16-06 (ACER, ROOT, GATED): gen16 K+ PCR 11 re-baseline of the Acer's pinned Lenovo baseline
# /etc/arda/gen16-verifier/approved-pcr-baseline.json -> PCR 11 = 7c4919b6... (next-boot fresh chain for gen16 md16).
# The Acer PCR policy (/etc/arda/gen16-verifier/pcr-policy.json, gen16-pcr-0-1-4-7-8-9-11) selects PCRs only and holds no
# PCR values, so it is verified (sha 21236507..., 11 enforced) but NOT changed.
# Logs with tee, snapshots every touched file + MANIFEST, backs up next to the file, writes a rollback stamp.
# Run AFTER the Lenovo reboot into "Valinor TPM log-budget test".
#   sudo bash g16-06-acer-pcr11-rebaseline.sh --verify-only|--dry-run|--apply [--pkg DIR]
#   sudo bash g16-06-acer-pcr11-rebaseline.sh --post-check
#   sudo bash g16-06-acer-pcr11-rebaseline.sh --rollback <STAMP>
set -euo pipefail
MODE="${1:---verify-only}"; shift || true
PKG=""; STAMP_ARG=""
while [[ $# -gt 0 ]]; do case "$1" in --pkg) PKG="$2"; shift 2 ;; *) STAMP_ARG="$1"; shift ;; esac; done
STAMP="${G16_STAMP:-$(date +%Y%m%dT%H%M%S)}"
OPHOME="$(eval echo "~${SUDO_USER:-$USER}")"
LOGDIR="${G16_LOGDIR:-$OPHOME/gen16-acer-pcr11-$STAMP}"
mkdir -p "$LOGDIR/snapshots"
exec > >(tee -a "$LOGDIR/g16-06.log") 2>&1
echo "=== g16-06 ($MODE) | $(date -Iseconds) | host=$(hostname) | uid=$(id -u) ==="
HERE="$(cd "$(dirname "$0")" && pwd)"
PKG="${PKG:-$HERE/..}"
CONF_DIR="/etc/arda/gen16-verifier"
BASE="${G16_ACER_BASELINE_PATH:-$CONF_DIR/approved-pcr-baseline.json}"
POL="${G16_ACER_POLICY_PATH:-$CONF_DIR/pcr-policy.json}"
NEW11=7c4919b6e8951898640fd7ec46fb2726fbeed3d0ef0b341a4cb8603fe3f15863
PRIOR11=dce0368a731a95b811bca89db48318a0557098cd756f31068dd77d54f908a7f3
POL_SHA=2123650729293a914e222b9f9e32a8c931037c9ca964f2053b7014f11a81041e

if [[ "$MODE" == --rollback ]]; then
  [[ "$(id -u)" == 0 ]] || { echo "REFUSE: run as root"; exit 1; }
  [[ -n "$STAMP_ARG" ]] || { echo "usage: $0 --rollback <STAMP>"; exit 2; }
  B="$BASE.bak-g16kplus-$STAMP_ARG"; [[ -f "$B" ]] || { echo "REFUSE: backup not found $B"; exit 1; }
  cp -a "$B" "$BASE"; echo "ROLLED BACK $BASE from $B (sha256 $(sha256sum "$BASE" | cut -d' ' -f1))"; exit 0
fi

verify() {
  local ok=0
  if [[ -r "$PKG/summary.json" && -r "$PKG/acer/approved-pcr-baseline.FORECAST.json" ]]; then
    python3 - "$PKG" "$NEW11" <<'PY' || ok=1
import json, sys, hashlib
from pathlib import Path
p = Path(sys.argv[1]); s = json.loads((p / "summary.json").read_text())
assert s["pcr11_forecast_next_boot"] == sys.argv[2], "package forecast"
f = (p / "acer/approved-pcr-baseline.FORECAST.json").read_bytes()
assert hashlib.sha256(f).hexdigest() == s["files"]["acer/approved-pcr-baseline.FORECAST.json"], "forecast sha"
assert json.loads(f)["pcrs"]["11"] == sys.argv[2]
print("OK   package", p, "forecast", sys.argv[2][:8])
PY
  else echo "MISSING package summary/forecast under $PKG"; ok=1; fi
  if [[ -r "$POL" ]]; then
    [[ "$(sha256sum "$POL" | cut -d' ' -f1)" == "$POL_SHA" ]] && echo "OK   Acer pcr-policy.json unchanged (sha 21236507)" || echo "WARN Acer pcr-policy.json sha differs from 21236507"
    python3 -c 'import json,sys; p=json.load(open(sys.argv[1])); assert 11 in p["enforced_pcrs"]; print("OK   policy enforces PCR 11:", p["enforced_pcrs"])' "$POL" || ok=1
  else echo "MISSING/unreadable $POL"; ok=1; fi
  if [[ -r "$BASE" ]]; then
    python3 - "$BASE" "$PRIOR11" "$NEW11" "$PKG/acer/approved-pcr-baseline.FORECAST.json" <<'PY' || ok=1
import json, sys
b = json.load(open(sys.argv[1])); prior, new = sys.argv[2], sys.argv[3]; f = json.load(open(sys.argv[4]))
cur = str(b["pcrs"]["11"]).lower()
print("Acer baseline PCR 11 now", cur[:8], "| approved_boot", b.get("approved_boot"))
assert cur in (prior, new), "baseline PCR 11 is neither dce0368a nor 7c4919b6"
bad = [k for k in ("0", "1", "4", "7", "8", "9") if k in b["pcrs"] and str(b["pcrs"][k]).lower() != f["pcrs"][k]]
assert not bad, f"enforced PCRs differ from Lenovo forecast: {bad}"
print("OK   enforced PCRs present in the baseline match the Lenovo forecast")
PY
  else echo "MISSING/unreadable $BASE"; ok=1; fi
  return $ok
}

case "$MODE" in
  --verify-only) verify && echo "VERIFY_OK" ;;
  --dry-run) verify || true; echo "DRY-RUN would: snapshot $BASE, back it up to $BASE.bak-g16kplus-$STAMP, set pcrs.11=$NEW11 and approved_boot generation 16, write rollback stamp" ;;
  --post-check)
    python3 -c 'import json,sys; b=json.load(open(sys.argv[1])); ok = str(b["pcrs"]["11"]).lower()==sys.argv[2]; print("POST_CHECK", "PASS" if ok else "FAIL", b["pcrs"]["11"], b.get("approved_boot")); sys.exit(0 if ok else 1)' "$BASE" "$NEW11" ;;
  --apply)
    [[ "$(id -u)" == 0 ]] || { echo "REFUSE: run as root"; exit 1; }
    verify || { echo "REFUSE: verify failed"; exit 1; }
    cp -a "$BASE" "$LOGDIR/snapshots/approved-pcr-baseline.json.pre"; sha256sum "$BASE" > "$LOGDIR/snapshots/MANIFEST.pre"
    B="$BASE.bak-g16kplus-$STAMP"; [[ ! -e "$B" ]] || { echo "REFUSE: $B exists"; exit 1; }
    cp -a "$BASE" "$B"
    python3 - "$BASE" "$NEW11" "$STAMP" <<'PY'
import json, os, sys
p, new, stamp = sys.argv[1:4]
b = json.load(open(p)); st = os.stat(p)
b["pcrs"]["11"] = new
b.setdefault("approved_boot", {}).update(generation=16, manifest_id="measured-6524e9b6e6264525a57af8a4636cdda9")
b["baseline_name"] = "arda-gen16-pcr11-kplus-acer-" + stamp
tmp = p + ".g16kplus-tmp"
fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, st.st_mode & 0o777)
with os.fdopen(fd, "w") as f: json.dump(b, f, indent=2, sort_keys=True); f.write("\n"); f.flush(); os.fsync(f.fileno())
os.chown(tmp, st.st_uid, st.st_gid); os.replace(tmp, p)
print("installed", p, "PCR 11 ->", new)
PY
    cat > "$LOGDIR/g16-06.ROLLBACK-STAMP" <<EOF
STAMP=$STAMP
BACKUP=$B
ROLLBACK=sudo bash $HERE/g16-06-acer-pcr11-rebaseline.sh --rollback $STAMP
EOF
    cp -a "$LOGDIR/g16-06.ROLLBACK-STAMP" "$OPHOME/gen16-acer-pcr11-ROLLBACK-STAMP-g16-06"
    echo "ACER_BASELINE_DONE (restarting the Acer verifier service, if it caches the baseline, is Byron's call)" ;;
  *) echo "usage: $0 --verify-only|--dry-run|--apply [--pkg DIR] | --post-check | --rollback <STAMP>"; exit 2 ;;
esac
