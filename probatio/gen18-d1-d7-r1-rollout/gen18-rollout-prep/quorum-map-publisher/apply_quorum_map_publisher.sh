#!/usr/bin/env bash
# ARDA GEN18 quorum BPF map publisher install -- snapshotted, logged, rollback-stamped.
#
# Installs the updated arda_quorum_state_writer.py (adds `publish --apply`) and
# gen18_quorum_state_hook.py (publishes the 56-byte quorum state into the pinned
# /sys/fs/bpf/arda/arda_quorum_state_map after each routine quorum round).
#
#   bash apply_quorum_map_publisher.sh              # dry-run (default): read-only, writes nothing
#   bash apply_quorum_map_publisher.sh --dry-run    # same
#   sudo bash apply_quorum_map_publisher.sh --apply # install (root), intended AFTER the Wave 1 cutover
#
# On --apply:
#   1. verify package SHA256SUMS
#   2. snapshot the currently installed writer + hook into
#      /var/backups/arda-gen18-quorum-publisher-<STAMP>/ with SNAPSHOT_SHA256SUMS + ROLLBACK-STAMP,
#      and write ROLLBACK.sh there; save /var/backups/arda-gen18-quorum-publisher-LATEST.stamp
#   3. install both files (root:root 0755)
#   4. verify installed sha256, byte-compile, and run an OFFLINE `publish` (no --apply) on the
#      installed writer; if the pin exists, run `publish --dry-run` (read-only map show)
#   5. on any failure after step 3, restore the snapshot automatically
# This script never writes /sys/fs/bpf, never loads BPF, never restarts ARDA services.
# All output is logged to /var/log/arda-gen18-quorum-publisher-<STAMP>.log (apply only).
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

PKG_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GEN18_DST="/usr/local/libexec/arda/foedus/gen18"
MAP_PIN="/sys/fs/bpf/arda/arda_quorum_state_map"
BACKUP_PREFIX="/var/backups/arda-gen18-quorum-publisher-"
LATEST_STAMP_FILE="/var/backups/arda-gen18-quorum-publisher-LATEST.stamp"
FILES=(arda_quorum_state_writer.py gen18_quorum_state_hook.py)
# sha256 of the files installed before this package (Phase 1/2 rollout, 21 Dec 2026)
PRE_WRITER_SHA="23b66c55fa495405512c0f7cf6c5c1bf05dea39988c94336135be84110d6b779"
PRE_HOOK_SHA="05475227eab63c91e17ec66fb439aac9df9b178e655b5e036af652fff60d1994"

APPLY=0
for arg in "$@"; do
  case "$arg" in
    --apply) APPLY=1 ;;
    --dry-run) APPLY=0 ;;
    -h|--help) echo "usage: $0 [--dry-run|--apply]"; exit 0 ;;
    *) echo "usage: $0 [--dry-run|--apply]" >&2; exit 2 ;;
  esac
done

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
if [ "$APPLY" -eq 1 ]; then
  if [ "$(id -u)" -ne 0 ]; then echo "ERROR: --apply must run as root (sudo)" >&2; exit 1; fi
  LOG="/var/log/arda-gen18-quorum-publisher-${STAMP}.log"
  exec > >(tee -a "$LOG") 2>&1
fi

echo "=== ARDA GEN18 QUORUM MAP PUBLISHER INSTALL ==="
echo "mode=$([ "$APPLY" -eq 1 ] && echo apply || echo dry-run) stamp=$STAMP now_local=$(date '+%F %T %Z') package=$PKG_DIR"

echo "--- package seal ---"
if (cd "$PKG_DIR" && sha256sum -c --quiet SHA256SUMS); then echo "PACKAGE_SEAL=PASS"; else echo "PACKAGE_SEAL=FAIL" >&2; exit 1; fi

echo "--- package self-test (offline, temp dir) ---"
TMPD="$(mktemp -d)"
trap 'rm -rf "$TMPD"' EXIT
python3 - "$PKG_DIR" <<'PY'
import ast, sys, pathlib
for n in ("arda_quorum_state_writer.py", "gen18_quorum_state_hook.py"):
    ast.parse((pathlib.Path(sys.argv[1]) / n).read_text())
print("PACKAGE_SYNTAX=PASS")
PY
python3 -B "$PKG_DIR/arda_quorum_state_writer.py" publish --hex "$(python3 -c 'import sys; sys.dont_write_bytecode = True; sys.path.insert(0, sys.argv[1]); import arda_quorum_state_writer as q; print(q.pack_quorum_state_v1(updated_boottime_ns=1, expires_boottime_ns=2, active_generation=18, boot_id="00000000-0000-0000-0000-000000000001", quorum_ok=False, approvals_count=0).hex())' "$PKG_DIR")" --out-dir "$TMPD" > "$TMPD/offline.json"
python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); assert d["payload_bytes"]==56 and d["mode"]=="offline", d; print("PACKAGE_OFFLINE_PUBLISH=PASS payload_bytes=56")' "$TMPD/offline.json"

echo "--- installed files (current) ---"
for f in "${FILES[@]}"; do
  if [ -e "$GEN18_DST/$f" ]; then
    cur="$(sha256sum "$GEN18_DST/$f" | cut -d' ' -f1)"
    echo "installed $GEN18_DST/$f sha256=$cur $(stat -c '%a %U:%G' "$GEN18_DST/$f")"
  else
    echo "installed $GEN18_DST/$f MISSING"; cur="missing"
  fi
  case "$f" in
    arda_quorum_state_writer.py) exp="$PRE_WRITER_SHA" ;;
    *) exp="$PRE_HOOK_SHA" ;;
  esac
  new="$(sha256sum "$PKG_DIR/$f" | cut -d' ' -f1)"
  if [ "$cur" = "$new" ]; then echo "  state=ALREADY_INSTALLED (matches package)"
  elif [ "$cur" = "$exp" ]; then echo "  state=EXPECTED_PRE_INSTALL_VERSION"
  else echo "  state=UNEXPECTED_VERSION (expected pre-install $exp) -- review before --apply"; fi
done

echo "--- quorum map pin ---"
if [ -e "$MAP_PIN" ]; then echo "PIN_STATE=present $MAP_PIN"
elif [ -x /sys/fs/bpf ] && { [ ! -e /sys/fs/bpf/arda ] || [ -x /sys/fs/bpf/arda ]; }; then echo "PIN_STATE=absent $MAP_PIN (Wave 1 cutover has not pinned it yet)"
else echo "PIN_STATE=unknown (cannot inspect /sys/fs/bpf as $(id -un); rerun the dry-run with sudo to see it)"; fi
echo "hook trigger: $(systemctl cat arda-quorum-routine.service 2>/dev/null | grep -F gen18_quorum_state_hook.py || echo 'not found')"
echo "bpftool: $(/usr/sbin/bpftool version 2>/dev/null | head -1 || echo missing)"

if [ "$APPLY" -eq 0 ]; then
  echo "--- plan (--apply) ---"
  echo "  1. snapshot $GEN18_DST/{${FILES[0]},${FILES[1]}} -> ${BACKUP_PREFIX}${STAMP}/ (+ SNAPSHOT_SHA256SUMS, ROLLBACK-STAMP, ROLLBACK.sh)"
  echo "  2. install -m 0755 -o root -g root package files -> $GEN18_DST/"
  echo "  3. verify installed sha256 + offline publish check; auto-restore snapshot on failure"
  echo "  4. no writes to /sys/fs/bpf; the hook publishes on its next run (arda-quorum-routine.timer, every 5 min)"
  echo "QUORUM_MAP_PUBLISHER_INSTALL=DRY_RUN_OK"
  exit 0
fi

BK="${BACKUP_PREFIX}${STAMP}"
echo "--- snapshot -> $BK ---"
install -d -m 0700 -o root -g root "$BK"
: > "$BK/MANIFEST"
for f in "${FILES[@]}"; do
  if [ -e "$GEN18_DST/$f" ]; then
    cp -p "$GEN18_DST/$f" "$BK/$f"
    echo "EXISTED:$f" >> "$BK/MANIFEST"
  else
    echo "NEW_FILE:$f" >> "$BK/MANIFEST"
  fi
done
( cd "$BK" && find . -type f ! -name SNAPSHOT_SHA256SUMS -print0 | sort -z | xargs -0 -r sha256sum ) > "$BK/SNAPSHOT_SHA256SUMS"
cat > "$BK/ROLLBACK-STAMP" <<RS
STAMP=$STAMP
CREATED_LOCAL=$(date '+%F %T %Z')
BACKUP_DIR=$BK
TARGET_DIR=$GEN18_DST
ROLLBACK=sudo bash $BK/ROLLBACK.sh --apply $STAMP
RS
cat > "$BK/ROLLBACK.sh" <<'RB'
#!/usr/bin/env bash
# Roll back the ARDA GEN18 quorum map publisher install from its snapshot.
#   bash ROLLBACK.sh [--dry-run] [STAMP]
#   sudo bash ROLLBACK.sh --apply [STAMP]
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1
BK="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GEN18_DST="/usr/local/libexec/arda/foedus/gen18"
APPLY=0
for arg in "$@"; do
  case "$arg" in
    --apply) APPLY=1 ;;
    --dry-run) APPLY=0 ;;
    *) ;;
  esac
done
echo "=== QUORUM MAP PUBLISHER ROLLBACK $(basename "$BK") mode=$([ "$APPLY" -eq 1 ] && echo apply || echo dry-run) ==="
(cd "$BK" && sha256sum -c --quiet SNAPSHOT_SHA256SUMS) && echo "SNAPSHOT_SEAL=PASS" || { echo "SNAPSHOT_SEAL=FAIL" >&2; exit 1; }
while IFS=: read -r kind f; do
  if [ "$kind" = "EXISTED" ]; then
    echo "restore $BK/$f -> $GEN18_DST/$f"
    if [ "$APPLY" -eq 1 ]; then cp -p "$BK/$f" "$GEN18_DST/$f"; sha256sum "$GEN18_DST/$f"; fi
  elif [ "$kind" = "NEW_FILE" ]; then
    echo "remove $GEN18_DST/$f (did not exist before install)"
    if [ "$APPLY" -eq 1 ]; then rm -f "$GEN18_DST/$f"; fi
  fi
done < "$BK/MANIFEST"
if [ "$APPLY" -eq 1 ]; then echo "QUORUM_MAP_PUBLISHER_ROLLBACK=APPLIED"; else echo "QUORUM_MAP_PUBLISHER_ROLLBACK=DRY_RUN_OK"; fi
RB
chmod 0700 "$BK/ROLLBACK.sh"
printf '%s\n' "$STAMP" > "$LATEST_STAMP_FILE"
cat "$BK/MANIFEST"
cat "$BK/ROLLBACK-STAMP"

restore_now() {
  echo "INSTALL_FAILED: $1 -- restoring snapshot $BK" >&2
  bash "$BK/ROLLBACK.sh" --apply || echo "ROLLBACK_FAILED -- restore manually from $BK" >&2
  echo "QUORUM_MAP_PUBLISHER_INSTALL=FAILED_ROLLED_BACK stamp=$STAMP"
  exit 1
}

echo "--- install ---"
for f in "${FILES[@]}"; do
  install -m 0755 -o root -g root "$PKG_DIR/$f" "$GEN18_DST/$f" || restore_now "install $f failed"
done

echo "--- post-install verification ---"
for f in "${FILES[@]}"; do
  a="$(sha256sum "$PKG_DIR/$f" | cut -d' ' -f1)"; b="$(sha256sum "$GEN18_DST/$f" | cut -d' ' -f1)"
  [ "$a" = "$b" ] || restore_now "sha256 mismatch for $f"
  echo "installed_ok $GEN18_DST/$f sha256=$b"
done
python3 - "$GEN18_DST" <<'PY' || restore_now "installed syntax check failed"
import ast, sys, pathlib
for n in ("arda_quorum_state_writer.py", "gen18_quorum_state_hook.py"):
    ast.parse((pathlib.Path(sys.argv[1]) / n).read_text())
print("INSTALLED_SYNTAX=PASS")
PY
python3 -B "$GEN18_DST/arda_quorum_state_writer.py" publish --help > /dev/null || restore_now "publish subcommand missing"
if [ -e "$MAP_PIN" ]; then
  cp "$TMPD/quorum_state_v1.bin" "$TMPD/dry.bin"
  python3 -B "$GEN18_DST/arda_quorum_state_writer.py" publish --bin "$TMPD/dry.bin" --dry-run --map-pin "$MAP_PIN" \
    | python3 -c 'import json,sys; d=json.load(sys.stdin); print("PIN_DRY_RUN reason=%s abi=%s" % (d.get("reason"), d.get("map_info")))'
else
  echo "PIN not present: hook will report map_pin_missing (non-fatal) until the Wave 1 cutover pins $MAP_PIN"
fi
echo "rollback: sudo bash $BK/ROLLBACK.sh --apply $STAMP"
echo "log: $LOG"
echo "QUORUM_MAP_PUBLISHER_INSTALL=APPLIED stamp=$STAMP"
