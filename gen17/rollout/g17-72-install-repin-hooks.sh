#!/usr/bin/env bash
# g17-72: GEN17 durable protected-inode re-pin hooks + arda-grade reason-8 label (ROOT for --apply/--rollback).
# Live gen17 already deployed; this is additive and needs NO reboot.
#
# Installs:
#   /etc/systemd/system/arda-foedus-protected-inodes-refresh.service
#       root, Slice=system.slice, oneshot: populate-protected-inodes.py --apply (adds rows only)
#   /etc/systemd/system/arda-sophia-retire.service.d/20-gen17-protected-inodes-refresh.conf
#       ExecStartPost/ExecStopPost: systemctl --no-block start <re-pin unit>. The retire service is
#       BindsTo=/After=arda-sophia.service, so ExecStartPost runs after Sophia's admit; ExecStopPost runs after retire.
#   /etc/systemd/system/arda-sophia-foedus-refresh.service.d/20-gen17-protected-inodes-refresh.conf
#       ExecStartPost: same, after each 30-minute refresh.
#   /usr/lib/arda/src/arda_os/backend/services/foedus_grade_reader.py  (the copy /usr/bin/arda-grade imports)
#       gets reasons 8-10 from gen16/foedus-sophia/foedus_grade_reader.py.
# Then runs the re-pin unit once and verifies.
#
# Logs everything (tee), snapshots every touched file into rollback.manifest, writes a rollback stamp.
#   bash g17-72-install-repin-hooks.sh --dry-run
#   sudo bash g17-72-install-repin-hooks.sh --apply
#   sudo bash g17-72-install-repin-hooks.sh --rollback <LOGDIR>
#   sudo bash g17-72-install-repin-hooks.sh --post-check
set -euo pipefail

MODE="${1:-}"
ARG="${2:-}"
STAMP="${G17_STAMP:-$(date +%Y%m%dT%H%M%S)}"
OPHOME="$(eval echo "~${SUDO_USER:-$USER}")"
LOGDIR="${G17_LOGDIR:-$OPHOME/gen17-repin-hooks-$STAMP}"
R="${G17_ROOT:-}"   # test-only prefix; empty on the real host

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
SYSTEMD_DIR="$R/etc/systemd/system"
REPIN_UNIT="arda-foedus-protected-inodes-refresh.service"
DROPIN="20-gen17-protected-inodes-refresh.conf"
RETIRE_DROPIN="$SYSTEMD_DIR/arda-sophia-retire.service.d/$DROPIN"
REFRESH_DROPIN="$SYSTEMD_DIR/arda-sophia-foedus-refresh.service.d/$DROPIN"
GRADE_SRC_LIVE="$R/usr/lib/arda/src/arda_os/backend/services/foedus_grade_reader.py"
GRADE_SRC_REPO="$REPO/gen16/foedus-sophia/foedus_grade_reader.py"
POP="$R/usr/local/libexec/arda/foedus/gen17/populate-protected-inodes.py"

usage() { sed -n '18,21p' "$0"; exit 2; }
[[ -n "$MODE" ]] || usage

mkdir -p "$LOGDIR/snapshots"
exec > >(tee -a "$LOGDIR/g17-72.log") 2>&1
echo "=== g17-72 ($MODE) | $(date -Iseconds) | host=$(hostname) | boot=$(cat /proc/sys/kernel/random/boot_id) | uid=$(id -u) ==="
echo "log: $LOGDIR/g17-72.log"

need_root() { [[ "$(id -u)" == 0 || -n "$R" ]] || { echo "REFUSE: run as root"; exit 1; }; }

snapshot() {
  local p="$1" name
  name="$(echo "$p" | sed 's#^/##; s#/#__#g')"
  if [[ -e "$p" || -L "$p" ]]; then
    cp -a "$p" "$LOGDIR/snapshots/$name"
    printf 'PRESENT\t%s\t%s\n' "$p" "$name" >> "$LOGDIR/rollback.manifest"
  else
    printf 'ABSENT\t%s\t-\n' "$p" >> "$LOGDIR/rollback.manifest"
  fi
  echo "snapshot: $p"
}

preflight() {
  local rc=0
  for f in "$HERE/systemd/$REPIN_UNIT" "$HERE/systemd-dropins/arda-sophia-retire.service.$DROPIN" \
           "$HERE/systemd-dropins/arda-sophia-foedus-refresh.service.$DROPIN" "$GRADE_SRC_REPO" "$POP"; do
    [[ -r "$f" ]] && echo "OK   present $f $(sha256sum "$f" | cut -c1-16)" || { echo "FAIL missing $f"; rc=1; }
  done
  grep -q '8: "FOEDUS_DENY_PROTECTED_INODE"' "$GRADE_SRC_REPO" || { echo "FAIL repo grade reader lacks reason 8"; rc=1; }
  if [[ -r "$GRADE_SRC_LIVE" ]]; then
    if grep -q '8: "FOEDUS_DENY_PROTECTED_INODE"' "$GRADE_SRC_LIVE"; then
      echo "OK   live arda-grade reader already labels reason 8"
    else
      echo "NOTE live arda-grade reader lacks reason 8 (shows UNKNOWN_8); will be updated"
    fi
    if ! diff <(grep -v -E '^\s+(# GEN17 lsm/file_open|8: |9: |10: )' "$GRADE_SRC_REPO") "$GRADE_SRC_LIVE" >/dev/null; then
      echo "FAIL live arda-grade reader differs from repo beyond reasons 8-10; refusing to overwrite"
      diff "$GRADE_SRC_LIVE" "$GRADE_SRC_REPO" | head -20 || true
      rc=1
    fi
  else
    echo "NOTE live arda-grade reader not readable here: $GRADE_SRC_LIVE"
  fi
  for u in arda-sophia-retire.service arda-sophia-foedus-refresh.service; do
    [[ -r "$SYSTEMD_DIR/$u" ]] && echo "OK   present $SYSTEMD_DIR/$u" || { echo "FAIL missing $SYSTEMD_DIR/$u"; rc=1; }
  done
  if [[ -z "$R" ]]; then
    grep -q '^Slice=system.slice' "$SYSTEMD_DIR/arda-sophia-retire.service" && echo "OK   retire service Slice=system.slice" \
      || echo "NOTE retire service has no explicit Slice=system.slice (default is system.slice)"
  fi
  return $rc
}

post_check() {
  local rc=0
  for f in "$SYSTEMD_DIR/$REPIN_UNIT" "$RETIRE_DROPIN" "$REFRESH_DROPIN"; do
    [[ -r "$f" ]] && echo "OK   installed $f" || { echo "FAIL not installed $f"; rc=1; }
  done
  if [[ -z "$R" ]]; then
    systemctl cat arda-sophia-retire.service --no-pager | grep -q 'protected-inodes-refresh' && echo "OK   retire drop-in loaded" || { echo "FAIL retire drop-in not loaded"; rc=1; }
    systemctl cat arda-sophia-foedus-refresh.service --no-pager | grep -q 'protected-inodes-refresh' && echo "OK   refresh drop-in loaded" || { echo "FAIL refresh drop-in not loaded"; rc=1; }
    systemctl show -p Slice --value "$REPIN_UNIT" | grep -qx system.slice && echo "OK   re-pin unit Slice=system.slice" || { echo "FAIL re-pin unit slice"; rc=1; }
  fi
  grep -q '8: "FOEDUS_DENY_PROTECTED_INODE"' "$GRADE_SRC_LIVE" && echo "OK   arda-grade reader labels reason 8" || { echo "FAIL arda-grade reader lacks reason 8"; rc=1; }
  if [[ -z "$R" ]]; then
    python3 "$POP" --verify || rc=1
    /usr/bin/arda-grade > "$LOGDIR/post-check-grade.json" 2>&1 || rc=1
    python3 -c "import json;d=json.load(open('$LOGDIR/post-check-grade.json'));f=d.get('foedus_enrolment',{});q=d.get('quorum_shadow',{});print('arda-grade ok', d.get('ok'), 'failures', d.get('failures'), 'enrolled', f.get('enrolled'), 'deny_stats', f.get('deny_stats'), 'quorum_shadow', q.get('outcome'), q.get('reasons'), 'boot_transparency', d.get('boot_transparency'));import sys;sys.exit(0 if d.get('ok') else 1)" || rc=1
  fi
  [[ $rc == 0 ]] && echo "G17_72_POST_CHECK=PASS" || echo "G17_72_POST_CHECK=FAIL"
  return $rc
}

case "$MODE" in
  --dry-run)
    preflight || { echo "G17_72_DRY_RUN=FAIL"; exit 1; }
    echo "DRY-RUN would: snapshot $SYSTEMD_DIR/$REPIN_UNIT, $RETIRE_DROPIN, $REFRESH_DROPIN, $GRADE_SRC_LIVE"
    echo "DRY-RUN would: install $REPIN_UNIT and the retire/refresh drop-ins; install repo grade reader into $GRADE_SRC_LIVE"
    echo "DRY-RUN would: systemctl daemon-reload; systemctl start $REPIN_UNIT; verify"
    if [[ -z "$R" && "$(id -u)" == 0 ]]; then python3 "$POP" --verify || true; fi
    echo "G17_72_DRY_RUN=DONE"
    ;;
  --apply)
    need_root
    preflight || { echo "REFUSE: preflight failed"; exit 1; }
    : > "$LOGDIR/rollback.manifest"
    for p in "$SYSTEMD_DIR/$REPIN_UNIT" "$RETIRE_DROPIN" "$REFRESH_DROPIN" "$GRADE_SRC_LIVE"; do snapshot "$p"; done
    install -m 0644 "$HERE/systemd/$REPIN_UNIT" "$SYSTEMD_DIR/$REPIN_UNIT"
    install -d -m 0755 "$SYSTEMD_DIR/arda-sophia-retire.service.d" "$SYSTEMD_DIR/arda-sophia-foedus-refresh.service.d"
    install -m 0644 "$HERE/systemd-dropins/arda-sophia-retire.service.$DROPIN" "$RETIRE_DROPIN"
    install -m 0644 "$HERE/systemd-dropins/arda-sophia-foedus-refresh.service.$DROPIN" "$REFRESH_DROPIN"
    install -m 0644 "$GRADE_SRC_REPO" "$GRADE_SRC_LIVE"
    if [[ -z "$R" ]]; then
      systemctl daemon-reload
      systemctl start "$REPIN_UNIT" || echo "WARN re-pin unit start failed"
      systemctl status "$REPIN_UNIT" --no-pager -l | head -8 || true
    fi
    cat > "$LOGDIR/g17-72.ROLLBACK-STAMP" <<RS
STAMP=$STAMP
LOGDIR=$LOGDIR
ROLLBACK=sudo bash $HERE/g17-72-install-repin-hooks.sh --rollback $LOGDIR
RS
    echo "rollback stamp: $LOGDIR/g17-72.ROLLBACK-STAMP"
    post_check || true
    echo "=== g17-72 apply DONE ==="
    ;;
  --post-check)
    post_check
    ;;
  --rollback)
    need_root
    [[ -n "$ARG" ]] || { echo "usage: $0 --rollback <LOGDIR>"; exit 2; }
    RB="$ARG"
    [[ -f "$RB/rollback.manifest" ]] || { echo "REFUSE: rollback manifest not found in $RB"; exit 1; }
    while IFS=$'\t' read -r state path snap; do
      [[ -n "$path" ]] || continue
      if [[ "$state" == PRESENT ]]; then cp -a "$RB/snapshots/$snap" "$path"; echo "restored $path"
      else rm -f "$path"; echo "removed $path (absent before g17-72)"; fi
    done < "$RB/rollback.manifest"
    rmdir "$SYSTEMD_DIR/arda-sophia-retire.service.d" "$SYSTEMD_DIR/arda-sophia-foedus-refresh.service.d" 2>/dev/null || true
    [[ -n "$R" ]] || systemctl daemon-reload
    echo "=== g17-72 rollback DONE (protected-inode rows already in the map are left as they are) ==="
    ;;
  *) usage ;;
esac
