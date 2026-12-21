#!/usr/bin/env bash
# ARDA GEN18 Wave 1 post-soak VERIFY (read-only): unit active, ringbuf pinned, archive verify, arda-grade.
# Run as root so root-only pins/archive can be read: sudo bash wave1_post_soak_verify.sh
set -uo pipefail

W1_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GEN18_DST="/usr/local/libexec/arda/foedus/gen18"
UNIT_NAME="arda-audit-ringbuf.service"
RINGBUF_PIN="/sys/fs/bpf/arda/arda_audit_ringbuf"
ARCHIVE="/var/lib/arda/foedus/archive"
FAILS=0

echo "=== ARDA GEN18 WAVE 1 POST-SOAK VERIFY ($(TZ=Africa/Johannesburg date +%Y-%m-%dT%H:%M:%S+02:00) SAST) ==="
echo "1. Package seal:"
(cd "$W1_DIR" && sha256sum -c --quiet SHA256SUMS) && echo "  PACKAGE_SEAL=PASS" || { echo "  PACKAGE_SEAL=FAIL"; FAILS=$((FAILS+1)); }

echo "2. Installed files:"
for f in arda_ringbuf_consumer.py arda_ringbuf_reader arda_ringbuf_daemon.sh; do
  if [ -e "$GEN18_DST/$f" ]; then stat -c "  %a %U:%G %s %n" "$GEN18_DST/$f"; else echo "  MISSING $GEN18_DST/$f"; FAILS=$((FAILS+1)); fi
done
grep -q "arda_ringbuf_daemon.sh" /etc/systemd/system/arda-audit-ringbuf.service 2>/dev/null \
  && echo "  unit ExecStart -> arda_ringbuf_daemon.sh" || { echo "  unit is not the Wave 1 pipeline unit"; FAILS=$((FAILS+1)); }

echo "3. Unit state:"
echo "  enabled=$(systemctl is-enabled "$UNIT_NAME" 2>/dev/null || true) active=$(systemctl is-active "$UNIT_NAME" 2>/dev/null || true)"
[ "$(systemctl is-active "$UNIT_NAME" 2>/dev/null || true)" = "active" ] || FAILS=$((FAILS+1))
journalctl -u "$UNIT_NAME" --no-pager -n 15 2>/dev/null | sed 's/^/  /' || true

echo "4. Pinned ring buffer:"
if [ -e "$RINGBUF_PIN" ]; then echo "  $RINGBUF_PIN PRESENT"; ls -l "$RINGBUF_PIN"; else echo "  $RINGBUF_PIN ABSENT"; FAILS=$((FAILS+1)); fi
for n in arda_audit_seq arda_audit_loss_counters foedus_gen15_bprm_link foedus_gen15_file_open_link foedus_gen18_inode_unlink_link foedus_gen18_inode_rename_link; do
  [ -e "/sys/fs/bpf/arda/$n" ] && echo "  /sys/fs/bpf/arda/$n present" || echo "  /sys/fs/bpf/arda/$n absent"
done

echo "5. Reader/consumer state + archive verify:"
[ -f "$ARCHIVE/.ringbuf-state/reader-status.json" ] && sed 's/^/  reader: /' "$ARCHIVE/.ringbuf-state/reader-status.json"
[ -f "$ARCHIVE/.ringbuf-state/consumer-summary.json" ] && python3 -IB -c 'import json,sys; d=json.load(open(sys.argv[1])); print("  consumer:", {k: d.get(k) for k in ("records_received","records_archived","seq_gap_lost_total","decode_errors","exit_code")})' "$ARCHIVE/.ringbuf-state/consumer-summary.json"
CONS="$GEN18_DST/arda_ringbuf_consumer.py"; [ -r "$CONS" ] || CONS="$W1_DIR/arda_ringbuf_consumer.py"
if python3 -IB "$CONS" verify --archive-dir "$ARCHIVE" 2>&1 | sed 's/^/  /'; then echo "  ARCHIVE_VERIFY=PASS"; else echo "  ARCHIVE_VERIFY=FAIL"; FAILS=$((FAILS+1)); fi

echo "6. arda-grade gate:"
GRADE_JSON="$(arda-grade 2>/dev/null || true)"
if printf '%s' "$GRADE_JSON" | python3 -IB "$W1_DIR/wave1_grade_check.py" --label ARDA_GRADE; then :; else FAILS=$((FAILS+1)); fi

if [ "$FAILS" -eq 0 ]; then echo "WAVE1_VERIFY=PASS"; exit 0; fi
echo "WAVE1_VERIFY=FAIL failures=$FAILS"
exit 1
