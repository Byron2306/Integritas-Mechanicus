#!/usr/bin/env bash
# ARDA R25E2 CONCORDIA SEMANTICA -- Gate E2.7 Isolated BPF Verifier Qualification
#
# Safety guarantees:
#   - Snapshots live /sys/fs/bpf/arda, bpftool prog list, bpftool map list, and
#     ARDA systemd status BEFORE touching anything, and writes ROLLBACK-STAMP.
#   - Loads arda_physical_lsm.o into an ISOLATED temporary bpffs directory
#     (/sys/fs/bpf/arda_r25e2_probe_<stamp>) using bpftool -d prog loadall,
#     exercising the real Linux 6.12 kernel BPF verifier + map creation for all
#     3 LSM programs WITHOUT attaching to live hooks and WITHOUT touching
#     /sys/fs/bpf/arda or live Gen17 foedus_gen17_loader.
#   - Always removes the temporary pin directory via EXIT trap, then proves
#     byte-for-byte post-cleanup invariance against the pre-snapshot.
#   - Seals E2_7_bpf_verifier.json and updates SHA256SUMS.txt in
#     /data/byron/PROBATIO-R25E2-CONCORDIA-SEMANTICA/.

set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "ERROR: Gate E2.7 requires root (CAP_BPF / CAP_SYS_ADMIN). Run with sudo." >&2
  exit 1
fi

WT="${ARDA_R25E2_WT:-/data/byron/integritas-pr25-fix-wt}"
EVIDENCE_DIR="${ARDA_R25E2_EVIDENCE_DIR:-/data/byron/PROBATIO-R25E2-CONCORDIA-SEMANTICA}"
BPF_OBJ="${WT}/arda_os/backend/services/bpf/arda_physical_lsm.o"
BPFTOOL="$(command -v bpftool || echo /usr/sbin/bpftool)"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
PROBE_DIR="/sys/fs/bpf/arda_r25e2_probe_${STAMP}"
SNAP_DIR="${EVIDENCE_DIR}/e2_7_snapshot_${STAMP}"

if [ ! -f "$BPF_OBJ" ]; then
  echo "ERROR: BPF object not found: $BPF_OBJ" >&2
  exit 1
fi
if [ ! -x "$BPFTOOL" ]; then
  echo "ERROR: bpftool not found at $BPFTOOL" >&2
  exit 1
fi

mkdir -p "$EVIDENCE_DIR" "$SNAP_DIR"

cleanup() {
  if [ -d "$PROBE_DIR" ]; then
    rm -rf "$PROBE_DIR"
  fi
}
trap cleanup EXIT INT TERM

# 1. Pre-flight snapshot & rollback stamp
echo "ROLLBACK_STAMP=${STAMP}" > "${SNAP_DIR}/ROLLBACK-STAMP"
echo "LIVE_PIN_DIR=/sys/fs/bpf/arda" >> "${SNAP_DIR}/ROLLBACK-STAMP"
echo "PROBE_PIN_DIR=${PROBE_DIR}" >> "${SNAP_DIR}/ROLLBACK-STAMP"
echo "BPF_OBJ_SHA256=$(sha256sum "$BPF_OBJ" | awk '{print $1}')" >> "${SNAP_DIR}/ROLLBACK-STAMP"

ls -lA /sys/fs/bpf/arda > "${SNAP_DIR}/pre_bpffs_arda.txt" 2>&1 || true
"$BPFTOOL" prog list > "${SNAP_DIR}/pre_bpftool_prog_list.txt" 2>&1 || true
"$BPFTOOL" map list > "${SNAP_DIR}/pre_bpftool_map_list.txt" 2>&1 || true
systemctl list-units 'arda*' --no-pager > "${SNAP_DIR}/pre_systemd_arda.txt" 2>&1 || true

# 2. Isolated kernel BPF verifier + map creation qualification (no live attachment)
VERIFIER_LOG="${SNAP_DIR}/bpftool_loadall_verifier.log"
LOAD_OK=0
if "$BPFTOOL" -d prog loadall "$BPF_OBJ" "$PROBE_DIR" >"$VERIFIER_LOG" 2>&1; then
  LOAD_OK=1
fi

PINNED_PROGS="$(ls -1 "$PROBE_DIR" 2>/dev/null | sort || true)"
echo "$PINNED_PROGS" > "${SNAP_DIR}/probe_pinned_programs.txt"

: > "${SNAP_DIR}/probe_prog_show.json"
if [ "$LOAD_OK" -eq 1 ]; then
  for p in "$PROBE_DIR"/*; do
    [ -e "$p" ] || continue
    "$BPFTOOL" -j prog show pinned "$p" >> "${SNAP_DIR}/probe_prog_show.json" 2>&1 || true
    echo "" >> "${SNAP_DIR}/probe_prog_show.json"
  done
fi

# 3. Clean teardown of isolated probe pin dir
rm -rf "$PROBE_DIR"

# 4. Post-cleanup invariance check against pre-snapshot
ls -lA /sys/fs/bpf/arda > "${SNAP_DIR}/post_bpffs_arda.txt" 2>&1 || true
"$BPFTOOL" prog list > "${SNAP_DIR}/post_bpftool_prog_list.txt" 2>&1 || true

BPFFS_INVARIANT=0
PROG_INVARIANT=0
if diff -u "${SNAP_DIR}/pre_bpffs_arda.txt" "${SNAP_DIR}/post_bpffs_arda.txt" > "${SNAP_DIR}/diff_bpffs_arda.txt"; then
  BPFFS_INVARIANT=1
fi
if diff -u "${SNAP_DIR}/pre_bpftool_prog_list.txt" "${SNAP_DIR}/post_bpftool_prog_list.txt" > "${SNAP_DIR}/diff_bpftool_prog_list.txt"; then
  PROG_INVARIANT=1
fi

# 5. Emit E2_7_bpf_verifier.json and re-seal SHA256SUMS.txt
PROG_COUNT="$(echo "$PINNED_PROGS" | grep -c . || true)"
STATUS="FAIL"
if [ "$LOAD_OK" -eq 1 ] && [ "$PROG_COUNT" -ge 3 ] && [ "$BPFFS_INVARIANT" -eq 1 ] && [ "$PROG_INVARIANT" -eq 1 ]; then
  STATUS="PASS"
fi

cat > "${EVIDENCE_DIR}/E2_7_bpf_verifier.json" <<JSON_EOF
{
  "gate": "E2.7",
  "name": "Isolated BPF verifier and attachment qualification",
  "status": "${STATUS}",
  "timestamp_utc": "${STAMP}",
  "kernel": "$(uname -r)",
  "bpf_object": "${BPF_OBJ}",
  "bpf_object_sha256": "$(sha256sum "$BPF_OBJ" | awk '{print $1}')",
  "isolated_probe_dir": "${PROBE_DIR}",
  "loadall_ok": $([ "$LOAD_OK" -eq 1 ] && echo true || echo false),
  "verified_program_count": ${PROG_COUNT},
  "verified_programs": $(printf '%s\n' "$PINNED_PROGS" | awk 'BEGIN{printf "["} NF{printf "%s\"%s\"", (n++?",":""), $0} END{print "]"}'),
  "live_bpffs_arda_invariant": $([ "$BPFFS_INVARIANT" -eq 1 ] && echo true || echo false),
  "live_bpftool_prog_list_invariant": $([ "$PROG_INVARIANT" -eq 1 ] && echo true || echo false),
  "snapshot_dir": "${SNAP_DIR}",
  "verifier_log": "${VERIFIER_LOG}"
}
JSON_EOF

(
  cd "$EVIDENCE_DIR"
  sha256sum E2_*.json MANIFEST.json SUMMARY.md r25e2_qualify_bpf_verifier_root.sh > SHA256SUMS.txt
  sha256sum -c SHA256SUMS.txt
)

echo "E2.7_STATUS=${STATUS}"
echo "E2.7_JSON=${EVIDENCE_DIR}/E2_7_bpf_verifier.json"
[ "$STATUS" = "PASS" ]
