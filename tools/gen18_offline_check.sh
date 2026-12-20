#!/usr/bin/env bash
# Offline verification for ARDA GEN18 Wave 1 (P3 + P5a) BPF object and loader.
# Never loads BPF, never attaches LSM hooks, never touches /sys/fs/bpf.
set -euo pipefail

OBJ="${1:-build-art/arda_physical_lsm.foedus-gen18.o}"
LOADER="${2:-build-art/foedus_gen18_loader}"
OBJDUMP="${OBJDUMP:-$(command -v llvm-objdump-19 || command -v llvm-objdump)}"

fail=0
ok()  { printf "OK   %s\n" "$*"; }
bad() { printf "FAIL %s\n" "$*"; fail=1; }

[ -f "$OBJ" ] && ok "BPF object present: $OBJ" || { bad "BPF object missing: $OBJ"; exit 1; }
[ -x "$LOADER" ] && ok "Gen18 loader executable present: $LOADER" || { bad "Gen18 loader missing: $LOADER"; exit 1; }

sections=$(readelf -SW "$OBJ")
for sec in lsm/bprm_check_security lsm/file_open lsm/inode_unlink lsm/inode_rename .maps; do
  if echo "$sections" | grep -qF "$sec"; then
    ok "ELF section present: $sec"
  else
    bad "ELF section missing: $sec"
  fi
done

if readelf -sW "$OBJ" | grep -qF "arda_quorum_state_map"; then
  ok "ELF map symbol present: arda_quorum_state_map"
else
  bad "ELF map symbol missing: arda_quorum_state_map"
fi

if "$LOADER" check-offline "$OBJ"; then
  ok "foedus_gen18_loader check-offline passed"
else
  bad "foedus_gen18_loader check-offline failed"
fi

for sec in lsm/inode_unlink lsm/inode_rename; do
  relos=$("$OBJDUMP" -d -r --no-show-raw-insn --section="$sec" "$OBJ" 2>/dev/null \
    | grep -oE "R_BPF_64_64[[:space:]]+[A-Za-z0-9_]+" | awk "{print \$2}" | sort -u | paste -sd,)
  for req in foedus_enrolment_map foedus_protected_inode_map arda_audit_ringbuf arda_audit_seq arda_audit_loss_counters foedus_deny_stats; do
    if echo ",$relos," | grep -qF ",$req,"; then
      ok "$sec references $req"
    else
      bad "$sec missing relocation for $req (got: $relos)"
    fi
  done
done

echo "STATIC_VERIFIER=NOT_RUN (kernel verifier requires a load; forbidden offline)"
[ "$fail" -eq 0 ] && echo "GEN18_OFFLINE_CHECK=PASS" || echo "GEN18_OFFLINE_CHECK=FAIL"
exit "$fail"
