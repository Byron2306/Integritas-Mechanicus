#!/bin/bash
# Gen17 (FOEDUS lsm/file_open enforcement) offline check. No BPF load, no /sys/fs/bpf access, no root.
# Usage: tools/gen17_offline_check.sh [OBJ]   (default build-gen17/arda_physical_lsm.foedus-gen17.o)
set -uo pipefail
cd "$(dirname "$0")/.."
OBJ="build-gen17/arda_physical_lsm.foedus-gen17.o"
[ $# -ge 1 ] && OBJ="$1"
OUT=$(dirname "$OBJ")
BPFTOOL=/usr/sbin/bpftool
G15_SRC=bpf/arda_physical_lsm.foedus-gen15.c
G17_SRC=bpf/arda_physical_lsm.foedus-gen17.c
G15_SRC_SHA=fa0fb46480c0618812625436c708da195f955fa2ebec218d443a29e8e415e342
fail=0
ok()  { echo "PASS $*"; }
bad() { echo "FAIL $*"; fail=1; }

[ "$(sha256sum $G15_SRC | cut -d' ' -f1)" = "$G15_SRC_SHA" ] && ok "gen15 source unchanged (fa0fb464)" || bad "gen15 source changed"
[ "$(uname -r)" = "6.12.111-valinor" ] && ok "kernel $(uname -r)" || bad "kernel $(uname -r) != 6.12.111-valinor"
grep -qw bpf /sys/kernel/security/lsm && ok "bpf in LSM stack" || bad "bpf LSM not active"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
"$BPFTOOL" btf dump file /sys/kernel/btf/vmlinux format c > "$tmp/vmlinux.h"
cmp -s "$tmp/vmlinux.h" bpf/vmlinux.h && ok "vmlinux.h == running BTF dump" || bad "vmlinux.h stale vs running BTF"

clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -Wall -Werror -Ibpf -c $G17_SRC -o "$tmp/g17.o" && ok "clang -target bpf compile (-Wall -Werror)" || bad "compile"
cmp -s "$tmp/g17.o" "$OBJ" && ok "object reproducible (matches $OBJ)" || echo "INFO object differs from $OBJ (rebuild)"
"$BPFTOOL" gen skeleton "$OBJ" name foedus_gen17 > "$tmp/g17.skel.h" && ok "bpftool gen skeleton (libbpf open, no load)" || bad "skeleton"

"$BPFTOOL" btf dump file /sys/kernel/btf/vmlinux > "$tmp/kbtf.txt"
for sym in bpf_lsm_bprm_check_security bpf_lsm_file_open bpf_get_fsverity_digest bpf_dynptr_from_mem bpf_task_storage_get bpf_task_storage_delete; do
  grep -qE "FUNC '$sym' " "$tmp/kbtf.txt" && ok "kernel BTF has $sym" || bad "kernel BTF lacks $sym"
done
log=$("$BPFTOOL" -d gen min_core_btf /sys/kernel/btf/vmlinux "$tmp/min.btf" "$OBJ" 2>&1); rc=$?
n=$(grep -cE 'relo #[0-9]+: matching candidate' <<<"$log"); f=$(grep -ciE 'poison|failed|no matching|error' <<<"$log")
[ $rc -eq 0 ] && [ "$f" -eq 0 ] && ok "CO-RE: $n relocations resolved against running BTF, 0 failures" || bad "CO-RE rc=$rc failures=$f"

"$OUT/objinspect" "$OBJ" > "$tmp/new.txt" || bad "objinspect failed"
progs=$(grep ^PROG "$tmp/new.txt" | awk '{print $2":"$3}' | paste -sd,)
echo "INFO programs: $(grep ^PROG "$tmp/new.txt" | paste -sd';')"
[ "$progs" = "arda_sovereign_ignition:sec=lsm/bprm_check_security,foedus_file_open_enforce:sec=lsm/file_open" ] && ok "2-hook topology, bprm first: $progs" || bad "unexpected topology $progs"
nm=$(grep -c ^MAP "$tmp/new.txt"); [ "$nm" -eq 15 ] && ok "15 maps = 14 gen15 maps + foedus_protected_inode_map" || bad "map count $nm != 15"
grep -qx 'MAP foedus_protected_inode_map type=1 key=16 val=4 max=256 flags=0x0' "$tmp/new.txt" && ok "foedus_protected_inode_map HASH key=16 {inode,dev,pad} val=4 max=256" || bad "protected map ABI"
if [ -f build-gen17/arda_physical_lsm.foedus-gen15.o ]; then
  "$OUT/objinspect" build-gen17/arda_physical_lsm.foedus-gen15.o | grep ^MAP > "$tmp/g15maps.txt"
  while read -r line; do grep -qxF "$line" "$tmp/new.txt" && ok "gen15 map ABI unchanged: $(awk '{print $2}' <<<"$line")" || bad "gen15 map ABI differs: $line"; done < "$tmp/g15maps.txt"
fi
sed -n '/^SEC("lsm\/bprm_check_security")/,/^}/p' $G15_SRC > "$tmp/b15.c"
sed -n '/^SEC("lsm\/bprm_check_security")/,/^}/p' $G17_SRC > "$tmp/b17.c"
cmp -s "$tmp/b15.c" "$tmp/b17.c" && ok "bprm_check_security source identical to gen15" || bad "bprm_check_security differs from gen15"

llvm-objdump-19 -d -r --no-show-raw-insn --section=lsm/file_open "$OBJ" > "$tmp/fo.dis" 2>/dev/null
relos=$(grep -oE 'R_BPF_64_64[[:space:]]+[A-Za-z0-9_]+' "$tmp/fo.dis" | awk '{print $2}' | sort -u | paste -sd,)
echo "INFO file_open map relocations: $relos"
want=$(printf '%s\n' arda_active_generation_map foedus_deny_stats foedus_enrolment_map foedus_projection_map foedus_protected_inode_map | sort | paste -sd,)
[ "$relos" = "$want" ] && ok "file_open references exactly enrolment, active_generation, projection, protected_inode, deny_stats" || bad "file_open map relocations differ from expected"
llvm-objdump-19 -d -r --no-show-raw-insn --section=lsm/bprm_check_security "$OBJ" > "$tmp/bp.dis" 2>/dev/null
brelos=$(grep -oE 'R_BPF_64_64[[:space:]]+[A-Za-z0-9_]+' "$tmp/bp.dis" | awk '{print $2}' | sort -u | paste -sd,)
wantb=$(printf '%s\n' arda_active_generation_map arda_deny_count arda_dig_work arda_harmony_map arda_last_deny_event_map arda_lockdown_map arda_measured_exec_map arda_policy_state_map arda_state_map arda_verity_identity_map foedus_deny_stats foedus_enrolment_map foedus_projection_map foedus_task_identity_map | sort | paste -sd,)
[ "$brelos" = "$wantb" ] && ok "bprm bytecode map set == gen15 authority pin set (14 maps)" || bad "bprm map relocations: $brelos"
# GEN17 rollout gate (Blocker A): the kernel refuses BPF LSM programs without a GPL-compatible license.
license_check() {  # $1 = object, $2 = label
  if ! readelf -SW "$1" 2>/dev/null | awk '{for (i=1;i<=NF;i++) if ($i=="license") f=1} END {exit !f}'; then
    bad "$2 has no 'license' section (kernel would refuse to load it)"; return
  fi
  local hex
  hex=$(readelf -x license "$1" 2>/dev/null | awk '/0x00000000/ {printf "%s", $2}')
  [ "$hex" = "47504c00" ] && ok "$2 license section = GPL" || bad "$2 license section is not GPL (hex=$hex)"
}
command -v readelf >/dev/null || bad "readelf missing"
license_check "$OBJ" "gen17 object"
grep -qx 'char LICENSE\[\] SEC("license") = "GPL";' $G17_SRC && ok "gen17 source declares GPL license" || bad "gen17 source lacks GPL license declaration"

# GEN17 loader (Blocker B): builds cleanly; object/loader pairing is checked statically below.
LOADER_SRC=loader/foedus_gen17_loader.c
if [ -f "$LOADER_SRC" ]; then
  cc -O2 -g -Wall -Wextra -Werror -o "$tmp/foedus_gen17_loader" "$LOADER_SRC" $(pkg-config --cflags --libs libbpf) && ok "foedus_gen17_loader compiles (-Wall -Wextra -Werror)" || bad "foedus_gen17_loader compile"
  grep -q '^#define FILE_PROG "foedus_file_open_enforce"' "$LOADER_SRC" && ok "gen17 loader expects foedus_file_open_enforce" || bad "gen17 loader FILE_PROG"
  grep -q 'PROTECTED_MAP "foedus_protected_inode_map"' "$LOADER_SRC" && grep -q 'gen17_pins' "$LOADER_SRC" && ok "gen17 loader pins foedus_protected_inode_map" || bad "gen17 loader does not pin protected map"
  [ -x "$OUT/foedus_gen17_loader" ] && echo "HASH $(sha256sum "$OUT/foedus_gen17_loader" | cut -d' ' -f1)  $OUT/foedus_gen17_loader"
fi

sha256sum "$OBJ" | sed 's/^/HASH /'
echo "STATIC_VERIFIER=NOT_RUN (kernel verifier requires a load; forbidden in this phase)"
echo "DEPLOYMENT_NOTE=gen17 adds a map: boot payload must use foedus_gen17_loader (pins 15 maps); arda_bpf_authority checks only the bprm program (14 maps, unchanged)"
[ $fail -eq 0 ] && echo "GEN17_OFFLINE_CHECK=PASS" || echo "GEN17_OFFLINE_CHECK=FAIL"
exit $fail
