#!/bin/bash
# Offline gen15 production-candidate check. No BPF load, no /sys/fs/bpf access, no root.
set -uo pipefail
OBJ=$1
OUT=$(dirname "$OBJ")
BPFTOOL=/usr/sbin/bpftool
GEN14_OBJ=/usr/lib/arda/releases/campaign-d-6e3159ece165402e/arda_os/backend/services/bpf/arda_physical_lsm.o
GEN14_OBJ_SHA=d8026b59a81e8cd5
QUAL_OBJ=$OUT/arda_physical_lsm.foedus-exec-enforce.o
G15_SRC=bpf/arda_physical_lsm.foedus-gen15.c
LIVE_SRC=tests/gen15-model/ref/arda_physical_lsm.gen14-live.c
fail=0
ok()  { echo "PASS $*"; }
bad() { echo "FAIL $*"; fail=1; }

[ "$(uname -r)" = "6.12.111-valinor" ] && ok "kernel $(uname -r)" || bad "kernel $(uname -r) != 6.12.111-valinor"
grep -qw bpf /sys/kernel/security/lsm && ok "bpf in LSM stack" || bad "bpf LSM not active"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
"$BPFTOOL" btf dump file /sys/kernel/btf/vmlinux format c > "$tmp/vmlinux.h"
cmp -s "$tmp/vmlinux.h" bpf/vmlinux.h && ok "vmlinux.h == running BTF dump" || bad "vmlinux.h stale vs running BTF"
"$BPFTOOL" btf dump file /sys/kernel/btf/vmlinux > "$tmp/kbtf.txt"
for sym in bpf_lsm_bprm_check_security bpf_lsm_file_open bpf_get_fsverity_digest bpf_dynptr_from_mem bpf_task_storage_get bpf_task_storage_delete; do
  grep -qE "FUNC '$sym' " "$tmp/kbtf.txt" && ok "kernel BTF has $sym" || bad "kernel BTF lacks $sym"
done
for k in $("$BPFTOOL" btf dump file "$OBJ" | sed -n "s/.*FUNC '\([^']*\)'.*linkage=extern.*/\1/p"); do
  grep -qE "FUNC '$k' " "$tmp/kbtf.txt" && ok "extern kfunc $k resolvable" || bad "extern kfunc $k missing"
done
log=$("$BPFTOOL" -d gen min_core_btf /sys/kernel/btf/vmlinux "$tmp/min.btf" "$OBJ" 2>&1); rc=$?
n=$(grep -cE 'relo #[0-9]+: matching candidate' <<<"$log"); f=$(grep -ciE 'poison|failed|no matching|error' <<<"$log")
[ $rc -eq 0 ] && [ "$f" -eq 0 ] && ok "CO-RE: $n relocations resolved against running BTF, 0 failures" || bad "CO-RE rc=$rc failures=$f"

"$OUT/objinspect" "$OBJ" > "$tmp/new.txt" || bad "libbpf open (no load) failed"
progs=$(grep ^PROG "$tmp/new.txt" | awk '{print $2":"$3}' | paste -sd,)
[ "$progs" = "arda_sovereign_ignition:sec=lsm/bprm_check_security,foedus_file_open_audit:sec=lsm/file_open" ] && ok "2-hook topology, bprm first: $progs" || bad "unexpected topology $progs"
grep -q 'qualification' "$tmp/new.txt" && bad "qualification gate map present" || ok "no qualification gate map"

if [ -r "$GEN14_OBJ" ]; then
  s=$(sha256sum "$GEN14_OBJ" | cut -c1-16)
  [ "$s" = "$GEN14_OBJ_SHA" ] && ok "gen14-pinned live object present ($s)" || bad "gen14 object hash $s != $GEN14_OBJ_SHA"
  "$OUT/objinspect" "$GEN14_OBJ" | grep ^MAP > "$tmp/live.txt"
  [ "$(wc -l < "$tmp/live.txt")" -eq 9 ] && ok "live gen14 object has 9 ARDA maps" || bad "live gen14 map count"
  while read -r line; do name=$(awk '{print $2}' <<<"$line")
    grep -qxF "$line" "$tmp/new.txt" && ok "ARDA map ABI identical to gen14 (pin reuse compatible): $name" || bad "ARDA map ABI differs: $name"
  done < "$tmp/live.txt"
else bad "gen14 object not readable"; fi
if [ -r "$QUAL_OBJ" ]; then
  "$OUT/objinspect" "$QUAL_OBJ" > "$tmp/qual.txt"
  for mname in arda_dig_work foedus_projection_map foedus_task_identity_map; do
    line=$(grep "^MAP $mname " "$tmp/qual.txt")
    [ -n "$line" ] && grep -qxF "$line" "$tmp/new.txt" && ok "map ABI identical to qualified object: $mname" || bad "map ABI differs from qualified object: $mname"
  done
fi
grep -qx 'MAP foedus_enrolment_map type=1 key=8 val=8 max=1024 flags=0x0' "$tmp/new.txt" && ok "selector foedus_enrolment_map HASH key=8 val=8 max=1024" || bad "foedus_enrolment_map ABI"
grep -qx 'MAP foedus_deny_stats type=2 key=4 val=32 max=1 flags=0x0' "$tmp/new.txt" && ok "foedus_deny_stats ARRAY key=4 val=32" || bad "foedus_deny_stats ABI"
nm=$(grep -c ^MAP "$tmp/new.txt"); [ "$nm" -eq 14 ] && ok "14 maps = 9 ARDA + concordia dig_work + 4 FOEDUS" || bad "map count $nm != 14"

# Static source semantics: the bprm hook is the live gen14 body plus GEN15 insertions.
sed -n '/^SEC("lsm\/bprm_check_security")/,/^}/p' "$LIVE_SRC" > "$tmp/l.c"
sed -n '/^SEC("lsm\/bprm_check_security")/,/^}/p' "$G15_SRC" > "$tmp/g.c"
diff "$tmp/l.c" "$tmp/g.c" > "$tmp/d.txt"
removed=$(grep -c '^<' "$tmp/d.txt")
grep '^<' "$tmp/d.txt" | sed 's/^/INFO gen14 line replaced: /'
[ "$removed" -le 3 ] && ok "bprm hook vs live gen14: $removed gen14 lines replaced, rest additive" || bad "bprm hook replaces $removed gen14 lines"
grep -q 'foedus_qualification_cgroup_selected' "$G15_SRC" && bad "gate helper still referenced" || ok "gate helper removed"
sed -n '/^    foedus_file_open_audit,$/,/^}/p' "$G15_SRC" > "$tmp/fo.c"
[ -s "$tmp/fo.c" ] && [ "$(grep -E '\breturn\b' "$tmp/fo.c" | grep -vc 'return ret;')" -eq 0 ] && ok "file_open: every return is 'return ret;' (audit only, $(grep -c 'return ret;' "$tmp/fo.c") returns)" || bad "file_open has a non-inherited return"
llvm-objdump-19 -d -r --no-show-raw-insn --section=lsm/file_open "$OBJ" > "$tmp/fo.dis" 2>/dev/null
relos=$(grep -oE 'R_BPF_64_64[[:space:]]+[A-Za-z0-9_]+' "$tmp/fo.dis" | awk '{print $2}' | sort -u | paste -sd,)
[ "$relos" = "foedus_task_identity_map" ] && ok "file_open bytecode references only foedus_task_identity_map (no ARDA map, no deny path)" || bad "file_open map relocations: $relos"

llvm-objdump-19 -d -r --no-show-raw-insn --section=lsm/bprm_check_security "$OBJ" > "$tmp/bp.dis" 2>/dev/null
brelos=$(grep -oE 'R_BPF_64_64[[:space:]]+[A-Za-z0-9_]+' "$tmp/bp.dis" | awk '{print $2}' | sort -u | paste -sd,)
want=$(printf '%s\n' arda_active_generation_map arda_deny_count arda_dig_work arda_harmony_map arda_last_deny_event_map arda_lockdown_map arda_measured_exec_map arda_policy_state_map arda_state_map arda_verity_identity_map foedus_deny_stats foedus_enrolment_map foedus_projection_map foedus_task_identity_map | sort | paste -sd,)
[ "$brelos" = "$want" ] && ok "bprm bytecode map set == gen15 authority pin set (14 maps)" || bad "bprm map relocations: $brelos"
python3 - gen15/release-overlay/arda_os/backend/services/arda_bpf_authority.py <<'PY' && ok "patched arda_bpf_authority.py compiles; gen14 and gen15 pin sets declared" || bad "authority overlay"
import ast,sys; src=open(sys.argv[1]).read(); ast.parse(src)
assert 'GEN15_PROGRAM_MAP_PINS' in src and '("gen14", PROGRAM_MAP_PINS)' in src
PY
python3 tests/gen15-authority/test_authority_overlay.py gen15/release-overlay/arda_os/backend/services/arda_bpf_authority.py | sed 's/^/  /'; [ "${PIPESTATUS[0]}" -eq 0 ] && ok "authority overlay accepts gen14, stacked and gen15 identities; rejects partial/extra/unlinked" || bad "authority overlay test"
( cd "$OUT" && sha256sum arda_physical_lsm.foedus-gen15.o foedus_gen15.skel.h foedus_gen15_loader > SHA256SUMS.gen15 ) && sed 's/^/HASH /' "$OUT/SHA256SUMS.gen15"
echo "STATIC_VERIFIER=NOT_RUN (kernel verifier requires a load; forbidden in this phase)"
[ $fail -eq 0 ] && echo "GEN15_OFFLINE_CHECK=PASS" || echo "GEN15_OFFLINE_CHECK=FAIL"
exit $fail
