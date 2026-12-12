#!/bin/bash
# Offline gen14 Valinor compatibility check. No BPF load, no /sys/fs/bpf access, no root.
set -uo pipefail
OBJ=${1:?usage: gen14_offline_check.sh <foedus.o>}
OUT=$(dirname "$OBJ")
BPFTOOL=${BPFTOOL:-/usr/sbin/bpftool}
GEN14_OBJ=${GEN14_OBJ:-/usr/lib/arda/releases/campaign-d-6e3159ece165402e/arda_os/backend/services/bpf/arda_physical_lsm.o}
GEN14_OBJ_SHA=d8026b59a81e8cd5
fail=0
ok()  { echo "PASS $*"; }
bad() { echo "FAIL $*"; fail=1; }

[ "$(uname -r)" = "6.12.111-valinor" ] && ok "kernel $(uname -r)" || bad "kernel $(uname -r) != 6.12.111-valinor"
grep -qw bpf /sys/kernel/security/lsm && ok "bpf in LSM stack ($(cat /sys/kernel/security/lsm))" || bad "bpf LSM not active"

tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
"$BPFTOOL" btf dump file /sys/kernel/btf/vmlinux format c > "$tmp/vmlinux.h"
cmp -s "$tmp/vmlinux.h" bpf/vmlinux.h && ok "vmlinux.h == running BTF dump ($(sha256sum bpf/vmlinux.h | cut -c1-16))" \
  || bad "vmlinux.h stale vs running BTF (run: make vmlinux)"

"$BPFTOOL" btf dump file /sys/kernel/btf/vmlinux > "$tmp/kbtf.txt"
for sym in bpf_lsm_bprm_check_security bpf_lsm_file_open bpf_get_fsverity_digest bpf_dynptr_from_mem bpf_task_storage_get; do
  grep -qE "FUNC '$sym' " "$tmp/kbtf.txt" && ok "kernel BTF has $sym" || bad "kernel BTF lacks $sym"
done
for k in $("$BPFTOOL" btf dump file "$OBJ" | sed -n "s/.*FUNC '\([^']*\)'.*linkage=extern.*/\1/p"); do
  grep -qE "FUNC '$k' " "$tmp/kbtf.txt" && ok "extern kfunc $k resolvable" || bad "extern kfunc $k missing"
done

log=$("$BPFTOOL" -d gen min_core_btf /sys/kernel/btf/vmlinux "$tmp/min.btf" "$OBJ" 2>&1); rc=$?
n=$(grep -cE 'relo #[0-9]+: matching candidate' <<<"$log"); f=$(grep -ciE 'poison|failed|no matching|error' <<<"$log")
[ $rc -eq 0 ] && [ "$f" -eq 0 ] && ok "CO-RE: $n relocations resolved against running BTF, 0 failures" || bad "CO-RE rc=$rc failures=$f"

"$OUT/objinspect" "$OBJ" > "$tmp/new.txt" || bad "libbpf open (no load) failed"
progs=$(grep ^PROG "$tmp/new.txt" | awk '{print $3}' | sort | paste -sd,)
[ "$progs" = "sec=lsm/bprm_check_security,sec=lsm/file_open" ] && ok "program topology $progs" || bad "unexpected topology $progs"

if [ -r "$GEN14_OBJ" ]; then
  s=$(sha256sum "$GEN14_OBJ" | cut -c1-16)
  [ "$s" = "$GEN14_OBJ_SHA" ] && ok "gen14-pinned live object present ($s)" || bad "gen14 object hash $s != $GEN14_OBJ_SHA"
  "$OUT/objinspect" "$GEN14_OBJ" | grep ^MAP > "$tmp/live.txt"
  while read -r line; do
    name=$(awk '{print $2}' <<<"$line")
    if grep -qxF "$line" "$tmp/new.txt"; then ok "ARDA map ABI identical to gen14: $name"; else bad "ARDA map ABI differs: $name"; fi
  done < "$tmp/live.txt"
else
  bad "gen14 object $GEN14_OBJ not readable"
fi
grep ^MAP "$tmp/new.txt" | grep -vF -f <(awk '{print $2}' "$tmp/live.txt" | sed 's/^/MAP /;s/$/ /') | sed 's/^/INFO private (unpinned) map: /'

( cd "$OUT" && sha256sum "$(basename "$OBJ")" foedus.skel.h e3b_exec_enforce_loader_gen14 > SHA256SUMS ) && sed 's/^/HASH /' "$OUT/SHA256SUMS"
echo "STATIC_VERIFIER=NOT_RUN (kernel verifier requires a load; forbidden in this phase)"
[ $fail -eq 0 ] && echo "GEN14_OFFLINE_CHECK=PASS" || echo "GEN14_OFFLINE_CHECK=FAIL"
exit $fail
