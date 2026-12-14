#!/bin/bash
# Gen15 offline decision-equivalence model. Compiles the REAL BPF C sources (live gen14 61613c07, gen15, P3.1E3
# qualification) on the host against mocked maps/helpers and compares every decision. No BPF syscalls, no root.
set -uo pipefail
cd "$(dirname "$0")/.."
M=tests/gen15-model
LIVE_SHA=61613c07a7ab2e1d5b5567c871e6dcca4337cca5b7a3985d2f75b1321a9450f9
LIVE_REL=/usr/lib/arda/releases/campaign-d-6e3159ece165402e/arda_os/backend/services/bpf/arda_physical_lsm.c
fail=0
[ "$(sha256sum $M/ref/arda_physical_lsm.gen14-live.c | cut -d' ' -f1)" = "$LIVE_SHA" ] && echo "PASS model reference == gen14 live source (61613c07)" || { echo "FAIL model reference hash"; fail=1; }
if [ -r "$LIVE_REL" ]; then cmp -s "$LIVE_REL" $M/ref/arda_physical_lsm.gen14-live.c && echo "PASS model reference == installed release source" || { echo "FAIL release source differs"; fail=1; }; fi
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bpf"; cp $M/shim/vmlinux.h "$tmp/"; cp $M/shim/bpf/*.h "$tmp/bpf/"
cp $M/ref/arda_physical_lsm.gen14-live.c "$tmp/g14.c"; cp bpf/arda_physical_lsm.foedus-gen15.c "$tmp/g15.c"; cp bpf/arda_physical_lsm.foedus-exec-enforce.c "$tmp/qual.c"
for v in "g14 14" "g15 15" "qual 1"; do set -- $v
  cc -O1 -w -I"$tmp" -DVARIANT=$2 -DSRC_FILE="\"$tmp/$1.c\"" -o "$tmp/model_$1" $M/harness.c || { echo "FAIL compile model $1"; fail=1; }
done
[ $fail -eq 0 ] || { echo "GEN15_DECISION_MODEL=FAIL"; exit 1; }
for mode in equiv foedus; do for n in g14 g15 qual; do "$tmp/model_$n" $mode > "$tmp/$n.$mode" || fail=1; done; done
cmp -s "$tmp/g14.equiv" "$tmp/g15.equiv" && echo "PASS equiv: gen14 and gen15 decision traces byte-identical ($(wc -l < "$tmp/g15.equiv") cases; ret, deny_count, last_deny_event, task storage, FOEDUS stats)" || { echo "FAIL equiv traces differ"; fail=1; }
out=$(python3 $M/compare.py equiv "$tmp/g14.equiv" "$tmp/g15.equiv"); rc=$?
[ $rc -eq 0 ] && echo "PASS non-FOEDUS cgroups: gen15 == live gen14 ($out)" || { echo "FAIL non-FOEDUS equivalence: $out"; fail=1; }
out=$(python3 $M/compare.py foedus "$tmp/g14.foedus" "$tmp/g15.foedus" "$tmp/qual.foedus"); rc=$?
[ $rc -eq 0 ] && echo "PASS FOEDUS-enrolled cgroups: gen15 == qualified P3.1E3 + documented fail-closed rules ($out)" || { echo "FAIL FOEDUS semantics: $out"; fail=1; }
# Mutation self-test: the model must catch a regression in each direction.
sed 's/deny_reason = ARDA_DENY_REASON_MEASURED_EXEC_MISS;/return 0;/' "$tmp/g15.c" > "$tmp/m1.c"
sed 's/return FOEDUS_DENY_NO_EXEC_TOOL;/;/' "$tmp/g15.c" > "$tmp/m2.c"
for m in m1 m2; do cmp -s "$tmp/$m.c" "$tmp/g15.c" && { echo "FAIL mutant $m not applied"; fail=1; continue; }
  cc -O1 -w -I"$tmp" -DVARIANT=15 -DSRC_FILE="\"$tmp/$m.c\"" -o "$tmp/model_$m" $M/harness.c || { fail=1; continue; }
done
"$tmp/model_m1" equiv > "$tmp/m1.equiv"; python3 $M/compare.py equiv "$tmp/g14.equiv" "$tmp/m1.equiv" > /dev/null \
  && { echo "FAIL mutant m1 (gen14 measured-miss veto removed) NOT detected"; fail=1; } || echo "PASS mutant m1 (non-FOEDUS regression: measured-miss veto removed) detected"
"$tmp/model_m2" foedus > "$tmp/m2.foedus"; python3 $M/compare.py foedus "$tmp/g14.foedus" "$tmp/m2.foedus" "$tmp/qual.foedus" > /dev/null \
  && { echo "FAIL mutant m2 (EXEC_TOOL check removed) NOT detected"; fail=1; } || echo "PASS mutant m2 (FOEDUS regression: EXEC_TOOL check removed) detected"
[ $fail -eq 0 ] && echo "GEN15_DECISION_MODEL=PASS" || echo "GEN15_DECISION_MODEL=FAIL"
exit $fail
