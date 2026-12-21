#!/usr/bin/env bash
set -euo pipefail
D=/data/byron/PROBATIO-D-SERIES/D1_D3/coq
Q=/data/byron/PROBATIO-R24-QUAL
R="$Q/.coqroot"
cd "$D"
export PATH=/usr/bin:/bin
export OCAMLPATH="$R/usr/lib/x86_64-linux-gnu/ocaml/5.3.0"
export COQLIB="$R/usr/lib/x86_64-linux-gnu/ocaml/5.3.0/coq"
export COQCORELIB="$R/usr/lib/x86_64-linux-gnu/ocaml/5.3.0/coq-core"
export OCAMLFIND_CONF="$D/find.conf"

echo "=== coqc NativeRefine.v ==="
"$R/usr/bin/coqc" -q NativeRefine.v > NativeRefine.build.log 2>&1 || { echo "FAIL NativeRefine"; cat NativeRefine.build.log; exit 1; }
cat NativeRefine.build.log

echo "=== coqc DirtySchedule.v ==="
"$R/usr/bin/coqc" -q DirtySchedule.v > DirtySchedule.build.log 2>&1 || { echo "FAIL DirtySchedule"; cat DirtySchedule.build.log; exit 1; }
cat DirtySchedule.build.log

echo "=== coqchk -silent ==="
"$R/usr/bin/coqchk" -silent World Identity Concrete Fundamentum Admit Transfer HeadAuth NativeRefine DirtySchedule > coqchk.log 2>&1
RC=$?
echo "COQCHK_RC=$RC"
cat coqchk.log
echo "CLOSED_NATIVE=$(grep -c 'Closed under the global context' NativeRefine.build.log)"
echo "CLOSED_DIRTY=$(grep -c 'Closed under the global context' DirtySchedule.build.log)"
echo "CLOSED_ALL=$(cat *.build.log | grep -c 'Closed under the global context')"
echo "AXIOM_HITS=$(cat *.build.log coqchk.log | grep -ci 'axiom' || true)"
