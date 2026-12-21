#!/usr/bin/env bash
set -euo pipefail
D=/data/byron/PROBATIO-D-SERIES/D1_D3/coq
Q=/data/byron/PROBATIO-R24-QUAL
for m in Reach Crystal Geometry Bound Propagate Binding Continuity World Identity Concrete Fundamentum Admit Transfer HeadAuth; do
  cp -f "$Q/coq/$m.v" "$D/$m.v"
done
cd "$D"
rm -f *.vo *.vok *.vos *.glob *.build.log coqchk.log
R="$Q/.coqroot"
touch find.conf
export PATH=/usr/bin:/bin
export OCAMLPATH="$R/usr/lib/x86_64-linux-gnu/ocaml/5.3.0"
export COQLIB="$R/usr/lib/x86_64-linux-gnu/ocaml/5.3.0/coq"
export COQCORELIB="$R/usr/lib/x86_64-linux-gnu/ocaml/5.3.0/coq-core"
export OCAMLFIND_CONF="$D/find.conf"

"$R/usr/bin/coqc" --version
for m in Reach Crystal Geometry Bound Propagate Binding Continuity World Identity Concrete Fundamentum Admit Transfer HeadAuth NativeRefine DirtySchedule; do
  "$R/usr/bin/coqc" -q "$m.v" > "$m.build.log" 2>&1 || { echo "FAIL $m"; cat "$m.build.log"; exit 1; }
  if [ "$m" = "NativeRefine" ] || [ "$m" = "DirtySchedule" ]; then
    echo "=== $m.v ==="
    cat "$m.build.log"
  fi
done

"$R/usr/bin/coqchk" -silent World Identity Concrete Fundamentum Admit Transfer HeadAuth NativeRefine DirtySchedule > coqchk.log 2>&1
RC=$?
echo "COQCHK_RC=$RC"
cat coqchk.log
echo "CLOSED_NATIVE=$(grep -c 'Closed under the global context' NativeRefine.build.log)"
echo "CLOSED_DIRTY=$(grep -c 'Closed under the global context' DirtySchedule.build.log)"
echo "CLOSED_ALL=$(cat *.build.log | grep -c 'Closed under the global context')"
echo "AXIOM_HITS=$(cat *.build.log coqchk.log | grep -ci 'axiom' || true)"
