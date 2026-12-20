#!/usr/bin/env bash
# tests/gen17-model/run.sh - build and run the host-compiled gen17 decision model (pure userspace).
# Compiles the REAL gen15 and gen17 BPF C sources against the gen17 shim and compares/exercises them.
# No root, no BPF syscalls, no /sys/fs/bpf.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
build() {  # build SRC HARNESS OUT TAG
  local d="$TMP/$4"
  mkdir -p "$d/bpf"
  cp "$HERE/shim/vmlinux.h" "$d/"
  cp "$HERE"/shim/bpf/*.h "$d/bpf/"
  cp "$1" "$d/src.c"
  cc -O1 -Wall -I"$d" -DSRC_FILE="\"$d/src.c\"" -o "$3" "$2"
}
build "$REPO/bpf/arda_physical_lsm.foedus-gen15.c" "$REPO/tests/gen15-model/rows_harness.c" "$TMP/g15rows" g15
build "$REPO/bpf/arda_physical_lsm.foedus-gen17.c" "$HERE/rows_harness.c" "$TMP/g17rows" g17
echo "model build OK: gen15 source + gen15 rows harness, gen17 source + gen17 rows harness"
python3 "$HERE/run_model.py" "$TMP/g15rows" "$TMP/g17rows"
