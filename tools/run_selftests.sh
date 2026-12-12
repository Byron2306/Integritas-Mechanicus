#!/bin/bash
# FOEDUS projection/projector selftests + P3.1C adversarial model. Pure userspace; no kernel/BPF writes.
set -uo pipefail
cd "$(dirname "$0")/../tests"
PY=${PY:-$HOME/CONCORDIA-BUILD.cbgPRiZa/.venv/bin/python3}
export PYTHONDONTWRITEBYTECODE=1
PYTHONPATH=$(find "$PWD" -name '*.py' -printf '%h\n' | sort -u | paste -sd:); export PYTHONPATH
fail=0
for t in $(find . -name 'selftest*.py' | sort); do
  if (cd "$(dirname "$t")" && "$PY" -B "$(basename "$t")" >/tmp/foedus-st.$$ 2>&1); then echo "PASS $t"; else echo "FAIL $t"; tail -5 /tmp/foedus-st.$$; fail=1; fi
done
mkdir -p ../build-art
if "$PY" -B p31c_adversarial.py ../build-art/p31c-result.json >/tmp/foedus-st.$$ 2>&1; then echo "PASS p31c_adversarial ($(grep -E '^PASSED=' /tmp/foedus-st.$$))"; else echo "FAIL p31c_adversarial"; fail=1; fi
rm -f /tmp/foedus-st.$$
[ $fail -eq 0 ] && echo "SELFTESTS=PASS" || echo "SELFTESTS=FAIL"
exit $fail
