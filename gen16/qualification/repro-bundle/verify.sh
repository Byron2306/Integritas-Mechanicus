#!/usr/bin/env bash
# Clean-room reproduction of the ARDA gen16 independent verification (offline, 0 spend).
# Runs, in order:
#   1. artifact + trust checksum verification (SHA256SUMS)
#   2. independent_verifier.py against the exported public artifacts (or live paths with --live)
#   3. independent verifier unit tests
#   4. admission-tier failure matrix (only when run from a repository checkout)
# Usage: bash verify.sh [--live] [--out DIR]
set -Eeuo pipefail
B="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
QUAL="$(dirname "$B")"
REPO="$(cd "$QUAL/../.." && pwd)"
LIVE=0; OUT="${TMPDIR:-/tmp}/arda-repro-$(date +%Y%m%dT%H%M%S)"
while (($#)); do case "$1" in --live) LIVE=1 ;; --out) OUT="$2"; shift ;; *) echo "unknown arg $1" >&2; exit 2 ;; esac; shift; done
mkdir -p "$OUT"
rc=0
echo "== tool versions"
python3 --version
python3 -c 'import cryptography; print("cryptography", cryptography.__version__)'
openssl version
(tpm2_checkquote --version 2>/dev/null || echo "tpm2_checkquote: not installed (quote signature still checked with openssl + parser)")
(node --version 2>/dev/null || echo "node: not installed (CF refusal probe will be skipped)") || true

echo "== 1. checksums"
(cd "$B" && sha256sum -c SHA256SUMS --quiet && echo "OK repro-bundle SHA256SUMS") || { echo "FAIL checksums"; rc=1; }

echo "== 2. independent verifier"
args=(--trust-dir "$B/trust" --public-commitment "$B/artifacts-extra/public-commitment.json"
      --json-out "$OUT/independent-crypto-report.json" --md-out "$OUT/independent-crypto-report.md")
if (( LIVE )); then
  command -v tpm2_checkquote >/dev/null && args+=(--require-checkquote)
else
  args+=(--root "$B/artifacts" --boot-id "$(cat "$B/artifacts/proc/sys/kernel/random/boot_id")")
fi
V="$B/independent_verifier.py"; [[ -f $QUAL/independent_verifier.py ]] && V="$QUAL/independent_verifier.py"
python3 "$V" "${args[@]}" > "$OUT/independent-verifier.stdout" 2>&1 || rc=1
grep -E 'Overall|^\| (signed|attestation|boot|sigstore|primitives|negative)' "$OUT/independent-verifier.stdout" || true

echo "== 3. verifier unit tests"
if [[ -d $QUAL/tests ]]; then
  if (( LIVE )); then unset ARDA_ARTIFACT_ROOT || true; else export ARDA_ARTIFACT_ROOT="$B/artifacts" ARDA_BOOT_ID="$(cat "$B/artifacts/proc/sys/kernel/random/boot_id")"; fi
  python3 -m unittest discover -s "$QUAL/tests" -v > "$OUT/qualification-tests.log" 2>&1 || rc=1
  grep -E '^(Ran|OK|FAILED)' "$OUT/qualification-tests.log" || true
else
  echo "SKIP qualification tests (not in a checkout)"
fi

echo "== 4. admission failure matrix"
if [[ -f $REPO/gen16/quorum/tests/test_quorum_admission_failures.py ]]; then
  ARDA_MATRIX_REPORT_DIR="$OUT" python3 -m unittest discover -s "$REPO/gen16/quorum/tests" -p 'test_quorum_admission_failures.py' -v > "$OUT/admission-matrix-tests.log" 2>&1 || rc=1
  grep -E '^(Ran|OK|FAILED)' "$OUT/admission-matrix-tests.log" || true
else
  echo "SKIP admission matrix (not in a repository checkout)"
fi
echo "outputs: $OUT"
if (( rc == 0 )); then echo "REPRO_VERIFY_PASS"; else echo "REPRO_VERIFY_FAIL"; fi
exit $rc
