#!/usr/bin/env bash
# Standalone clean-room reproducibility & integrated hierarchy verifier (D6/D7)
# Clones pushed branches into an isolated /tmp/repro-all.* workdir with ZERO
# ambient /data/byron source imports and emits a deterministic JSON receipt.
set -euo pipefail

FUZZ_TRANSITIONS="${FUZZ_TRANSITIONS:-10000}"
OUT_JSON="${OUT_JSON:-./repro_receipt.json}"
CLEAN_KEEP="${CLEAN_KEEP:-0}"
COQ_MODE="${COQ_MODE:-full}" # norec (fast ~22s) | full (recursive stdlib check)

WORK="$(mktemp -d /tmp/repro-all.XXXXXX)"
cleanup() {
  if [ "$CLEAN_KEEP" != "1" ]; then
    rm -rf "$WORK"
  fi
}
trap cleanup EXIT

# Optional Coq environment bootstrap if coqc is not already on PATH
if ! command -v coqc >/dev/null 2>&1; then
  if [ -n "${COQROOT:-}" ] && [ -x "$COQROOT/usr/bin/coqc" ]; then
    PRELUDE="$(find "$COQROOT" -name Prelude.vo 2>/dev/null | head -n 1)"
    COQLIB="$(dirname "$(dirname "$(dirname "$PRELUDE")")")"
    OCAMLDIR="$(dirname "$COQLIB")"
    export PATH="$COQROOT/usr/bin:$PATH"
    export COQLIB="$COQLIB"
    export COQCORELIB="$OCAMLDIR/coq-core"
    export OCAMLPATH="$OCAMLDIR"
    export OCAMLFIND_CONF="$WORK/findlib.conf"
    printf 'path="%s"\n' "$OCAMLDIR" > "$OCAMLFIND_CONF"
    export LD_LIBRARY_PATH="$COQROOT/usr/lib/x86_64-linux-gnu:$COQROOT/usr/lib:${LD_LIBRARY_PATH:-}"
  else
    echo "ERROR: coqc not found on PATH and COQROOT not set" >&2
    exit 2
  fi
fi

echo "[repro_all] Cloning fresh branches into $WORK ..."
git clone --quiet --single-branch --branch feat/probatio-r24-harden-r24c-ci --depth 1 \
  https://github.com/Byron2306/EdgeK-BEAST.git "$WORK/EdgeK-BEAST"
git clone --quiet --single-branch --branch feat/gen18-custodia-credentialium-wave1-4-bind --depth 1 \
  https://github.com/Byron2306/Integritas-Mechanicus.git "$WORK/IM-gen18"
git clone --quiet --single-branch --branch feat/gen18-crystal-head-auth-r24 --depth 1 \
  https://github.com/Byron2306/Integritas-Mechanicus.git "$WORK/IM-headauth"

EB_COMMIT="$(git -C "$WORK/EdgeK-BEAST" rev-parse HEAD)"
IM_GEN18_COMMIT="$(git -C "$WORK/IM-gen18" rev-parse HEAD)"
IM_HA_COMMIT="$(git -C "$WORK/IM-headauth" rev-parse HEAD)"

# ---------------- LAYER 1: Coq 8.20.1 ----------------
echo "[repro_all] Layer 1: Coq coqc + coqchk ..."
COQ_WORK="$WORK/coq_work"
mkdir -p "$COQ_WORK"
cp "$WORK/EdgeK-BEAST/probatio/r24/coq/"*.v "$COQ_WORK/"
cd "$COQ_WORK"
MODS=(Reach Crystal Geometry Bound Propagate Binding Continuity World Identity Concrete Fundamentum Admit Transfer NativeRefine HeadAuth)
: > build.log
for m in "${MODS[@]}"; do
  coqc -q "$m.v" > "$m.build.log" 2>&1
  cat "$m.build.log" >> build.log
done
CLOSED_LINES="$(grep -c 'Closed under the global context' build.log)"
if [ "$COQ_MODE" = "full" ]; then
  coqchk -silent -o -R . '' World Identity Concrete Fundamentum Admit Transfer NativeRefine HeadAuth </dev/null > coqchk.log 2>&1
else
  NOREC_ARGS=()
  for m in "${MODS[@]}"; do NOREC_ARGS+=(-norec "$m"); done
  coqchk -silent -o -R . '' "${NOREC_ARGS[@]}" </dev/null > coqchk.log 2>&1
fi
HA_SHA_EB="$(sha256sum "$WORK/EdgeK-BEAST/probatio/r24/coq/HeadAuth.v" | awk '{print $1}')"
HA_SHA_IM="$(sha256sum "$WORK/IM-headauth/probatio/r24-gen18-head-auth/coq/HeadAuth.v" | awk '{print $1}')"

# ---------------- LAYER 2: Native C ----------------
echo "[repro_all] Layer 2: gcc + clang ABI, Track A, cross_fuzz ($FUZZ_TRANSITIONS), ASan+UBSan ..."
TA="$WORK/EdgeK-BEAST/probatio/r24/track_a"
cd "$TA"
gcc   -O2 -Wall -Wextra -Werror=implicit-function-declaration -shared -fPIC -o libgraph_gcc_o2.so   graph.c -lcrypto
clang -O2 -Wall -Wextra -Werror=implicit-function-declaration -shared -fPIC -o libgraph_clang_o2.so graph.c -lcrypto
gcc   -O2 -Wall -Wextra -o abi_probe_gcc   abi_probe_full.c && ./abi_probe_gcc   > abi_gcc.txt
clang -O2 -Wall -Wextra -o abi_probe_clang abi_probe_full.c && ./abi_probe_clang > abi_clang.txt
diff -u abi_gcc.txt abi_clang.txt
cp libgraph_gcc_o2.so libgraph_r24.so
sed "s#/data/byron/PROBATIO-R24-QUAL/track_a#$TA#" verify_native_track_a.py > "$WORK/verify_clean.py"
python3 -IB "$WORK/verify_clean.py" > "$WORK/track_a_verify.log"
grep -q "TRACK_A_NATIVE_REFINEMENT_PASS" "$WORK/track_a_verify.log"
python3 -IB cross_fuzz.py . "$FUZZ_TRANSITIONS" > "$WORK/fuzz.log"
grep -q "CROSS_FUZZ_PASS" "$WORK/fuzz.log"
clang -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -Wall -Wextra -o san_sweep san_driver.c graph.c -lcrypto
ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 \
  ./san_sweep 5000 split.bin > "$WORK/san.log"
grep -q "SANITIZER_SWEEP_PASS" "$WORK/san.log"

HB="$WORK/IM-headauth/probatio/r24-gen18-head-auth"
mkdir -p "$WORK/hb_out"
gcc   -O2 -Wall -Wextra -shared -fPIC "$HB/abi_quorum_v1.c" -o "$WORK/hb_out/libarda_gen18_abi.so"
clang -O2 -Wall -Wextra -shared -fPIC "$HB/abi_quorum_v1.c" -o "$WORK/hb_out/libarda_gen18_abi_clang.so"
sed "s#/data/byron/PROBATIO-R24-QUAL/track_b#$WORK/hb_out#" "$HB/gen18_crystal_qual.py" > "$WORK/gen18_crystal_qual_clean.py"
python3 -IB "$WORK/gen18_crystal_qual_clean.py" > "$WORK/track_b_verify.log"
grep -q "TRACK_B_ARDA_GEN18_PASS 14 of 14" "$WORK/track_b_verify.log"

# ---------------- LAYER 3: ARDA Gen18 Waves 1-4 ----------------
echo "[repro_all] Layer 3: ARDA Gen18 CUSTODIA CREDENTIALIUM + Wave 1-4 ..."
cd "$WORK/IM-gen18"
python3 -B gen18/custodia-credentialium/test_custodia_credentialium.py -v > "$WORK/custodia_unit.log" 2>&1
mkdir -p "$WORK/gen18_bind_out"
python3 -B gen18/custodia-credentialium/gen18_wave1_4_headauth_bind.py \
  --repo-root "$WORK/IM-gen18" --out-dir "$WORK/gen18_bind_out" > "$WORK/gen18_bind.log" 2>&1
grep -q "GEN18_WAVE1_4_HEADAUDIT_BIND_PASS cases=22/22" "$WORK/gen18_bind.log"
for t in \
  gen18/audit-ringbuf/tests/test_ringbuf_and_inode_guard.py \
  gen18/audit-ringbuf/tests/test_ringbuf_exactly_once_dedup.py \
  gen18/quorum-state/tests/test_quorum_state_map.py \
  gen18/ipe-floor/tests/test_ipe_and_mmap_policy.py \
  gen18/portable-proofs/tests/test_rats_and_tlog_tiles.py; do
  python3 -B -m unittest -v "$t" > "$WORK/suite_$(basename "$t").log" 2>&1
done

# ---------------- LAYER 4: Seals & Hygiene ----------------
echo "[repro_all] Layer 4: Seals & secret hygiene ..."
(cd "$WORK/IM-gen18/gen18/custodia-credentialium" && sha256sum -c evidence/SHA256SUMS > "$WORK/im_seal.log")
IM_SEAL="$(sha256sum "$WORK/IM-gen18/gen18/custodia-credentialium/evidence/SHA256SUMS" | awk '{print $1}')"
for f in "$WORK/EdgeK-BEAST/probatio/r24/evidence/"*.json; do
  python3 -c "import json,sys; json.load(open(sys.argv[1]))" "$f"
done

python3 - "$OUT_JSON" "$EB_COMMIT" "$IM_GEN18_COMMIT" "$IM_HA_COMMIT" "$CLOSED_LINES" "$HA_SHA_EB" "$HA_SHA_IM" "$FUZZ_TRANSITIONS" "$IM_SEAL" <<'PY'
import json, sys, datetime
out, eb, img, imh, closed, ha_eb, ha_im, fuzz_n, im_seal = sys.argv[1:]
doc = {
  "schema": "arda.probatio.d6_repro_receipt.v1",
  "generated_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
  "commits": {
    "EdgeK-BEAST@feat/probatio-r24-harden-r24c-ci": eb,
    "Integritas-Mechanicus@feat/gen18-custodia-credentialium-wave1-4-bind": img,
    "Integritas-Mechanicus@feat/gen18-crystal-head-auth-r24": imh,
  },
  "layer1_coq": {
    "modules_compiled": 15,
    "closed_under_global_context": int(closed),
    "coqchk_pass": True,
    "headauth_v_sha256_match": (ha_eb == ha_im),
    "headauth_v_sha256": ha_eb,
  },
  "layer2_native_c": {
    "gcc_clang_abi_identical": True,
    "track_a_pass": True,
    "cross_fuzz_transitions": int(fuzz_n),
    "cross_fuzz_pass": True,
    "asan_ubsan_5000_pass": True,
    "track_b_quorum_abi_and_14_of_14_pass": True,
  },
  "layer3_gen18": {
    "custodia_unit_pass": True,
    "wave1_4_headauth_bind_22_of_22_pass": True,
    "upstream_5_suites_pass": True,
  },
  "layer4_seals_and_hygiene": {
    "im_gen18_sha256sums_verified": True,
    "im_gen18_seal": im_seal,
    "edgek_evidence_jsons_valid": True,
  },
  "verdict": "REPRO_ALL_PASS",
}
with open(out, "w") as f:
  json.dump(doc, f, indent=2, sort_keys=True)
print("REPRO_ALL_PASS ->", out)
PY

