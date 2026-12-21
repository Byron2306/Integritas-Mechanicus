# Gen18 qualification package: PROBATIO D1–D7, AETERNITAS Requalification R1, Gen18 Phase 1 + Phase 2 rollout

This directory holds the source and evidence for the 21 Dec 2026 PROBATIO D-series qualification (D1–D7),
the AETERNITAS Requalification R1 soak verifier and GEN17 soak waiver, and the Gen18 Phase 1 and Phase 2
rollout, rollback and verification scripts. Everything here is copied byte-for-byte from the sealed
evidence roots on the Lenovo host (`/data/byron/PROBATIO-D-SERIES/*` and
`/data/byron/PROBATIO-GEN18-ROLLOUT-PREP`). Only compiled output, caches and backups were left out.

The scripts keep their original absolute Lenovo paths (for example `/data/byron/PROBATIO-GEN18-ROLLOUT-PREP`).
They are published for review and audit. They are **not** meant to be run from a checkout as they are, and the
rollout, activation and rollback scripts change the live host when run as root.

## Layout

```
d-series/D1_D3/    D1 inventory, D2 graph.c <-> Coq correspondence, D3 dirty-mask verification,
                   Coq sources (NativeRefine.v, DirtySchedule.v + ancestor modules), run_coq.sh, compile_new.sh
d-series/D4_D5/    D4 HeadAuth bijection verifier, D5 R24C adversarial/equivalence tests,
                   Coq sources (HeadAuth.v, R24C_Equiv.v + ancestors)
d-series/D6_D7/    D6/D7 reproducibility report, repro gaps, clean-room repro_all.sh
gen18-rollout-prep/          Phase 1: GEN17_SOAK_WAIVER.{json,md}, verify_soak_r1.py (+ legacy reference),
                             test_verify_soak_r1.py, gen18_rollout_stage.sh, gen18_rollback.sh,
                             gen18_post_rollout_check.sh, ROLLOUT_PLAN.md, R1_VERIFICATION_REPORT.json
gen18-rollout-prep/phase2/   Phase 2: gen18_phase2_{activate,rollback,verify}.sh, gen18_phase2_json.py,
                             test_phase2_parsers.py, gen18_export_portable_proofs.py (includes the Wave 4 EAT
                             quorum_state/overall_pass fix), gen18_quorum_state_hook.py,
                             beast_crystal_r24c.py, test_beast_crystal_r24c.py, reports
```

## Upstream seals (SHA-256 of each `SHA256SUMS`)

| Evidence root | Seal |
|---|---|
| `d-series/D1_D3` | `5492e627261c5a5fbf6403571c6801a2a7b275fa1895858e60a9e4c73a383a60` (MASTER_SEAL.txt) |
| `d-series/D4_D5` | `0234641195d37156c0427abe921d64db35f82ca09edbf2d5c6fbf7959ebddcbc` |
| `d-series/D6_D7` | `8950e9ac42c8fee05005c35d362cf343449482f0c0bac6e2ba7673e548c62cb8` |
| `gen18-rollout-prep` (Phase 1) | `d43e8e5bf2eef5b2c0b7d9a64bab5fa67c04fc2018cfc2a135d696848c93480d` (MASTER_SEAL.txt) |
| `gen18-rollout-prep/phase2` | `fa2fecbb6904497affe9e36530ee0ef73dbeae0d9910fa8b0897108ddc1b394d` (MASTER_SEAL.txt, re-sealed after the Wave 4 EAT fix) |

To check a root, run `sha256sum -c SHA256SUMS` inside it. The D1_D3 manifest also lists compiled Coq output
(`.vo`, `.vok`, `.vos`, `.glob`, `*.build.log`), `coqchk.log` and `find.conf`. Those files are not committed,
so check only the committed entries:

```bash
cd d-series/D1_D3 && grep -v -E '\.(vo|vok|vos|glob)$|\.build\.log$|coqchk\.log$|find\.conf$' SHA256SUMS | sha256sum -c
```

## Offline test suite

Run the tests on a **scratch copy**, not in place. `test_beast_crystal_r24c.py` rewrites
`BEAST_R24C_BRIDGE_REPORT.json` next to itself, and `test_phase2_parsers.py` always writes
`PHASE2_PARSER_TESTS.json` into `/data/byron/PROBATIO-GEN18-ROLLOUT-PREP/phase2`. Either write breaks the
sealed hashes.

```bash
T=$(mktemp -d)
cp -a gen18-rollout-prep "$T/"
( cd "$T/gen18-rollout-prep" && PYTHONDONTWRITEBYTECODE=1 python3 -B test_verify_soak_r1.py -v )      # 14 tests
( cd "$T/gen18-rollout-prep/phase2" && PYTHONDONTWRITEBYTECODE=1 python3 -B test_beast_crystal_r24c.py -v )  # 13 tests
# Parser matrix: point its hard-coded P2 path at the scratch copy
( cd "$T/gen18-rollout-prep/phase2" && sed "s#^P2 = Path(.*#P2 = Path(__file__).resolve().parent#" test_phase2_parsers.py > t_parsers.py \
    && PYTHONDONTWRITEBYTECODE=1 python3 -B t_parsers.py )                                            # PARSER_TESTS 25/25
```

`test_beast_crystal_r24c.py` needs the native `libgraph_r24.so`, `libarda_gen18_abi.so` and `split.bin`. It looks
for them under `/usr/local/libexec/arda/foedus/gen18/r24` or `$ARDA_R24_QUAL_DIR` (default
`/data/byron/PROBATIO-R24-QUAL`). Syntax checks: `bash -n` on each `.sh`, and `python3 -m py_compile` on each `.py`.

## Not included

Compiled Coq output (`.vo`, `.vok`, `.vos`, `.glob`, `.aux`), `*.build.log`, `.lia.cache`, `coqchk.log`,
`find.conf`, `__pycache__`/`.pyc`, native `.so`/`.bin` objects, and `phase2-prefix-backup-20261221/`.
No credentials, tokens or credential files are included. The scripts only refer to credential *paths*.
