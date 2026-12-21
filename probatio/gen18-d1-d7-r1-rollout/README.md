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

## Latest Valinor 6.12.111 / Gen18 sync (branch `feat/valinor-gen18-latest-sync`)

Added on top of `feat/gen18-d1-d7-r1-rollout-pkg` (5f8904e1). All files are byte-for-byte copies from the Lenovo host.

```
valinor-6.12.111/config-6.12.111-valinor          kernel config of the running 6.12.111-valinor kernel
                                                 (copy of /data/byron/valinor-abi-reconstruction/valinor.config,
                                                 sha256 4a9329ae... = /boot/config-6.12.111-valinor per the P88 log;
                                                 /boot itself is root-only and was not read)
valinor-6.12.111/p88-three-way-kernel-comparison.txt   P88 kernel/config comparison log (renamed from .log; *.log is gitignored)
wave1/                                           Wave 1 offline prep: ringbuf reader (C), patched consumer, daemon,
                                                 systemd unit, post-soak cutover/rollback/verify, grade check,
                                                 20-test offline suite, reference consumer + patch, diagnoses, seal
wave1/offline-build/build-log.txt                Wave 1 offline BPF/loader build log (renamed from build.log)
wave3/WAVE3_DIAGNOSIS.md                         Wave 3 PKCS#7-signed IPE policy readiness diagnosis (read-only)
gen18-wave1-4-sources/                           Gen18 Wave 1-4 + CUSTODIA CREDENTIALIUM sources snapshot (see SOURCE.txt)
```

Phase 1 and Phase 2 (including the Wave 4 EAT fix in `gen18_export_portable_proofs.py`) were re-hashed against
`/data/byron/PROBATIO-GEN18-ROLLOUT-PREP`: every file is identical to 5f8904e1, so nothing there changed.

### Seals

| Item | SHA-256 |
|---|---|
| `wave1` seal (MASTER_SEAL.txt = sha256 of wave1/SHA256SUMS) | `792341dfe02eb744a79666c763a77a9d7b01b55fa347acde62414b26bc5a9ec0` |
| `wave3/WAVE3_DIAGNOSIS.md` | `e928ec35d51710320eb422def104eeddf488f790154d4bfba905a223cac0e306` |
| `valinor-6.12.111/config-6.12.111-valinor` | `4a9329aec26c6b2beea7dae3a33bf09ca4b3e95b942ccfc4ef377c5d14054e5a` |

`wave1/SHA256SUMS` also lists the compiled offline build outputs (`offline-build/arda_ringbuf_reader`,
`foedus_gen18_loader`, `arda_physical_lsm.foedus-gen18.o`, `foedus_gen18.skel.h`), which are not committed.
`offline-build/build.log` is committed as `offline-build/build-log.txt` (same bytes). Check the committed entries:

```bash
cd wave1 && grep -v -E "offline-build/(arda_ringbuf_reader|foedus_gen18_loader|.*\.o|.*\.skel\.h|build\.log)$" SHA256SUMS | sha256sum -c
sha256sum offline-build/build-log.txt   # expect 7ca71058... as listed for ./offline-build/build.log
```

Per-file hashes of everything added in this sync: `SYNC_SHA256SUMS` (in this directory).

Wave 1 live activation stays blocked until the Gen18 R1 72h soak ends (Thu 24 Dec 2026 10:16:03 SAST).
Wave 3 verdict: the IPE policy must be PKCS#7-signed before the kernel accepts it; nothing was loaded.

Offline Wave 1 suite from a checkout: `test_wave1_pipeline.py` expects the compiled reader at
`offline-build/arda_ringbuf_reader`, which is deliberately not committed. On a scratch copy, rebuild it first
(`cc -O2 -g -Wall -Wextra -Werror -o offline-build/arda_ringbuf_reader arda_ringbuf_reader.c -lbpf`).
19 of the 20 tests then pass. `test_17_cutover_soak_guard_refuses_apply_before_soak_end` still fails, because the
cutover script's seal check needs the four excluded compiled outputs. In the sealed Lenovo directory, which has
those outputs, all 20 tests pass.
