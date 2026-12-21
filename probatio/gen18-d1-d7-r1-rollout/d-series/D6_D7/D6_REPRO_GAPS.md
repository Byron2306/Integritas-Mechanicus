# D6 Clean-Room Reproducibility Audit — Remaining Gaps

**Audit date:** 2026-12-21 (SAST / UTC+2)
**Audited branches (fresh clones in isolated `/tmp/d6-clean-room.*`, zero ambient `/data/byron` source imports):**
1. `Byron2306/EdgeK-BEAST` @ `feat/probatio-r24-harden-r24c-ci` (`85b19c94304257dd05329c25fd423efa3413e23e`)
2. `Byron2306/Integritas-Mechanicus` @ `feat/gen18-custodia-credentialium-wave1-4-bind` (`178ed56d745a817ae4dcd873ed660105ee3b807e`)
3. `Byron2306/Integritas-Mechanicus` @ `feat/gen18-crystal-head-auth-r24` (`5a734726f83d38ebb5e6543239fb081db45a4e45`)

## Summary Verdict
All 4 layers of the committed hierarchy **compiled, executed, and passed** in clean-room clones once hardcoded path overrides and Coq environment bootstrap were applied. However, **8 concrete reproducibility gaps** remain before a fresh clone can execute every script out-of-the-box with zero edits or external artifacts:

## Reproducibility Gaps (Honest Inventory)

### High Severity (Blocks Out-of-the-Box Clean-Room Execution)
1. **`R24C` / `Track C` harness depends on uncommitted `prior/` R23J9 bundle (`EdgeK-BEAST/probatio/r24/track_c/`)**
   - `run_r24c.py` imports `review8` from `HOME24C / 'prior'` and packages `old.bundle()`.
   - `identity_r24c.py` inserts `HOME24C / 'prior/prior'` and imports `meter`.
   - `worker_r24c.py` expects `CACHE[lab]` and `PROBATIO-R23J6-store.<tag>` on the peer home directory.
   - Neither `prior/` nor `review8.py` / `meter.py` is committed under `probatio/r24/track_c/`, so `run_r24c.py` cannot execute from a fresh `EdgeK-BEAST` clone alone.
2. **Hardcoded `/data/byron/...` paths in Track A, Track B, and Track C Python drivers**
   - `EdgeK-BEAST/probatio/r24/track_a/verify_native_track_a.py:4`: `TA = Path("/data/byron/PROBATIO-R24-QUAL/track_a")` — even `.github/workflows/probatio-r24-gate.yml` has to `sed`-patch this line at CI runtime. Running `python3 verify_native_track_a.py` unmodified in a fresh clone either fails on non-Lenovo hosts or silently loads `libgraph_r24.so` from `/data/byron`.
   - `Integritas-Mechanicus@feat/gen18-crystal-head-auth-r24`: `probatio/r24-gen18-head-auth/gen18_crystal_qual.py:7`: `TB = Path("/data/byron/PROBATIO-R24-QUAL/track_b")` and expects prebuilt `libarda_gen18_abi.so` there (no Makefile/build step compiles `abi_quorum_v1.c` into `libarda_gen18_abi.so` automatically).
   - `EdgeK-BEAST/probatio/r24/track_c/track_c_r23j9_qual.py:4-6`: hardcodes `/data/byron/PROBATIO-R23J9.9j5pe6tn`, `/data/byron/PROBATIO-R24-QUAL/track_c`, `/data/byron/PROBATIO-R24-QUAL/track_a`.
   - `EdgeK-BEAST/probatio/r24/track_c/run_r24_live_bench.py:15,530`: hardcodes `TA = Path("/data/byron/PROBATIO-R24-QUAL/track_a")` and `dir="/data/byron"`.
3. **Standalone Coq compilation fails on `Integritas-Mechanicus@feat/gen18-crystal-head-auth-r24`**
   - `probatio/r24-gen18-head-auth/coq/HeadAuth.v` is byte-for-byte identical (`84946dc7...1cd101`) to `EdgeK-BEAST/probatio/r24/coq/HeadAuth.v`, but `Integritas-Mechanicus` does not vendor the 14 base Coq modules (`Reach.v` .. `Transfer.v`), so `coqc HeadAuth.v` fails standalone with `Error: Cannot find a physical path bound to logical path Reach.`
   - Furthermore, `Integritas-Mechanicus` branch `feat/gen18-custodia-credentialium-wave1-4-bind` does not yet contain `probatio/r24-gen18-head-auth/` (branch divergence between the two feature branches), and D4's newly extended `HeadAuth.v` (8,052 bytes, 21-field record) + `R24C_Equiv.v` in `/data/byron/PROBATIO-D-SERIES/D4_D5/coq/` are not yet synced to either repo.

### Medium Severity (Friction / Non-Obvious Invocation Requirements)
4. **Coq 8.20.1 is not installed system-wide on Lenovo's default `PATH`**
   - On Lenovo, `coqc` and `coqchk` live only inside the extracted `.deb` tree `/data/byron/PROBATIO-R24-QUAL/.coqroot/usr/bin` and require setting `COQLIB`, `COQCORELIB`, `OCAMLPATH`, `OCAMLFIND_CONF`, and `LD_LIBRARY_PATH`. (CI avoids this via `container: coqorg/coq:8.20`, and `repro_all.sh` supports both system `PATH` and `COQROOT=`.)
5. **`IM-gen18` `evidence/SHA256SUMS` path base mismatch**
   - `gen18/custodia-credentialium/evidence/SHA256SUMS` lives inside `evidence/`, but its relative paths (`custodia_credentialium.py`, `evidence/GEN18_BIND_REPORT.json`, etc.) are rooted at the parent directory `gen18/custodia-credentialium/`. Running `cd .../evidence && sha256sum -c SHA256SUMS` fails; callers must run `cd gen18/custodia-credentialium && sha256sum -c evidence/SHA256SUMS`.
6. **`test_custodia_credentialium.py` requires direct execution or `PYTHONPATH`**
   - Running `python3 -m unittest gen18/custodia-credentialium/test_custodia_credentialium.py` from repo root raises `ModuleNotFoundError: No module named 'custodia_credentialium'` unless invoked directly (`python3 gen18/custodia-credentialium/test_custodia_credentialium.py`) or with `PYTHONPATH=gen18/custodia-credentialium`.

### Low Severity (Documentation / Packaging Polish)
7. **No top-level unified runner script committed inside either repo**
   - Neither repo ships a single entrypoint script (now provided locally as `/data/byron/PROBATIO-D-SERIES/D6_D7/repro_all.sh`) or a `Makefile` / `_CoqProject` inside `probatio/r24/coq/`.
8. **Committed `*SHA256SUMS` in `EdgeK-BEAST/probatio/r24/evidence/` reference full host evidence roots**
   - Files like `QUAL_SHA256SUMS` (56 entries) and `TRACK_A_HARDEN_SHA256SUMS` (56 entries) are archival manifests whose master SHA-256 matches the published seals, but their listed binary/log targets (`*.so`, `*.vo`, `*.log`) are rightly excluded from git — so `sha256sum -c` on them only applies against the Lenovo evidence directory, not the git checkout.

## Recommended Fixes (Next PR Cleanup)
- Replace hardcoded `Path("/data/byron/...")` in `verify_native_track_a.py`, `gen18_crystal_qual.py`, `track_c_r23j9_qual.py`, and `run_r24_live_bench.py` with `Path(__file__).resolve().parent` (overridable via CLI/env).
- Vendor or document the minimal `prior/` harness needed for `run_r24c.py` (or clearly mark `track_c/` as requiring the Valinor↔Acer R23J9 peer bundle).
- Sync the upgraded D4 `HeadAuth.v` + `R24C_Equiv.v` + D2/D3 Coq modules across both repos once D1–D5 merge, add `_CoqProject`, and commit `repro_all.sh`.
- Move `gen18/custodia-credentialium/evidence/SHA256SUMS` paths to be relative to `evidence/` (or place `SHA256SUMS` in `gen18/custodia-credentialium/`).

