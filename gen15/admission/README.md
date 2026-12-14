# gen15/admission — gen15 (FOEDUS P3.1E3) admission tooling

Ported from the gen14 chain (~/arda-gen13-prep g14-*), pinned to **generation 15, prior 12 (live ring0 restore on boot
09a9bf12, scope 3260), 574 artifacts, 137 measured entries, object ca9aac7a…**. Nothing here has run as root, called a
provider, spent a CF leaf or a Rekor entry, or written /etc/arda, /var/lib/arda, /usr/lib/arda or /sys/fs/bpf.
R = root (Byron), B = byron. Order and exact commands: ../../ROOT-RUNBOOK-GEN15.md.

| file | who | what |
| --- | --- | --- |
| gen15_admission.py | B | pins / verify-artifacts / derive (boot, ring0 scope, live prior from /run/arda/ring0-restore.json) / plan / **selftest** (11 offline steps) |
| gen15_common.py | B | shared pins + helpers; offline_guard (audit hook: no network, no writes outside temp); private patched witness copy (refuses a dirty or moved checkout: arda/gen14-merged-main-20261206 @ 5995b0e) |
| witness-gen15/make_witness_gen15.py | B | exact-count transform of a COPY of the reviewed witness tree to gen15 (new arda_quorum/generation.py; proposal, production_admission, preflight incl. cutover-receipt + gen15 link checks, permit authority 12→15, bootstrap/package/inbox names, staging input name, all gen14 test literals). '--check' dry-applies |
| witness-gen15/witness-gen15.patch | — | its output vs the clean tree (review copy, 25 files: + provider_witness.py source count) |
| make_gen15_request_draft.py → gen15-request.DRAFT.json | B | unsealed draft; prior 12, scope PENDING (3260 today), live_prior from the restore receipt, CF leaves renewal 7 / vote 8 |
| g15-10-clean-stale-generation-rows.py | **R** | --count (read-only) / dry run / --apply: delete active_generation (and optionally measured/verity) rows of dead cgroups (postboot leak) |
| g15-22-build-and-stage.sh (+ g15-23, g15-24) | **R** | G4: build the gen15 measured manifest bound to the live ring0 inode (7-day expiry, printed) and stage it through the released projection_ctl (journaled) |
| g15-30-cutover-receipt.py | **R** | turns 'foedus_gen15_loader cutover' stdout into /run/arda/foedus-gen15-cutover.json (O_EXCL), which the gen15 preflight requires |
| g15-40-make-request.py | B | seal the request for the staged manifest/boot/scope (--rehearsal for a relabelled gen14 manifest, never for witnesses) |
| g15-41-make-context.py | B | approved-context for the sealed request; requires --enrollment-sha256 of the RENEWED (epoch 2) policy |
| g15-45-rehearse-permit.py | B | offline permit round trip with a disposable Ed25519 key |
| g15-55-build-runtime.sh | B | gen15 host runtime package from the patched copy with the sealed pin |
| g15-50-install-approval.sh | **R** | create /etc/arda/gen15-admission from reviewed shas (gen14 dir untouched) |
| make_g15_collect.py → g15_collect.py, g15_collect_sim.py | B | collector generated from g14_collect*.py (gen15 names/paths); 'collect --rehearse' is the offline world |
| g15-60-rebind-witnesses.sh | B | witness rebind on a NEW local branch off the deployed r2 lineage: make_witness_gen15 --provider-tree, staging input, REVIEWED pin, REVIEWED_SOURCE_FILES.json regenerated (27), workflow ref, tests, local commit, github.json/hf.json; **prints** the [PROVIDER] push / gh lines |
| g15-61-prepare-hf-space.sh | B | HF Space overlay (Dockerfile, README, pinned overlay files) for the rebind commit |
| g15-62-prepare-cf.sh | B | CF review variables from the rebind commit (pinned image, --network=none --pull=never, or --no-docker) |
| g15-64-hf-deploy.py | B | --check offline; **[PROVIDER]** --provider-change-approved --expect-hf-config-sha256 (epoch ≥ 2 policy enforced) |
| g15-65-cf-deploy.sh | B | --plan offline (patched scratch bundle via make_cf_gen15.py --deploy-bundle, allow-listed public values, sizes only); **[PROVIDER]** --provider-change-approved (v2: wrangler secret bulk + deploy --keep-vars, plain-var migration, spend-path enables refused unless G15_CF_ALLOW_SPEND_PATH_ENABLE=1) |
| ../foedus/ | **R** later | production FOEDUS projector + Sophia admit/retire/project/flip/recover (runbook S) |
| ../gate-fix/ | **R** later | postboot gate leak fix: patch, patched file, test (runbook F) |

Tests (all offline):
* python3 gen15_admission.py selftest → GEN15_ADMISSION_SELFTEST=PASS (11/11) on 14 Dec 16:0x SAST.
* python3 -m unittest discover -s tests/gen15-admission -v → 8 OK + 1 skipped (G15_FULL_SELFTEST=1 runs the selftest).
* python3 tests/gen15-authority/run_release_authority_tests.py → RELEASE_AUTHORITY_TESTS=PASS (released == overlay, 7/8, the 8th is the stale tag test).
* CF renewal: gen15/witness-renewal (node --test): 95/98, the 3 failures are pre-existing native-Wasm tests (86/89 unpatched).
* python3 tests/gen15-admission/test_gen15_rebind_scripts.py → g15-60 --dry-run on a throwaway clone, g15-61, g15-62 --no-docker,
  g15-64 --check, g15-65 --plan; asserts every provider command is printed with [PROVIDER] (default policy: the epoch-2
  policy ~/arda-gen15-prep/out/epoch2/enrollment.json, sha 607934f2…; 9 tests incl. 5 CfDeployGuards).
* python3 gen15/foedus/test_sophia_foedus.py (24) and python3 gen15/gate-fix/test_gate_fix.py (16, incl. the tpm2 symlink-alias regression).

Known limits: the provider steps of g15-60..65 have never run (offline only); the docker build of the HF Space and g15-62's
docker mode are NOT RUN (no image pull); the R13 test fixture is bound to its recorded boot; the rebind's full witness suite
keeps the same 2 errors as the deployed r2 baseline (cf_review_prepare expired_or_future, enrollment_store).
