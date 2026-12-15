# gen15 gradefix — rectifying the grading gaps without a reboot

Written 15 Dec 2026 (SAST) from read-only investigation of the live Lenovo (boot e2553048, gen15, os-grade PASS)
and the evidence captured at 02:03–02:05 SAST. Nothing was changed on the system. Line numbers refer to the live
files under /usr/lib/arda/src/arda_os unless another path is given.

## Corrections to the 15 Dec grading report

* **There is one remote vote, not zero.** latest-verdict.json is the response of the Acer (debian-1,
  100.100.171.61:8766, `/api/health` → service arda-phase4-remote-verifier, signer key_id
  `arda-lenovo-r13-20261015`). The key is named after its *subject* (the Lenovo); /etc/arda/attested-host.env
  sets ARDA_VERIFIER_URL to the Acer and the Lenovo holds no ARDA_VERIFIER_PRIVATE_KEY. The Lenovo's own
  :8094 service is the reciprocal verifier *for the Acer* (key arda-acer-r15-20261016). Still exactly one vote, no quorum.
* **The Pluton trust anchors are already installed.** /etc/arda/trust/microsoft-pluton/ holds the three CA certs
  the code expects, and they are byte-identical (SHA-256 fingerprints) to the official AIA downloads (trust-anchors/).
  No new trust directory is needed.

## Gap 1 — health report crash (safe now: gf-10)

* valinor_health_report.py:106-108 runs `_run([str(script), "--json"])`, i.e. exec's post_boot_valinor_gate.py directly.
* The gate is mode 0644: gate fix v1/v2 were installed with `install -m 644` (ROOT-RUNBOOK-GEN15.md:693, :712).
* **Fix:** `chmod 0755` the gate. Metadata only: sha stays a19a7090…, the file is not in measured-paths.list and has no
  fs-verity (FS_IOC_MEASURE_VERITY → ENODATA), and the unit runs it as `/usr/bin/python3 …`, so neither the measured
  identity nor the postboot unit changes. Chosen over editing the health report to `[sys.executable, script]` because it
  changes no code. Future gate reinstalls should use `install -m 755`.
* Risk to grade: none.

## Gap 2 — EK chain "manufacturer rooted" without a verified chain (safe now: gf-20, then gf-21)

Root cause of the EPERM:
* phase4_live_attestation.py:987-1238 (`_verify_microsoft_pluton_nv_ek_certificate`) exec's `openssl` five times
  (:1053, :1068, :1084, :1142, :1169).
* The post-boot gate enrolls its own cgroup in the scoped_strict LSM and projects measured-exec rows only for
  `REQUIRED_TOOLS` (phase4_live_attestation.py:23-36, all tpm2 names) plus python3/env/bash
  (post_boot_valinor_gate.py:285 `_collect_harmonic_toolchain`, :348 `_mirror_active_generation_for_current_cgroup`,
  capture at :1131).
* arda_physical_lsm.c `bprm_check_security`: an enrolled cgroup + no (cgroup, generation, inode, dev) row →
  `ARDA_DENY_REASON_MEASURED_EXEC_MISS` → `return -1` (-EPERM). The last timer run's own diagnostics confirm it:
  `last_deny_event = {deny_reason: measured_exec_miss, inode: 7753998}` and inode 7753998 is /usr/bin/openssl.
  openssl itself is measured in gen15; it is only missing from the post-boot cgroup projection. No systemd sandboxing is
  involved (the postboot unit has none).

Why it still passed (the honesty bug, three layers):
1. The capture keeps `"present": true` when verification fails (phase4_live_attestation.py:1225-1238).
2. phase4_attestation_gate.py:265-268 (measured, fs-verity, also running on the Acer): `manufacturer_rooted =
   ek_certificate_present and ak_certified_by_ek`. chain_verified is never read and is dropped from the signed summary.
3. valinor_os_grade.py:198-202: `manufacturer_rooted_tpm` = present ∧ manufacturer_rooted ∧ ak_certified_by_ek.
   Also: attestation_service.py:124-126 (measured) uses **OR** for the envelope's quote_binding.
4. AK side: phase4_live_attestation.py:410 `ak_certified_by_ek = createak ok OR certification ok`. tpm2_createak produces no
   creation hash/ticket, so `_certify_ak_creation` (:1356) always fails (03_ak_creation_attest.err). "Certified by EK" really
   means "created under the EK context"; there is no credential activation. Not fixable without a verifier protocol change (gen16).

Chain facts (verified offline on the box, in-process and with openssl): EK cert (PlutonId 04210BE8…, RSA-2048, EKU
2.23.133.8.1) ← Microsoft "DEVICE EKICA DFID0001" (TPM NV 0x01c00100; AIA https://ftpm.amd.com/hsp/ica/0001-device.crt)
← AMD "Pluton Factory DEVICE EK ICA DFID0001" (fb056778…) ← "Microsoft Pluton Policy CA A" (ef3a5645…) ← "Microsoft Pluton
Root CA 2021" (32ab5fe7…). **The chain verifies**, and the TPM's live EK modulus (03_ek_public.txt) equals the certificate's.
Note: python-cryptography's `verify_directly_issued_by` rejects this chain because the EKICA subject and the EK's issuer use
different ASN.1 string types; tpm_ek_chain.py compares names per RFC 5280 semantics and verifies signatures explicitly.

Fix:
* **gf-20** installs src/tpm_ek_chain.py (new) and patched phase4_live_attestation.py, valinor_os_grade.py,
  valinor_os_grade_live.py (built reproducibly by make_gradefix.py from byte copies in release/). The Pluton path now runs
  only `tpm2 readpublic` / `tpm2 nvread` (enrolled) and verifies chain + SPKI in-process against the pinned anchors.
  The grader re-verifies the captured chain itself and binds it to the verdict (file_hashes → chain_hash ==
  gate.local_evidence.chain_hash). **Advisory only**: hardware_checks and the grade are unchanged; the report gains
  `ek_chain`, `ek_chain_policy: advisory`, `advisory_checks.manufacturer_chain_verified`.
* **gf-21** writes /etc/arda/os-grade-policy.json `{"require_ek_chain_verified": true}`; manufacturer_rooted_tpm then fails
  closed. It refuses unless gf-20 is installed, the latest capture says chain_verified ∧ spki_match, and a strict preview is
  green; it auto-rolls back if arda-grade is not green right after.
* Measured identity: none of the four files is in /etc/arda/measured-paths.list or the gen15 manifest
  (reviewed-request.json manifest.entries) and none has fs-verity. ring0 runs from /usr/lib/arda/releases/gen15-boot-r1
  (untouched). PCR 11 binds the manifest digest + policy generation, unchanged. The os-grade software checks read BPF
  status, not file hashes. No ledger, projection, BPF map, signing or admission is involved.
* Risk: gf-20 low (import and inspection failures are guarded, and a verification failure behaves as today). gf-21 is
  medium by design: from then on, any capture that cannot verify the chain (NV read error, anchors removed, evidence
  tampered) turns the grade REFUSE. That is the point, and rollback is one command.

## Gap 3 — quote/baseline only PCRs 0,1,7,11 (advisory now: gf-30; enforcement gated → gen16)

* Selection: phase4_live_attestation.py:60 `PCR_SELECTION = "sha256:0,1,7,11"` (unmeasured).
* Gate (measured, fs-verity; the Acer runs its own copy): phase4_attestation_gate.py:198 `required_pcrs = (0,1,7,11)`,
  :210 rejects any other selection (`local_evidence_pcr_selection`), :273 compares the baseline **only** for required_pcrs.
* Baseline: /var/lib/arda/attestation/baselines/approved-pcr-baseline.json (unsigned; sent by the Lenovo itself in the
  verify request, post_boot_valinor_gate.py:552). Adding 4/8/9 there is ignored, and changing the selection alone makes the
  Acer return red. **So 4/8/9 cannot be enforced without editing measured gate code (Acer first, then the Lenovo's gen16).**
* gf-30 records live PCRs 0-9,14 (each cross-checked against the TCG event-log replay) + 11 in a separate
  extended-pcr-advisory.json and checks drift on demand (`--check`). Not graded. approved-pcr-baseline.json is untouched.
* Gen16 path (gated, needs Byron's go + Acer access): (1) Acer gate accepts a superset selection and compares every baseline
  PCR; (2) Lenovo PCR_SELECTION → sha256:0,1,4,7,8,9,11; (3) baseline adds 4,8,9 (K+-style, no signature needed);
  (4) the Lenovo's measured gate copy changes → re-measure + admission (CF leaf + Rekor) → gated. PCRs 8/9 change on every
  grub/kernel/initrd/cmdline change, so each such update then needs a re-baseline.

## Gap 4 — LAWFUL_PARTIAL in the envelope vs LAWFUL_FULL in local evidence

* attestation_service.py:59-66 `_get_boot_context()` calls `measure_boot_state()` **without pcrs** for the envelope.
* boot_measurement.py:34-57: FULL needs `required_pcrs_present` (:40); with no PCRs the 4 other signals cap it at
  LAWFUL_PARTIAL (:57). The local evidence path passes the quote PCRs, so it is LAWFUL_FULL.
* The envelope boot_context is not read by the gate or the grade. Cosmetic. Both files are measured, so the fix (pass the
  quote PCRs into create_envelope) belongs in gen16.

## Gap 5 — remote vote (probe now: gf-40; real independence gated)

What exists: one Acer verifier (above). The `cloud_witness` hook in phase4_attestation_gate.py:124-131 is backed by
attestation/cloud_witness.py, which is a mock (`is_mock = True`). The CF worker / HF Space / arda-pq-witnesses sign
admissions and permits, not per-boot verdicts.

How independent the one vote is (gf-40 shows this read-only):
* The signed payload's request_digest covers only manifest_id/digest, attestation_timestamp, ok, production_ready, failures
  (arda_phase4_verifier_service.py:189-225; recomputed from tonight's verdict). PCR values, quote, chain_hash, boot
  measurement and software binding sit in the **unsigned** `gate` wrapper, and valinor_os_grade.py:136-139 reads
  tpm_quote_verified, software_state_bound and the PCRs from there.
* The Acer trusts the attester's own tpm2_checkquote result (phase4_attestation_gate.py:320-325, `embedded_evidence`),
  the attester-supplied baseline (post_boot_valinor_gate.py:552) and a locally generated nonce (:1078, :1141
  `require_verifier_nonce=False`).

Gated next steps (each needs Byron's explicit go):
1. Acer-side hardening (Acer access needs a Tailscale SSH check by Byron): verifier runs checkquote itself with the AK public
   key, keeps its own baseline, issues the nonce, and signs a local_evidence summary (PCRs, chain_hash, EK chain result).
2. A second, independent verifier and k-of-n in the grader: post_boot_valinor_gate.py and valinor_os_grade_live.py are
   unmeasured on the Lenovo, so the client side needs no reboot. Hosting a second verifier (HF Space or a CF worker) is a
   provider change and possibly spend, so it is gated.
3. AK credential activation (MakeCredential by the verifier, ActivateCredential on the TPM) to make ak_certified_by_ek honest.

## Order and status

| Step | Script | Changes | Grade risk | Status |
|---|---|---|---|---|
| 0 | gf-40-remote-vote-probe.sh --verify-only | nothing | none | safe now |
| 1 | gf-10-health-report-exec.sh | chmod gate 0644→0755 | none | safe now |
| 2 | gf-20-ek-chain-inprocess.sh | 4 unmeasured .py files (advisory) | low | safe now |
| 3 | gf-21-ek-chain-fail-closed.sh | /etc/arda/os-grade-policy.json | medium (by design) | after step 2 + one timer run |
| 4 | gf-30-extended-pcr-advisory.sh | new advisory baseline file | none | safe now, independent |
| — | PCR 4/8/9 enforcement, signed evidence, verifier nonce/checkquote, quorum, AK activation, envelope boot_context | measured code / Acer / providers | — | **gated (gen16)** |

Every script: `--verify-only`, `--dry-run`, `--apply`, `--rollback [LOGDIR]` (gf-20/21 also `--post-check`),
logs with tee to ~byron/gen15-gradefix-<stamp>/, snapshots every file it touches into <logdir>/snapshots/ (with a
MANIFEST of mode, owner and sha), and runs post-checks (arda-grade, the health report, the os-grade receipt). Set
`GF_STAMP=<stamp>` to put several scripts in one log dir. No script loads BPF, touches /sys/fs/bpf, restarts a service, or
prints key material. gf-20 and gf-21 wait for the next timer-driven postboot run rather than starting it. Note: the
post-check health report runs the post-boot gate without the attested-host env, so no verifier is called and no projection
runs, but it overwrites /var/lib/arda/postboot/latest.json until the next timer run.

First command:
```bash
cd ~/arda-foedus-gen14-work/gen15/gradefix && sudo ./gf-10-health-report-exec.sh --verify-only
```

## Files

* make_gradefix.py: rebuilds patched/ from release/ (pinned pre-image shas) + src/; `--check` verifies.
* release/: byte copies of the live pre-images. patched/: the post-images. src/tpm_ek_chain.py: new module.
* gf_preview.py: read-only grade preview with the patched modules (advisory/strict/live policy).
* tests/test_gradefix.py: 27 unit tests (synthetic chains incl. the ASN.1 name-encoding case, forged/expired/pinned/SPKI
  cases, grader advisory vs fail-closed, evidence binding and tampering, capture path with no openssl).
  `GRADEFIX_REAL_CERTS=<dir>` adds a check against the real Lenovo chain (public certs only; the device's EK cert is
  deliberately not committed because it uniquely identifies the TPM).
* trust-anchors/: the official Microsoft/AMD public CA certificates, with SHA256-FINGERPRINTS.

## Update 2026-12-15: gf-20 step 6 SPKI false negative (fixed)

Root cause: step 6 passed /var/lib/arda/attestation/latest/03_ek_public.pem to the verifier, but that file is not PEM.
phase4_live_attestation._capture_tpm_identity writes it with "tpm2 createek -u" and "tpm2 readpublic -o" without "-f pem"
(release/phase4_live_attestation.py:359-365), so it holds the binary TPM2B_PUBLIC ("tss", tpm2-tools default) format: 316 bytes,
sha256 784f3afc..., equal to endorsement_primary.public_sha256 in 03_tpm_identity.json. tpm_ek_chain.py only tried
load_pem_public_key, which raised "MalformedFraming", and the failure was reported as ek_certificate_spki_mismatch.
Not an RSA/ECC issue (both keys are RSA-2048) and not a different EK.

Re-derived as byron (tss group) with tpm2 createek/readpublic into a temp dir: the default output is byte-identical to
03_ek_public.pem (sha 784f3afc...). Its "-f pem" (451 B) and "-f der" (294 B) outputs give SPKI sha256 ea323772..., identical to the
EK certificate SPKI.

The live path was never affected: the patched capture and the grader compare 03_pluton_ek_public.pem, written with "-f pem"
(release/phase4_live_attestation.py:1006-1042).

Fix: tpm_ek_chain.load_tpm_ek_public accepts PEM, DER SubjectPublicKeyInfo and TPM2B_PUBLIC (RSA and NIST ECC). An unreadable key
still fails closed, now with reason tpm_ek_public_unparseable; a different key still gives ek_certificate_spki_mismatch.
gf-20 step 6 prints the detected format and both SPKI hashes, and cross-checks 03_pluton_ek_public.pem when readable.
New tpm_ek_chain.py post-image sha256 028973b242af58819147aa9f3a713f87946acc9344f8ee4690ee8338bbf817d8 (was a0fca134...).
Tests: tests/fixtures/lenovo-ek holds the public EK certificate, DEVICE EKICA, the TPM2B_PUBLIC and PEM EK public keys, and the CA certs.

## Health report ok:false after gf-10 (read-only finding)

gf-10 fixed the crash. The report now runs and returns rc 1 because build_report marks ok only when no check fails
(valinor_health_report.py:185-188, exit code :262). Failing checks on 2026-12-15 02:41 SAST:
- hardware_rooted_os_grade (:176, :118-126): runs "sudo env ARDA_SOVEREIGN_MODE=1 <REPO_ROOT>/arda_os/bin/arda os-grade --json".
  REPO_ROOT is parents[4] = /usr/lib/arda/src (:13), so it looks for /usr/lib/arda/src/arda_os/bin/arda, which does not exist
  (raw: env: ... No such file or directory). arda-grade itself reports ok true in the same log dir.
- i915_loaded (:169): the Lenovo has amdgpu + nvidia, no Intel graphics.
- image_package_installed / headers_package_installed (:172-173): no dpkg package linux-image/linux-headers-6.12.111-valinor.
- root_disk_has_20g_free (:174): / has about 15 GiB free.

## Update 2026-12-15 02:5x: grader regrade reported ek_chain_reason "evidence_file_missing:" (fixed)

After gf-20 apply (02:48) the capture verified the EK chain, but arda-grade and the os-grade receipt showed
ek_chain_verified false, reason "evidence_file_missing:" (empty name).

Root cause: inspect_ek_chain_evidence (valinor_os_grade_live.py, post-image 160bbebb) read the bundle
/var/lib/arda/attestation/latest/07_sovereign_attestation.json and took the EK certificate file name from
tpm_identity.ek_certificate.certificate_path. phase4_live_attestation._assemble_bundle (around lines 599-619) copies only a
summary into the bundle (present, source, nv_index, manufacturer, certificate_sha256, SPKI hashes, spki_match,
chain_verified); certificate_path exists only in 03_tpm_identity.json. So the name was empty. The unit tests had built
bundles that included certificate_path, so they missed it.
Not the cause: the bundle chain_hash matched the verdict (83b6b7a4...), the evidence files exist, and the os-grade unit has no
ProtectSystem/ReadOnlyPaths/InaccessiblePaths (only ProtectHome and PrivateTmp). arda-grade and the unit both call
inspect_live_valinor_os_grade.

Fix: _resolve_ek_cert_name uses certificate_path if present, else 03_tpm_identity.json only when it is bound by file_hashes,
else 03_ek_cert_<nv_index>.bin, else the single file_hashes entry matching certificate_sha256. The file must still be in
file_hashes, match that hash and match certificate_sha256. Missing-file reasons now include the full path tried.
New valinor_os_grade_live.py post-image b9102f3e517bc4ec732527f8c1cce35af917a9b518477a6cb3eb4c443a62a65c.
Upgrade: sudo ./gf-20-ek-chain-inprocess.sh --upgrade replaces only valinor_os_grade_live.py, after snapshotting all four;
--rollback <that log dir> restores the first gf-20 post-images. gf-21 refuses the old grader and points to --upgrade.
