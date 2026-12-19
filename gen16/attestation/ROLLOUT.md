# gen16 rollout — PCR enforcement and Acer verifier hardening

Branch `foedus-gen16-attestation`. **Nothing here has been installed.** Every step below is run by Byron, and each
step is gated on his explicit go. Scripts are in `rollout/` and follow the gen15/gradefix style:

* `--verify-only` (read-only), `--dry-run`, `--apply [--no-wait]`, `--post-check`, `--rollback [LOGDIR]`.
* Every run logs all output with `tee` to `~<operator>/gen16-attestation-<stamp>/g16-NN.log`.
* `--apply` snapshots every file it touches (mode, owner, sha256 in `snapshots/MANIFEST`, absent files recorded)
  into `<logdir>/snapshots/`, and writes a rollback stamp `<logdir>/g16-NN.ROLLBACK-STAMP` plus a copy at
  `~<operator>/gen16-attestation-ROLLBACK-STAMP-g16-NN` naming the exact rollback command.
* `--rollback` restores exactly what the snapshot recorded (or removes files that were absent before), after
  snapshotting the current state again. Without a LOGDIR it uses the newest log dir that has that step's state.
* Set `GF_STAMP=<stamp>` to put several steps in one log dir; `GF_LOGDIR=<dir>` to choose the log dir.
* No script loads BPF, touches /sys/fs/bpf, reboots, or restarts a service. g16-10/40/50 wait for the postboot
  timer to be idle before writing and then wait for the next timer-driven run for post-checks.
* Pinned sha256 values: pre = the gen15 live files (`src/SOURCE.sha256`), post = `patched/`. `--verify-only` also
  runs `tools/make_patched.py --check` and the unit tests.

## Files and measurement status (Lenovo, checked 20 Dec 2026)

| File | Status | Step |
|---|---|---|
| backend/services/pcr_policy.py, verdict_evidence.py, ak_credential_client.py (new) | unmeasured | g16-10 |
| backend/services/phase4_live_attestation.py | unmeasured | g16-10 |
| kernel/valinor/scripts/post_boot_valinor_gate.py | unmeasured | g16-10 |
| backend/services/phase4_attestation_gate.py | **measured** (fs-verity, measured-paths.list) | g16-20 |
| backend/services/attestation_service.py | **measured** (fs-verity, measured-paths.list) | g16-20 |
| /etc/arda/attestation/pcr-policy.json (new) | policy switch: quote selection → sha256:0,1,4,7,8,9,11 | g16-40 |
| /etc/arda/attested-host.env (+`ARDA_GEN16_VERIFIER_SESSION=1`) | turns on piece 5 | g16-50 |
| Acer: arda_phase4_verifier_service.py (measured on the Lenovo's list; Acer copy assumed similar) + new modules | Acer | g16-30 |
| Acer: /etc/arda/gen16-verifier/*, drop-in `ARDA_VERIFIER_CONFIG` | Acer | g16-31 |

Until `/etc/arda/attestation/pcr-policy.json` exists the gen16 code keeps the legacy selection sha256:0,1,7,11,
and until `ARDA_GEN16_VERIFIER_SESSION=1` the nonce stays local. So g16-10 alone does not change what is quoted.

## Order

| # | Where | Step | Changes live behaviour? | Gate |
|---|---|---|---|---|
| L1 | Lenovo | `g16-10-lenovo-unmeasured.sh` | no (legacy selection, local nonce) | Byron's go |
| A1 | Acer | `g16-30-acer-verifier.sh` | no until restart; after restart verdicts become v2, still gen15 checks | Byron's go + Acer Tailscale check |
| A2 | Acer | `g16-31-acer-verifier-config.sh` + verifier restart | **yes**: Acer requires session, nonce, AK credential | Byron's go; only together with L4 |
| L2 | Lenovo | `g16-20-lenovo-measured.sh` | yes, measured code | **gen16 admission** (re-measure, signing, CF leaf, Rekor) |
| L3 | Lenovo | `g16-40-lenovo-pcr-policy.sh` | **yes**: quotes and enforces PCR 0,1,4,7,8,9,11 | after A2 and L2 |
| L4 | Lenovo | `g16-50-lenovo-verifier-session.sh` | **yes**: Acer-issued nonce + AK activation | together with A2 |

Safe staging: L1 first (no behaviour change). A1 can follow. Do **not** activate A2 unless L4 follows in the same
window: once the Acer requires a session, a gen15-style Lenovo request (no session_id, local nonce) fails and the
post-boot grade goes red. Likewise L3 only after A2 + L2.

## Lenovo steps

```bash
cd ~/arda-foedus-gen14-work && git fetch integritas && git checkout foedus-gen16-attestation && git pull --ff-only integritas foedus-gen16-attestation
cd gen16/attestation/rollout

# L1 — unmeasured files (safe staging)
sudo ./g16-10-lenovo-unmeasured.sh --verify-only
sudo ./g16-10-lenovo-unmeasured.sh --dry-run
sudo ./g16-10-lenovo-unmeasured.sh --apply            # waits for the next timer postboot and post-checks grade
# rollback: sudo ./g16-10-lenovo-unmeasured.sh --rollback   (or --rollback <logdir>)

# L3 — PCR policy switch (only after A2 and L2)
sudo ./g16-40-lenovo-pcr-policy.sh --verify-only
sudo ./g16-40-lenovo-pcr-policy.sh --apply
# rollback: sudo ./g16-40-lenovo-pcr-policy.sh --rollback

# L4 — Acer-issued nonce + AK credential activation (same window as A2)
sudo ./g16-50-lenovo-verifier-session.sh --verify-only
sudo ./g16-50-lenovo-verifier-session.sh --apply
sudo ./g16-50-lenovo-verifier-session.sh --post-check   # shows schema, key id, nonce issuer, ak_credential
# rollback: sudo ./g16-50-lenovo-verifier-session.sh --rollback
```

Before L3, check PCR 4/8/9: the current capture only reads 0,1,7,11, so compare with
`tools/pcr_predict.py` (replays the TCG event log) against the gf-30 `extended-pcr-advisory.json`. If a kernel or
GRUB update changed them, pre-approve the prediction first (U-steps below).

### U-steps: kernel / GRUB updates after L3

```bash
cd ~/arda-foedus-gen14-work/gen16/attestation
python3 tools/pcr_predict.py --help     # predict the new PCR 4/8/9 values; refuses unless the current log replays
# approve writes a <=30-day candidate into a COPY of the policy; installing that copy is a root step like g16-40
```

## Acer steps (run on the Acer; needs Byron's Tailscale SSH check)

```bash
# copy the branch checkout to the Acer first (git clone/fetch of foedus-gen16-attestation)
cd <acer checkout>/gen16/attestation/rollout

# A1 — install the gen16 verifier code, no restart
sudo ./g16-30-acer-verifier.sh --verify-only
sudo ./g16-30-acer-verifier.sh --apply
# rollback: sudo ./g16-30-acer-verifier.sh --rollback

# A2 — GATED: Acer's own config, policy and pinned baseline
#   G16_ACER_BASELINE   = the Acer's current approved-pcr-baseline.json for the Lenovo
#   G16_LENOVO_ADVISORY = /var/lib/arda/attestation/baselines/extended-pcr-advisory.json copied from the Lenovo
sudo G16_ACER_BASELINE=<path> G16_LENOVO_ADVISORY=<path> ./g16-31-acer-verifier-config.sh --verify-only
sudo G16_ACER_BASELINE=<path> G16_LENOVO_ADVISORY=<path> ./g16-31-acer-verifier-config.sh --apply
# then, separately and only in the same window as L4:
#   sudo systemctl daemon-reload && sudo systemctl restart arda-phase4-remote-verifier.service
# rollback: sudo ./g16-31-acer-verifier-config.sh --rollback, then restart the verifier again
```

The signing key stays `arda-lenovo-r13-20261015` (see `SIGNING-KEY.md`).

## Gen16 signing / admission (gated)

* L2 replaces fs-verity measured files (`phase4_attestation_gate.py`, `attestation_service.py`). `g16-20 --apply`
  refuses while fs-verity is enabled unless `G16_ALLOW_MEASURED_REPLACE=1`, and even then the measured set changes.

```bash
sudo ./g16-20-lenovo-measured.sh --verify-only
sudo ./g16-20-lenovo-measured.sh --dry-run
# only as part of the gen16 admission Byron approves (re-measure + signed admission, CF leaf, Rekor entry):
# sudo G16_ALLOW_MEASURED_REPLACE=1 ./g16-20-lenovo-measured.sh --apply
# rollback: sudo ./g16-20-lenovo-measured.sh --rollback
```

* The exact measured-file replacement procedure for fs-verity files (clear verity / replace / re-measure / re-enable)
  and the admission signing are Byron's; nothing in this branch signs, spends a CF leaf or writes Rekor.
* If the Acer's verifier service file is measured there too, A1 is part of the same admission decision.

## Rollback order

Reverse of activation: g16-50 → g16-40 → (Acer) g16-31 + verifier restart → g16-20 → g16-30 → g16-10.
Each rollback uses the stamp saved by that step's `--apply`.
