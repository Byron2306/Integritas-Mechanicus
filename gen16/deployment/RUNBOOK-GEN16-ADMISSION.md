# RUNBOOK: ARDA FOEDUS Gen16 Full Reboot-Safe Admission & Boot Deployment

**Target:** Generation `16` (prior `15`, live scope `3260`, 137 measured entries with `attestation_service.py` and
`phase4_attestation_gate.py` updated by `g16-20` + `fsverity enable`, epoch-2 enrollment `607934f2…`,
Cloudflare HSS **leaf 11** + 1 Rekor entry).

Every root step below logs with `tee`, snapshots touched files, writes a rollback stamp, and has a `--verify-only`
gate before `--apply`. **Never spend CF leaf 11 or write Rekor until `g16-precheck.py` exits 0 with `FAIL=0 UNK=0`.**

---

## Phase 1 — Enable fs-verity on the 2 Gen16 Measured Files & Stage Gen16 Manifest (Lenovo, ROOT)

*(Assumes `g16-10` and `g16-20 --apply` are already installed on Lenovo.)*

```bash
cd ~/arda-gen16-admission-wt/gen16/admission

# 1a. Enable fs-verity on the 2 updated .py files and verify all 137/137 manifest paths
sudo bash ./g16-21-enable-fsverity.sh --verify-only
sudo bash ./g16-21-enable-fsverity.sh --dry-run
sudo bash ./g16-21-enable-fsverity.sh --apply

# 1b. Build and stage the generation-16 measured manifest (within 300s window, 7-day expiry)
sudo bash ./g16-22-build-and-stage.sh --verify-only
sudo bash ./g16-22-build-and-stage.sh --dry-run
sudo bash ./g16-22-build-and-stage.sh --apply
```

---

## Phase 2 — Seal Request & Context, Install Approval, Unsign Canonical Manifest, Hard Pre-Flight Gate

```bash
cd ~/arda-gen16-admission-wt/gen16/admission

# 2a. Seal gen16 request & approved-context (as byron, read-only except ~/arda-gen16-prep/out)
M=$(python3 -c 'import json; print(json.load(open("/home/byron/arda-gen16-prep/out/g16-staged.json"))["canonical_manifest"])')
python3 ./g16-40-make-request.py --manifest "$M"
python3 ./g16-41-make-context.py \
  --request ~/arda-gen16-prep/out/g16-request.json \
  --permit-public-key ~/arda-gen16-prep/out/gen16-permit-public.pem

# 2b. Install /etc/arda/gen16-admission AND provision /var/lib/arda/gen16-admission + empty review.sqlite3 (ROOT)
#     Pass the exact 4 SHA-256 values printed by step 2a & your epoch-2 enrollment.json:
sudo bash ./g16-50-install-approval.sh --verify-only <PEM_SHA> <REQ_SHA> <CTX_SHA> 607934f23fc0e031bfe4dffff9b4a0c6ad209164e1f16631d7604e9e8c31db84
sudo bash ./g16-50-install-approval.sh --apply       <PEM_SHA> <REQ_SHA> <CTX_SHA> 607934f23fc0e031bfe4dffff9b4a0c6ad209164e1f16631d7604e9e8c31db84

# 2c. Unsign canonical manifest & move signed twin out of /var/lib/arda/projection (ROOT — gen15 lesson c)
sudo /usr/bin/python3 -I -S -B ./g16-51-unsign-canonical-manifest.py
sudo APPLY=1 /usr/bin/python3 -I -S -B ./g16-51-unsign-canonical-manifest.py

# 2d. HARD PRE-FLIGHT GATE — MUST EXIT 0 (FAIL=0 UNK=0) BEFORE ANY CF LEAF 11 / REKOR SPEND
sudo /usr/bin/python3 -I -S -B ./g16-precheck.py --cf-status-json ~/arda-gen16-prep/out/cf-status.json
```

---

## Phase 3 — Witness Rebind & Live Admission X (Spends CF Leaf 11 + 1 Rekor Entry)

1. Rebind `Byron2306/arda-pq-witnesses` (GitHub PR + Byron merge), HF Space `Byron230686/arda-pq-policy-witness`,
   and CF Worker `arda-pq-release-witness` to the sealed gen16 request/context with spend-path enables **OFF**.
2. Confirm `g16-precheck.py` is still `FAIL=0 UNK=0` and CF `next_leaf == 11`.
3. Enable spend-path + GitHub permit and execute live admission `X` → `GEN16_HOST_ACTIVATION_COMMITTED`,
   `active_generation_map[3260] = 16`, CF `next_leaf` advances `11 -> 12`.
4. Immediately reset provider enables back to `false` / `KEEP_CLOSED`.

---

## Phase 4 — K+ PCR 11 Forecast, `gen16-boot-r1` Boot Deployment & Reboot

*(Live admission X extends PCR 11 a second time on the same boot, so `os-grade` will show a PCR 11 mismatch until
K+ + reboot.)*

```bash
cd ~/arda-gen16-admission-wt/gen16

# 4a. Compute exact post-reboot PCR 11 forecast (byron, read-only)
MD16=$(python3 -c 'import json; print(json.load(open("/home/byron/arda-gen16-prep/out/g16-staged.json"))["manifest_digest"])')
MID16=$(python3 -c 'import json; print(json.load(open("/home/byron/arda-gen16-prep/out/g16-staged.json"))["manifest_id"])')
python3 ./admission/g16-04-pcr11-forecast.py --manifest-digest "$MD16"

# 4b. Build gen16-boot-template.json (byron, read-only) and sign via GitHub release authority
python3 ./deployment/make_gen16_boot_template.py \
  --g15-template ~/arda-foedus-gen14-work/gen15/deployment/out/gen15-boot-template.json \
  --manifest-id "$MID16" \
  --manifest-digest "$MD16" \
  --out ~/arda-gen16-prep/out/gen16-boot-template.json

# 4c. Install signed gen16 boot envelope + gen16-boot-r1 + 99z-gen16-boot.conf drop-ins (ROOT)
sudo bash ./deployment/g16-71-install-gen16-boot.sh --verify-only ~/arda-gen16-prep/out/gen16-deployment.signed.json
sudo bash ./deployment/g16-71-install-gen16-boot.sh --dry-run     ~/arda-gen16-prep/out/gen16-deployment.signed.json
sudo bash ./deployment/g16-71-install-gen16-boot.sh --apply       ~/arda-gen16-prep/out/gen16-deployment.signed.json
```

### Reboot Checklist
1. Update the Acer's pinned baseline PCR 11 + Lenovo's `approved-pcr-baseline.json` to `next_boot_fresh_pcr11` from step 4a.
2. **Reboot normally** and select GRUB entry **`Valinor TPM log-budget test`** manually (first menu, ~15s).
   **NEVER use `grub-reboot`** — it modifies GRUB environment and shifts PCR 8!
3. After boot (~3 min):
   - `cat /run/arda/ring0-restore.json` → `generation: 16`, `ok: true`, `enforcement_mode: "scoped_strict"`
   - `sudo systemctl status arda-ring0.service arda-ring0-verify.service` → both active/exited cleanly
   - `sudo ~/arda-gen16-admission-wt/gen16/attestation/rollout/g16-50-lenovo-verifier-session.sh --post-check`
   - `sudo arda-grade` → full PASS (`ok: true`, `failures: []`, `pcr_selection: "sha256:0,1,4,7,8,9,11"`, `LAWFUL_FULL`)
