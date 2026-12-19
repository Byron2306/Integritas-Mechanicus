# gen16/admission — ARDA FOEDUS gen16 measured-file admission tooling

Ported from `gen15/admission/` for **generation 16** (prior **15**, live ring0 scope `3260`, 137 measured entries
with `attestation_service.py` and `phase4_attestation_gate.py` updated by `g16-20` + `fsverity enable`,
epoch-2 enrollment `607934f2…`, Cloudflare HSS **leaf 11**).

## Gen15 Lessons Baked Into Pre-Flight (`g16-precheck.py`)

Every one of the failure modes that wasted CF leaves 8 & 9 in gen15 attempts 1–2 is now a hard pre-flight gate
that MUST pass (exit 0, `FAIL=0 UNK=0`) **before** any CF leaf 11 or Rekor spend:
- **(a)** `/var/lib/arda/gen16-admission` exists (`0700 root:root`) — provisioned by `g16-50-install-approval.sh`.
- **(b)** `/var/lib/arda/gen16-admission/review.sqlite3` exists, fresh/empty (`0600 root:root`) — provisioned by `g16-50-install-approval.sh`.
- **(c)** Exactly ONE `*.json` in `/var/lib/arda/projection/` carries `manifest_id`, and `canonical(file) == canonical(request.manifest)` — enforced by `g16-51-unsign-canonical-manifest.py`.
- **(d)** All **137/137** manifest paths exist on disk with matching SHA-256 **and** live `FS_IOC_MEASURE_VERITY` digest — enforced by `g16-21-enable-fsverity.sh` and `g16-precheck.py`.
- **(e)** Optional `--cf-status-json` gate confirming CF HSS `next_leaf == 11` before spend.

## Root Script Guarantees
Every root script logs all output via `tee` to `~/gen16-admission-<stamp>/`, snapshots every touched file with a
`MANIFEST`, writes a rollback stamp, and supports `--verify-only` / `--dry-run` / `--apply`.

Full operator runbook: `../deployment/RUNBOOK-GEN16-ADMISSION.md`.
