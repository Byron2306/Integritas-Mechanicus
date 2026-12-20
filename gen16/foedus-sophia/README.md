# gen16/foedus-sophia — Persistent FOEDUS Enrolment & Sophia Enforcement

Builds on `gen15/foedus/` (`sophia_foedus.py`, `foedus_rows.py`) and `gen15/SOPHIA-CGROUP-PLAN.md` to provide persistent, reboot-surviving, auto-refreshing FOEDUS principal 1 (Sophia) enforcement on Lenovo.

## Components
- `runtime/sophia-sentinel.c`: minimal, auditable C sentinel (`--probe` / `--daemon`), installed with `fsverity enable` at `/usr/local/libexec/arda/sophia/sophia-sentinel`, isolated from ring0 (`3260`/`3303`) and system packages.
- `systemd/`:
  - `arda.slice`, `arda-sophia.slice`: dedicated slice hierarchy.
  - `arda-sophia.service`: `User=sophia`, `NoNewPrivileges=yes`, empty `CapabilityBoundingSet=` / `AmbientCapabilities=`, no `Delegate=`, `ExecStartPre=+sophia-admit`, `ExecStopPost=+sophia-retire`.
  - `arda-sophia-foedus-refresh.{service,timer}`: refreshes the signed FOEDUS projection every 30 min (safely inside the <=1 h TTL).
- `foedus_lifecycle.py` + `sophia-admit`, `sophia-refresh`, `sophia-retire`: defense-in-depth safety guards, Ed25519 projection signing with root-only `/etc/arda/foedus/authority.key` (`0400 root:root`, never printed) + pinned `/etc/arda/foedus/authority.pub.pem`, structured JSON receipts under `/var/lib/arda/foedus/`.
- `foedus_grade_reader.py`: strictly additive `foedus_enrolment` section for `valinor_os_grade_live.py` (never alters `hardware_rooted_os_grade` / `software_os_grade`).
- `install-foedus-sophia.sh`: `--dry-run` / `--apply` / `--rollback` / `--status` with full snapshot, log, and automatic rollback on install failure.
- `qualify-sophia-foedus.sh`: live qualification suite (allowed exec, real kernel denials incrementing `foedus_deny_stats`, ring0 isolation, restart re-enrolment, and `--post-reboot` check).

## Commands on Lenovo (0 spend)
```bash
cd /home/byron/arda-gen16-quorum-wt/gen16/foedus-sophia

# 1. Dry-run pre-flight (unprivileged)
bash install-foedus-sophia.sh --dry-run

# 2. Install + enable + start (root, snapshot+log+rollback)
sudo bash install-foedus-sophia.sh --apply

# 3. Run live kernel enforcement qualification
sudo bash qualify-sophia-foedus.sh

# 4. After rebooting into "Valinor TPM log-budget test"
sudo bash qualify-sophia-foedus.sh --post-reboot
```
