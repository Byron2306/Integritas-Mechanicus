#!/usr/bin/env python3
"""ARDA AETERNITAS Requalification R1 — Sustained Operational Qualification Verifier.

Pure Python 3 standard-library verifier (0 external dependencies, 0 network spend, 0 sudo).
Designed to sit alongside the legacy verify_soak.py without modifying or truncating the
original append-only SHA-256 hash-chained soak ledger.

Enforces all 11 AETERNITAS Requalification R1 acceptance criteria:
  1. Preserves & verifies the complete original ledger and its SHA-256 hash chain from genesis.
  2. Authenticates/pins the deployment boundary timestamp (AETERNITAS / Gen18 rollout boundary).
  3. Records and reports every historical failure and recovery transition across the full ledger.
  4. Establishes an explicit post-remediation qualification epoch boundary.
  5. Requires min_soak_hours (default 72.0h) consecutive eligible observations within the epoch.
  6. Enforces sampling coverage (min_observations) and maximum permissible gap (max_gap_seconds).
  7. Pins generation, manifest_id, quorum_policy_sha256, quorum_mode, and enforcement_mode
     across every observation in the epoch (both explicit pins and intra-epoch invariance).
  8. Requires green hardware-rooted grades (grade.ok, hardware_rooted_os_grade, hw/sw checks,
     zero failures, green quorum, zero rejects) throughout the entire accepted epoch.
  9. Rejects any post-epoch unexplained degradation unconditionally (zero post-epoch drift).
 10. Preserves multi-boot continuity, systemd service stability, and BPF map capacity checks
     with explicit UNKNOWN/FAIL reporting when evidence is missing (never silently passes).
 11. Requires explicit policy acceptance (policy_accepted=true + accepted_by + accepted_at)
     before returning rollout_eligible=true.

Exit codes:
  0  rollout_eligible == True (all required checks pass and policy explicitly accepted)
  1  rollout_eligible == False (one or more required checks failed, UNKNOWN, or policy unaccepted)
  2  Usage / I/O error
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

REPORT_SCHEMA = "arda.qualification.soak_verification_r1.v1"
LEDGER_SCHEMA = "arda.qualification.soak_record.v1"
DEFAULT_TRANSPARENCY_DIR = "/var/lib/arda/transparency"
DEFAULT_LIVE_LEDGER = "/var/lib/arda/qualification/soak-history.jsonl"
DEFAULT_MIN_SOAK_HOURS = 72.0
DEFAULT_MAX_GAP_SECONDS = 1800
DEFAULT_MIN_FREE_ROWS = 64
DEFAULT_BPF_MAX_ENTRIES = 256

CORE_SERVICES: Dict[str, Tuple[str, ...]] = {
    "arda-ring0.service": ("running",),
    "arda-foedus-protected-inodes.service": ("exited",),
    "arda-sophia.service": ("running",),
    "arda-sophia-retire.service": ("exited",),
    "arda-acer-reciprocal-verifier.service": ("running",),
    "arda-gen10-guardian.service": ("running",),
    "arda-gen10-recovery-watchdog.service": ("running",),
    "arda-ring0-verify.service": ("exited",),
}

CORE_TIMERS: Tuple[str, ...] = (
    "arda-soak-recorder.timer",
    "arda-quorum-routine.timer",
)


def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def iso_utc(d: dt.datetime) -> str:
    return d.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(s: str) -> dt.datetime:
    s = s.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    d = dt.datetime.fromisoformat(s)
    return d if d.tzinfo else d.replace(tzinfo=dt.timezone.utc)


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def extract_enforcement_mode(rec: Dict[str, Any]) -> Optional[str]:
    q = rec.get("quorum") or {}
    g = rec.get("grade") or {}
    e = rec.get("enforcement") or {}
    for val in (
        q.get("enforcement_mode"),
        e.get("mode") if isinstance(e, dict) else None,
        g.get("enforcement_mode"),
        rec.get("enforcement_mode"),
    ):
        if val is not None:
            return str(val)
    return None


def extract_config_tuple(rec: Dict[str, Any]) -> Dict[str, Any]:
    g = rec.get("grade") or {}
    q = rec.get("quorum") or {}
    return {
        "active_generation": g.get("active_generation"),
        "active_manifest_id": g.get("active_manifest_id"),
        "quorum_policy_sha256": q.get("policy_sha256"),
        "quorum_mode": q.get("mode"),
        "enforcement_mode": extract_enforcement_mode(rec),
    }


def is_record_hardware_green(rec: Dict[str, Any]) -> Tuple[bool, List[str]]:
    errs: List[str] = []
    if rec.get("green") is not True:
        errs.append("record_green_false")
    g = rec.get("grade") or {}
    if g.get("ok") is not True:
        errs.append("grade_ok_false")
    if g.get("hardware_rooted_os_grade") is not True:
        errs.append("hardware_rooted_os_grade_false")
    failures = g.get("failures") or []
    if len(failures) > 0:
        errs.append(f"grade_failures:{len(failures)}")
    hw = g.get("hardware_checks") or {}
    if not isinstance(hw, dict) or int(hw.get("total", 0)) <= 0 or hw.get("passed") != hw.get("total"):
        errs.append(f"hardware_checks_incomplete:{hw.get('passed')}/{hw.get('total')}")
    sw = g.get("software_checks") or {}
    if not isinstance(sw, dict) or int(sw.get("total", 0)) <= 0 or sw.get("passed") != sw.get("total"):
        errs.append(f"software_checks_incomplete:{sw.get('passed')}/{sw.get('total')}")
    q = rec.get("quorum") or {}
    if q.get("outcome") != "green":
        errs.append(f"quorum_outcome:{q.get('outcome')}")
    rejects = q.get("rejects") or []
    if len(rejects) > 0:
        errs.append(f"quorum_rejects:{len(rejects)}")
    return (len(errs) == 0), errs


def diff_records(a: Dict[str, Any], b: Dict[str, Any]) -> List[str]:
    changed: List[str] = []
    if a.get("green") != b.get("green"):
        changed.append("green")
    qa, qb = a.get("quorum") or {}, b.get("quorum") or {}
    ga, gb = a.get("grade") or {}, b.get("grade") or {}
    if qa.get("outcome") != qb.get("outcome"):
        changed.append("quorum_outcome")
    if ga.get("active_manifest_id") != gb.get("active_manifest_id"):
        changed.append("active_manifest_id")
    if ga.get("failures") != gb.get("failures"):
        changed.append("failures")
    if ga.get("active_generation") != gb.get("active_generation"):
        changed.append("active_generation")
    if qa.get("mode") != qb.get("mode"):
        changed.append("quorum_mode")
    if qa.get("policy_sha256") != qb.get("policy_sha256"):
        changed.append("quorum_policy_sha256")
    if extract_enforcement_mode(a) != extract_enforcement_mode(b):
        changed.append("enforcement_mode")
    return changed


def verify_ledger_r1(
    ledger_path: Path,
    *,
    deployment_boundary: Optional[str] = None,
    epoch_start: Optional[str] = None,
    min_soak_hours: float = DEFAULT_MIN_SOAK_HOURS,
    max_gap_seconds: int = DEFAULT_MAX_GAP_SECONDS,
    min_observations: Optional[int] = None,
    pinned_generation: Optional[int] = None,
    pinned_manifest_id: Optional[str] = None,
    pinned_quorum_policy_sha256: Optional[str] = None,
    pinned_quorum_mode: Optional[str] = None,
    pinned_enforcement_mode: Optional[str] = None,
) -> Dict[str, Any]:
    """Verify full ledger hash chain from genesis and apply R1 epoch qualification rules."""
    ledger_path = Path(ledger_path)
    chain_reasons: List[str] = []
    epoch_reasons: List[str] = []

    try:
        raw_lines = ledger_path.read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return {
            "status": "missing",
            "chain_ok": False,
            "epoch_ok": False,
            "path": str(ledger_path),
            "records": 0,
            "chain_reasons": ["ledger_missing"],
            "epoch_reasons": ["ledger_missing"],
        }
    except PermissionError:
        return {
            "status": "permission_denied_no_sudo",
            "chain_ok": False,
            "epoch_ok": False,
            "path": str(ledger_path),
            "records": 0,
            "chain_reasons": ["permission_denied_no_sudo"],
            "epoch_reasons": ["permission_denied_no_sudo"],
        }
    except OSError as e:
        return {
            "status": "io_error",
            "chain_ok": False,
            "epoch_ok": False,
            "path": str(ledger_path),
            "records": 0,
            "chain_reasons": [f"io_error:{e}"],
            "epoch_reasons": [f"io_error:{e}"],
        }

    recs: List[Dict[str, Any]] = []
    corrupt_lines = 0
    for line in raw_lines:
        s = line.strip()
        if not s:
            continue
        try:
            obj = json.loads(s)
            if not isinstance(obj, dict):
                corrupt_lines += 1
            else:
                recs.append(obj)
        except ValueError:
            corrupt_lines += 1

    if corrupt_lines > 0:
        chain_reasons.append(f"corrupt_lines:{corrupt_lines}")
    if not recs:
        chain_reasons.append("empty_ledger")
        return {
            "status": "empty",
            "chain_ok": False,
            "epoch_ok": False,
            "path": str(ledger_path),
            "records": 0,
            "corrupt_lines": corrupt_lines,
            "chain_reasons": chain_reasons,
            "epoch_reasons": ["empty_ledger"],
        }

    # Criterion 1 & 3: Verify complete hash chain from genesis & record ALL historical transitions
    schema_ok = True
    seq_ok = True
    hash_chain_ok = True
    timestamps_monotonic = True
    parsed_times: List[Optional[dt.datetime]] = []
    historical_transitions: List[Dict[str, Any]] = []
    all_boots: List[str] = []

    for i, r in enumerate(recs):
        if r.get("schema") != LEDGER_SCHEMA:
            schema_ok = False
        if r.get("seq") != i:
            seq_ok = False
        expect_prev = sha256_hex(canonical(recs[i - 1])) if i > 0 else None
        if r.get("prev_record_sha256") != expect_prev:
            hash_chain_ok = False
        t: Optional[dt.datetime] = None
        try:
            t = parse_iso(r["recorded_at"])
        except Exception:
            timestamps_monotonic = False
        if t is not None and parsed_times and parsed_times[-1] is not None and t < parsed_times[-1]:
            timestamps_monotonic = False
        parsed_times.append(t)

        bid = r.get("boot_id")
        if bid and bid not in all_boots:
            all_boots.append(bid)

        if i > 0:
            changed = diff_records(recs[i - 1], r)
            if changed:
                historical_transitions.append({
                    "seq": r.get("seq"),
                    "at": r.get("recorded_at"),
                    "changed": changed,
                    "green_after": r.get("green"),
                    "quorum_outcome_after": (r.get("quorum") or {}).get("outcome"),
                })

    if not schema_ok:
        chain_reasons.append("invalid_record_schema")
    if not seq_ok:
        chain_reasons.append("non_contiguous_seq")
    if not hash_chain_ok:
        chain_reasons.append("broken_hash_chain")
    if not timestamps_monotonic:
        chain_reasons.append("timestamp_rollback")

    chain_ok = len(chain_reasons) == 0

    # Criterion 2 & 4: Deployment boundary & explicit qualification epoch
    dep_dt: Optional[dt.datetime] = None
    if deployment_boundary:
        try:
            dep_dt = parse_iso(deployment_boundary)
        except Exception:
            epoch_reasons.append("invalid_deployment_boundary")

    epoch_dt: Optional[dt.datetime] = None
    if epoch_start:
        try:
            epoch_dt = parse_iso(epoch_start)
        except Exception:
            epoch_reasons.append("invalid_epoch_start")
    elif dep_dt is not None:
        epoch_dt = dep_dt
    elif parsed_times[0] is not None:
        epoch_dt = parsed_times[0]

    if dep_dt is not None and epoch_dt is not None and epoch_dt < dep_dt:
        epoch_reasons.append("epoch_start_before_deployment_boundary")

    epoch_recs: List[Tuple[int, Dict[str, Any], dt.datetime]] = []
    pre_epoch_count = 0
    for i, (r, t) in enumerate(zip(recs, parsed_times)):
        if t is None:
            continue
        if epoch_dt is None or t >= epoch_dt:
            epoch_recs.append((i, r, t))
        else:
            pre_epoch_count += 1

    # Criterion 5, 6, 7, 8, 9: Evaluate epoch records strictly
    epoch_drift_transitions: List[Dict[str, Any]] = []
    epoch_non_green: List[Dict[str, Any]] = []
    pin_violations: List[Dict[str, Any]] = []
    max_observed_gap_s: Optional[int] = None
    gap_violations: List[Dict[str, Any]] = []
    epoch_boots: List[str] = []
    epoch_rounds = set()
    observed_configs: Dict[str, List[Any]] = {
        "active_generation": [],
        "active_manifest_id": [],
        "quorum_policy_sha256": [],
        "quorum_mode": [],
        "enforcement_mode": [],
    }

    explicit_pins = {
        "active_generation": pinned_generation,
        "active_manifest_id": pinned_manifest_id,
        "quorum_policy_sha256": pinned_quorum_policy_sha256,
        "quorum_mode": pinned_quorum_mode,
        "enforcement_mode": pinned_enforcement_mode,
    }

    if not epoch_recs:
        epoch_reasons.append("no_epoch_observations")
    else:
        for idx, (_, r, t) in enumerate(epoch_recs):
            bid = r.get("boot_id")
            if bid and bid not in epoch_boots:
                epoch_boots.append(bid)
            rid = (r.get("quorum") or {}).get("round_id")
            if bid and rid:
                epoch_rounds.add((bid, rid))

            # Criterion 8: Hardware-rooted green check on EVERY epoch observation
            ok_hw, hw_errs = is_record_hardware_green(r)
            if not ok_hw:
                epoch_non_green.append({
                    "seq": r.get("seq"),
                    "at": r.get("recorded_at"),
                    "errors": hw_errs,
                })

            # Criterion 7: Explicit pins + intra-epoch invariance
            cfg = extract_config_tuple(r)
            for prop, val in cfg.items():
                if val not in observed_configs[prop]:
                    observed_configs[prop].append(val)
                pinned_val = explicit_pins[prop]
                if pinned_val is not None and val != pinned_val:
                    pin_violations.append({
                        "seq": r.get("seq"),
                        "at": r.get("recorded_at"),
                        "property": prop,
                        "expected": pinned_val,
                        "observed": val,
                    })

            if idx > 0:
                prev_r, prev_t = epoch_recs[idx - 1][1], epoch_recs[idx - 1][2]
                # Criterion 6: Max gap check
                gap_s = int((t - prev_t).total_seconds())
                if max_observed_gap_s is None or gap_s > max_observed_gap_s:
                    max_observed_gap_s = gap_s
                if max_gap_seconds > 0 and gap_s > max_gap_seconds:
                    gap_violations.append({
                        "from_seq": prev_r.get("seq"),
                        "to_seq": r.get("seq"),
                        "from_at": prev_r.get("recorded_at"),
                        "to_at": r.get("recorded_at"),
                        "gap_seconds": gap_s,
                        "max_gap_seconds": max_gap_seconds,
                    })
                # Criterion 9: Post-epoch drift check (unconditional)
                changed = diff_records(prev_r, r)
                if changed:
                    epoch_drift_transitions.append({
                        "seq": r.get("seq"),
                        "at": r.get("recorded_at"),
                        "changed": changed,
                    })

    # Compute epoch duration & required observation floor
    epoch_first_ts = epoch_recs[0][2] if epoch_recs else None
    epoch_last_ts = epoch_recs[-1][2] if epoch_recs else None
    epoch_duration_s = int((epoch_last_ts - epoch_first_ts).total_seconds()) if (epoch_first_ts and epoch_last_ts) else 0
    epoch_duration_h = round(epoch_duration_s / 3600.0, 3)

    if min_observations is not None and min_observations > 0:
        required_obs = int(min_observations)
    elif min_soak_hours > 0 and max_gap_seconds > 0:
        required_obs = max(2, int((min_soak_hours * 3600.0) // max_gap_seconds))
    else:
        required_obs = 2

    if epoch_duration_h < min_soak_hours:
        epoch_reasons.append(f"insufficient_epoch_duration:{epoch_duration_h}h<{min_soak_hours}h")
    if len(epoch_recs) < required_obs:
        epoch_reasons.append(f"insufficient_observations:{len(epoch_recs)}<{required_obs}")
    if gap_violations:
        epoch_reasons.append(f"max_gap_exceeded:{max_observed_gap_s}s>{max_gap_seconds}s")
    if epoch_non_green:
        epoch_reasons.append(f"epoch_non_green_records:{len(epoch_non_green)}")
    if epoch_drift_transitions:
        epoch_reasons.append(f"epoch_drift:{len(epoch_drift_transitions)}")
    for prop, vals in observed_configs.items():
        if len(vals) > 1:
            epoch_reasons.append(f"unpinned_config_drift:{prop}")
    if pin_violations:
        epoch_reasons.append(f"pinned_config_violations:{len(pin_violations)}")

    epoch_ok = chain_ok and len(epoch_reasons) == 0

    first_all = next((t for t in parsed_times if t is not None), None)
    last_all = next((t for t in reversed(parsed_times) if t is not None), None)

    return {
        "status": "ok" if epoch_ok else "fail",
        "chain_ok": chain_ok,
        "epoch_ok": epoch_ok,
        "path": str(ledger_path),
        "total_records": len(recs),
        "pre_epoch_records": pre_epoch_count,
        "epoch_records": len(epoch_recs),
        "corrupt_lines": corrupt_lines,
        "schema_ok": schema_ok,
        "seq_ok": seq_ok,
        "hash_chain_ok": hash_chain_ok,
        "timestamps_monotonic": timestamps_monotonic,
        "ledger_first_recorded_at": iso_utc(first_all) if first_all else None,
        "ledger_last_recorded_at": iso_utc(last_all) if last_all else None,
        "tail_record_sha256": sha256_hex(canonical(recs[-1])),
        "deployment_boundary_utc": iso_utc(dep_dt) if dep_dt else None,
        "epoch_start_utc": iso_utc(epoch_dt) if epoch_dt else None,
        "epoch_first_recorded_at": iso_utc(epoch_first_ts) if epoch_first_ts else None,
        "epoch_last_recorded_at": iso_utc(epoch_last_ts) if epoch_last_ts else None,
        "epoch_duration_seconds": epoch_duration_s,
        "epoch_observed_hours": epoch_duration_h,
        "min_soak_hours": min_soak_hours,
        "min_soak_target_met": epoch_duration_h >= min_soak_hours,
        "max_gap_seconds": max_gap_seconds,
        "max_observed_gap_seconds": max_observed_gap_s,
        "required_min_observations": required_obs,
        "gap_violations_count": len(gap_violations),
        "gap_violations_sample": gap_violations[:10],
        "historical_drift_count": len(historical_transitions),
        "historical_transitions": historical_transitions,
        "epoch_drift_count": len(epoch_drift_transitions),
        "epoch_drift_transitions": epoch_drift_transitions[:20],
        "epoch_non_green_count": len(epoch_non_green),
        "epoch_non_green_sample": epoch_non_green[:10],
        "observed_epoch_config": {k: (v[0] if len(v) == 1 else v) for k, v in observed_configs.items()},
        "explicit_pins": explicit_pins,
        "pin_violations_count": len(pin_violations),
        "pin_violations_sample": pin_violations[:10],
        "all_boot_ids": all_boots,
        "epoch_boot_ids": epoch_boots,
        "epoch_rounds": len(epoch_rounds),
        "chain_reasons": chain_reasons,
        "epoch_reasons": epoch_reasons,
    }


def verify_multi_boot_dir(transparency_dir: Path, min_rekor_boots: int = 3) -> Dict[str, Any]:
    if not transparency_dir.exists():
        return {"status": "UNKNOWN", "ok": False, "reasons": ["transparency_dir_missing"]}
    files = sorted(transparency_dir.glob("boot-*.json"))
    if not files:
        return {"status": "UNKNOWN", "ok": False, "reasons": ["no_transparency_receipts"]}
    reasons: List[str] = []
    rekor_indices: List[int] = []
    manifests = set()
    digests = set()
    pcr11s = set()
    boot_ids: List[str] = []
    for p in files:
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
        except Exception as e:
            reasons.append(f"receipt_parse_error:{p.name}:{e}")
            continue
        comm = d.get("commitment") or {}
        rec = d.get("receipt") or {}
        declared_hash = d.get("commitment_sha256")
        bid = comm.get("boot_id")
        if bid:
            boot_ids.append(bid)
        if declared_hash and sha256_hex(canonical(comm)) != declared_hash:
            reasons.append(f"commitment_sha256_mismatch:{bid}")
        idx = rec.get("log_index")
        if isinstance(idx, int):
            rekor_indices.append(idx)
        if comm.get("manifest_id"):
            manifests.add(comm["manifest_id"])
        if comm.get("manifest_digest"):
            digests.add(comm["manifest_digest"])
        if comm.get("pcr11"):
            pcr11s.add(comm["pcr11"])
    if len(rekor_indices) < min_rekor_boots:
        reasons.append(f"insufficient_rekor_boots:{len(rekor_indices)}<{min_rekor_boots}")
    if len(manifests) > 1:
        reasons.append("inconsistent_manifest_id_across_boots")
    if len(digests) > 1:
        reasons.append("inconsistent_manifest_digest_across_boots")
    if len(pcr11s) > 1:
        reasons.append("inconsistent_pcr11_across_boots")
    ok = len(reasons) == 0
    return {
        "status": "PASS" if ok else "FAIL",
        "ok": ok,
        "rekor_anchored_boots": len(rekor_indices),
        "rekor_log_indices": sorted(rekor_indices),
        "boot_ids": boot_ids,
        "pinned_manifest_id": next(iter(manifests), None),
        "pinned_manifest_digest": next(iter(digests), None),
        "pinned_pcr11": next(iter(pcr11s), None),
        "reasons": reasons,
    }


def verify_live_services() -> Dict[str, Any]:
    units: Dict[str, Dict[str, Any]] = {}
    reasons: List[str] = []
    for svc, allowed_sub in CORE_SERVICES.items():
        try:
            p = subprocess.run(
                ["systemctl", "show", svc, "--property=ActiveState,SubState,NRestarts"],
                capture_output=True, text=True, timeout=15,
            )
            if p.returncode != 0:
                reasons.append(f"systemctl_error:{svc}")
                continue
            kv = dict(line.split("=", 1) for line in p.stdout.splitlines() if "=" in line)
            active = kv.get("ActiveState", "")
            sub = kv.get("SubState", "")
            n_res = int(kv.get("NRestarts", "0"))
            units[svc] = {"active_state": active, "sub_state": sub, "n_restarts": n_res}
            if active != "active" or sub not in allowed_sub:
                reasons.append(f"service_not_healthy:{svc}:{active}/{sub}")
            if n_res != 0:
                reasons.append(f"service_restarted:{svc}:NRestarts={n_res}")
        except Exception as e:
            reasons.append(f"systemctl_exception:{svc}:{e}")
    for tmr in CORE_TIMERS:
        try:
            p = subprocess.run(
                ["systemctl", "show", tmr, "--property=ActiveState,SubState"],
                capture_output=True, text=True, timeout=15,
            )
            kv = dict(line.split("=", 1) for line in p.stdout.splitlines() if "=" in line)
            active = kv.get("ActiveState", "")
            sub = kv.get("SubState", "")
            units[tmr] = {"active_state": active, "sub_state": sub}
            if active != "active" or sub not in ("waiting", "running"):
                reasons.append(f"timer_not_healthy:{tmr}:{active}/{sub}")
        except Exception as e:
            reasons.append(f"systemctl_exception:{tmr}:{e}")
    ok = len(reasons) == 0 and len(units) == len(CORE_SERVICES) + len(CORE_TIMERS)
    return {
        "status": "PASS" if ok else "FAIL",
        "ok": ok,
        "checked_units": len(units),
        "units": units,
        "reasons": reasons,
    }


def verify_bpf_capacity(map_snapshot_path: Optional[Path], min_free_rows: int = DEFAULT_MIN_FREE_ROWS) -> Dict[str, Any]:
    if not map_snapshot_path:
        return {
            "status": "UNKNOWN",
            "ok": False,
            "reasons": ["bpf_map_snapshot_not_provided"],
        }
    try:
        data = json.loads(Path(map_snapshot_path).read_text(encoding="utf-8"))
    except Exception as e:
        return {
            "status": "FAIL",
            "ok": False,
            "path": str(map_snapshot_path),
            "reasons": [f"bpf_snapshot_read_error:{e}"],
        }

    # Support either reconcile-receipt.json OR bpftool -j map dump list
    if isinstance(data, dict) and "free_rows" in data and "max_entries" in data:
        max_entries = int(data["max_entries"])
        resident = int(data.get("resident_after", max_entries - int(data["free_rows"])))
        free_rows = int(data["free_rows"])
        source = "reconcile_receipt"
    elif isinstance(data, list):
        max_entries = DEFAULT_BPF_MAX_ENTRIES
        resident = len(data)
        free_rows = max_entries - resident
        source = "bpftool_dump"
    else:
        return {
            "status": "FAIL",
            "ok": False,
            "path": str(map_snapshot_path),
            "reasons": ["unrecognized_bpf_snapshot_format"],
        }

    reasons: List[str] = []
    if free_rows < min_free_rows:
        reasons.append(f"insufficient_bpf_free_rows:{free_rows}<{min_free_rows}")
    ok = len(reasons) == 0
    return {
        "status": "PASS" if ok else "FAIL",
        "ok": ok,
        "source": source,
        "path": str(map_snapshot_path),
        "max_entries": max_entries,
        "resident": resident,
        "free_rows": free_rows,
        "min_free_rows": min_free_rows,
        "reasons": reasons,
    }


def evaluate_r1(
    *,
    ledger_path: Path,
    deployment_boundary: Optional[str] = None,
    epoch_start: Optional[str] = None,
    min_soak_hours: float = DEFAULT_MIN_SOAK_HOURS,
    max_gap_seconds: int = DEFAULT_MAX_GAP_SECONDS,
    min_observations: Optional[int] = None,
    pinned_generation: Optional[int] = None,
    pinned_manifest_id: Optional[str] = None,
    pinned_quorum_policy_sha256: Optional[str] = None,
    pinned_quorum_mode: Optional[str] = None,
    pinned_enforcement_mode: Optional[str] = None,
    policy_accepted: bool = False,
    policy_accepted_by: Optional[str] = None,
    policy_accepted_at: Optional[str] = None,
    multi_boot: Optional[Dict[str, Any]] = None,
    services: Optional[Dict[str, Any]] = None,
    bpf_capacity: Optional[Dict[str, Any]] = None,
    require_runtime_checks: bool = True,
) -> Dict[str, Any]:
    ledger_res = verify_ledger_r1(
        ledger_path,
        deployment_boundary=deployment_boundary,
        epoch_start=epoch_start,
        min_soak_hours=min_soak_hours,
        max_gap_seconds=max_gap_seconds,
        min_observations=min_observations,
        pinned_generation=pinned_generation,
        pinned_manifest_id=pinned_manifest_id,
        pinned_quorum_policy_sha256=pinned_quorum_policy_sha256,
        pinned_quorum_mode=pinned_quorum_mode,
        pinned_enforcement_mode=pinned_enforcement_mode,
    )

    mb = multi_boot if multi_boot is not None else {"status": "UNKNOWN", "ok": False, "reasons": ["multi_boot_not_provided"]}
    sv = services if services is not None else {"status": "UNKNOWN", "ok": False, "reasons": ["services_not_provided"]}
    bp = bpf_capacity if bpf_capacity is not None else {"status": "UNKNOWN", "ok": False, "reasons": ["bpf_capacity_not_provided"]}

    policy_reasons: List[str] = []
    if not policy_accepted:
        policy_reasons.append("policy_not_explicitly_accepted")
    if not policy_accepted_by:
        policy_reasons.append("policy_accepted_by_missing")
    if not policy_accepted_at:
        policy_reasons.append("policy_accepted_at_missing")
    else:
        try:
            parse_iso(policy_accepted_at)
        except Exception:
            policy_reasons.append("policy_accepted_at_invalid")
    policy_ok = len(policy_reasons) == 0

    blocking_reasons: List[str] = []
    blocking_reasons.extend(ledger_res.get("chain_reasons", []))
    blocking_reasons.extend(ledger_res.get("epoch_reasons", []))
    if require_runtime_checks:
        if not mb.get("ok"):
            blocking_reasons.append(f"multi_boot:{mb.get('status')}")
        if not sv.get("ok"):
            blocking_reasons.append(f"services:{sv.get('status')}")
        if not bp.get("ok"):
            blocking_reasons.append(f"bpf_capacity:{bp.get('status')}")
    blocking_reasons.extend(policy_reasons)

    epoch_technical_ok = bool(ledger_res.get("chain_ok") and ledger_res.get("epoch_ok"))
    runtime_ok = bool(mb.get("ok") and sv.get("ok") and bp.get("ok"))
    rollout_eligible = bool(epoch_technical_ok and (runtime_ok if require_runtime_checks else True) and policy_ok)

    return {
        "schema": REPORT_SCHEMA,
        "evaluated_at_utc": iso_utc(utcnow()),
        "rollout_eligible": rollout_eligible,
        "epoch_technical_ok": epoch_technical_ok,
        "runtime_checks_ok": runtime_ok,
        "require_runtime_checks": require_runtime_checks,
        "policy_acceptance": {
            "ok": policy_ok,
            "policy_accepted": bool(policy_accepted),
            "policy_accepted_by": policy_accepted_by,
            "policy_accepted_at": policy_accepted_at,
            "reasons": policy_reasons,
        },
        "ledger": ledger_res,
        "multi_boot": mb,
        "services": sv,
        "bpf_capacity": bp,
        "blocking_reasons": blocking_reasons,
    }


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="ARDA AETERNITAS Requalification R1 Verifier")
    ap.add_argument("--ledger", default=DEFAULT_LIVE_LEDGER, help="Path to soak-history.jsonl")
    ap.add_argument("--policy-json", help="Optional JSON file defining R1 epoch, pins, and policy acceptance")
    ap.add_argument("--live", action="store_true", help="Inspect live systemd services & /var/lib/arda/transparency")
    ap.add_argument("--transparency-dir", default=DEFAULT_TRANSPARENCY_DIR)
    ap.add_argument("--map-snapshot", help="Path to bpftool JSON dump or reconcile-receipt.json for BPF capacity")
    ap.add_argument("--min-free-rows", type=int, default=DEFAULT_MIN_FREE_ROWS)
    ap.add_argument("--deployment-boundary", help="ISO-8601 deployment boundary timestamp")
    ap.add_argument("--epoch-start", help="ISO-8601 post-remediation qualification epoch start timestamp")
    ap.add_argument("--min-soak-hours", type=float, default=DEFAULT_MIN_SOAK_HOURS)
    ap.add_argument("--max-gap-seconds", type=int, default=DEFAULT_MAX_GAP_SECONDS)
    ap.add_argument("--min-observations", type=int, default=None)
    ap.add_argument("--pin-generation", type=int, default=None)
    ap.add_argument("--pin-manifest-id", default=None)
    ap.add_argument("--pin-quorum-policy-sha256", default=None)
    ap.add_argument("--pin-quorum-mode", default=None)
    ap.add_argument("--pin-enforcement-mode", default=None)
    ap.add_argument("--policy-accepted", action="store_true")
    ap.add_argument("--policy-accepted-by", default=None)
    ap.add_argument("--policy-accepted-at", default=None)
    ap.add_argument("--ledger-only", action="store_true", help="Do not require multi-boot/services/BPF runtime checks for rollout_eligible")
    ap.add_argument("--out-json", help="Write JSON report to path")
    args = ap.parse_args(argv)

    pol: Dict[str, Any] = {}
    if args.policy_json:
        try:
            pol = json.loads(Path(args.policy_json).read_text(encoding="utf-8"))
        except Exception as e:
            print(f"ERROR: failed to read --policy-json: {e}", file=sys.stderr)
            return 2

    mb = verify_multi_boot_dir(Path(args.transparency_dir)) if args.live else None
    sv = verify_live_services() if args.live else None
    bp = verify_bpf_capacity(Path(args.map_snapshot), args.min_free_rows) if args.map_snapshot else None

    report = evaluate_r1(
        ledger_path=Path(args.ledger),
        deployment_boundary=args.deployment_boundary or pol.get("deployment_boundary"),
        epoch_start=args.epoch_start or pol.get("epoch_start"),
        min_soak_hours=pol.get("min_soak_hours", args.min_soak_hours),
        max_gap_seconds=pol.get("max_gap_seconds", args.max_gap_seconds),
        min_observations=args.min_observations if args.min_observations is not None else pol.get("min_observations"),
        pinned_generation=args.pin_generation if args.pin_generation is not None else pol.get("pinned_generation"),
        pinned_manifest_id=args.pin_manifest_id or pol.get("pinned_manifest_id"),
        pinned_quorum_policy_sha256=args.pin_quorum_policy_sha256 or pol.get("pinned_quorum_policy_sha256"),
        pinned_quorum_mode=args.pin_quorum_mode or pol.get("pinned_quorum_mode"),
        pinned_enforcement_mode=args.pin_enforcement_mode or pol.get("pinned_enforcement_mode"),
        policy_accepted=bool(args.policy_accepted or pol.get("policy_accepted", False)),
        policy_accepted_by=args.policy_accepted_by or pol.get("policy_accepted_by"),
        policy_accepted_at=args.policy_accepted_at or pol.get("policy_accepted_at"),
        multi_boot=mb,
        services=sv,
        bpf_capacity=bp,
        require_runtime_checks=not args.ledger_only,
    )

    out_str = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.out_json:
        Path(args.out_json).write_text(out_str, encoding="utf-8")
    sys.stdout.write(out_str)
    return 0 if report["rollout_eligible"] else 1


if __name__ == "__main__":
    sys.exit(main())
