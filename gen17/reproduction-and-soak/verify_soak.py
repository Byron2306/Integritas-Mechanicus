#!/usr/bin/env python3
"""ARDA Gen17 Qualification #5: Sustained Operational Qualification & Soak Verifier.

Pure Python standard-library verifier (0 external dependencies, 0 network spend, 0 sudo).

Verifies:
  1. Multi-boot cold persistence & continuity:
     - Distinct cold boots (at least 3 Rekor-anchored boots + observed cold boots)
     - Rekor commitment SHA-256 integrity (recomputed from canonical commitment JSON)
     - Monotonic Rekor log indices and anchor timestamps
     - Consistent pinned manifest_id, manifest_digest, and PCR11 across boots
  2. Live/recorded systemd service stability:
     - Core ARDA services active (running or exited as expected) with NRestarts == 0
     - Soak & routine quorum timers enabled and active/waiting
  3. Append-only SHA-256 hash-chained soak ledger (arda.qualification.soak_record.v1):
     - Compatible with /usr/local/libexec/arda/qualification/q-40-soak-recorder.py
     - Strictly contiguous seq (0..N-1), intact prev_record_sha256 chain, 0 corrupt lines
     - Monotonic non-decreasing recorded_at timestamps (rejects timestamp rollback)
     - Drift tracking (green state, quorum outcome, manifest_id, failures)
  4. Honest qualification reporting:
     - Clearly separates 'already_verified' (multi-boot continuity, service stability,
       ledger integrity) from 'sustained_soak_window' (exact observed hours/records/boots/rounds
       against 72h / 168h targets -- never fabricates or exaggerates soak duration).

Exit codes:
  0  PASS (all required checks pass; if --require-soak-target is set, soak target met)
  1  FAIL (one or more required checks failed, or soak target not yet met when required)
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

LEDGER_SCHEMA = "arda.qualification.soak_record.v1"
SNAPSHOT_SCHEMA = "arda.qualification.soak_snapshot.v1"
DEFAULT_TRANSPARENCY_DIR = "/var/lib/arda/transparency"
DEFAULT_LIVE_LEDGER = "/var/lib/arda/qualification/soak-history.jsonl"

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


def compute_record_fingerprint(rec: Dict[str, Any]) -> str:
    fp_src = {k: rec[k] for k in ("boot_id", "grade", "quorum", "transparency") if k in rec}
    return sha256_hex(canonical(fp_src))


def compute_dedup_key(rec: Dict[str, Any], fingerprint: str) -> str:
    round_id = (rec.get("quorum") or {}).get("round_id")
    return sha256_hex(canonical([rec.get("boot_id"), round_id, fingerprint]))


def append_soak_record(ledger_path: Path, record: Dict[str, Any]) -> Tuple[str, Dict[str, Any]]:
    """Append one hash-chained arda.qualification.soak_record.v1 entry to a JSONL ledger.

    Compatible with q-40-soak-recorder.py: computes fingerprint, dedup_key, seq, and
    prev_record_sha256 = sha256(canonical(prev_record)). Deduplicates by dedup_key.
    Returns (status, final_record) where status is 'appended' or 'duplicate'.
    """
    ledger_path = Path(ledger_path)
    ledger_path.parent.mkdir(parents=True, exist_ok=True)
    existing: List[Dict[str, Any]] = []
    if ledger_path.exists():
        for line in ledger_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line:
                existing.append(json.loads(line))

    rec = dict(record)
    rec.setdefault("schema", LEDGER_SCHEMA)
    rec.setdefault("recorded_at", iso_utc(utcnow()))
    fp = compute_record_fingerprint(rec)
    rec["fingerprint"] = fp
    rec["dedup_key"] = compute_dedup_key(rec, fp)

    for r in existing:
        if r.get("dedup_key") == rec["dedup_key"]:
            return "duplicate", r

    prev = existing[-1] if existing else None
    rec["seq"] = (prev.get("seq", len(existing) - 1) + 1) if prev is not None else 0
    rec["prev_record_sha256"] = sha256_hex(canonical(prev)) if prev is not None else None

    with ledger_path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(rec, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n")
    return "appended", rec


def verify_ledger(
    ledger_path: Path,
    min_soak_hours: float = 0.0,
    allow_drift: bool = False,
) -> Dict[str, Any]:
    """Verify an append-only SHA-256 hash-chained soak ledger (soak-history.jsonl)."""
    ledger_path = Path(ledger_path)
    reasons: List[str] = []
    try:
        raw_lines = ledger_path.read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return {
            "status": "missing",
            "ok": False,
            "path": str(ledger_path),
            "records": 0,
            "reasons": ["ledger_missing"],
        }
    except PermissionError:
        return {
            "status": "permission_denied_no_sudo",
            "ok": False,
            "path": str(ledger_path),
            "records": 0,
            "reasons": ["permission_denied_no_sudo"],
        }
    except OSError as e:
        return {
            "status": "io_error",
            "ok": False,
            "path": str(ledger_path),
            "records": 0,
            "reasons": [f"io_error:{e}"],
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
        reasons.append(f"corrupt_lines:{corrupt_lines}")
    if not recs:
        reasons.append("empty_ledger")
        return {
            "status": "empty",
            "ok": False,
            "path": str(ledger_path),
            "records": 0,
            "corrupt_lines": corrupt_lines,
            "reasons": reasons,
        }

    chain_ok = True
    seq_ok = True
    timestamps_monotonic = True
    schema_ok = True
    times: List[dt.datetime] = []
    boots: List[str] = []
    rounds = set()
    green_count = 0
    drift_count = 0
    drift_transitions: List[Dict[str, Any]] = []

    for i, r in enumerate(recs):
        if r.get("schema") != LEDGER_SCHEMA:
            schema_ok = False
        if r.get("seq") != i:
            seq_ok = False
        expect_prev = sha256_hex(canonical(recs[i - 1])) if i > 0 else None
        if r.get("prev_record_sha256") != expect_prev:
            chain_ok = False
        try:
            t = parse_iso(r["recorded_at"])
        except Exception:
            timestamps_monotonic = False
            continue
        if times and t < times[-1]:
            timestamps_monotonic = False
        times.append(t)

        bid = r.get("boot_id")
        if bid and bid not in boots:
            boots.append(bid)
        rid = (r.get("quorum") or {}).get("round_id")
        if bid and rid:
            rounds.add((bid, rid))
        if r.get("green") is True:
            green_count += 1

        if i > 0:
            a, b = recs[i - 1], r
            changed: List[str] = []
            if a.get("green") != b.get("green"):
                changed.append("green")
            if (a.get("quorum") or {}).get("outcome") != (b.get("quorum") or {}).get("outcome"):
                changed.append("quorum_outcome")
            if (a.get("grade") or {}).get("active_manifest_id") != (b.get("grade") or {}).get("active_manifest_id"):
                changed.append("active_manifest_id")
            if (a.get("grade") or {}).get("failures") != (b.get("grade") or {}).get("failures"):
                changed.append("failures")
            if changed:
                drift_count += 1
                drift_transitions.append({"seq": b.get("seq"), "at": b.get("recorded_at"), "changed": changed})

    if not schema_ok:
        reasons.append("invalid_record_schema")
    if not seq_ok:
        reasons.append("non_contiguous_seq")
    if not chain_ok:
        reasons.append("broken_hash_chain")
    if not timestamps_monotonic:
        reasons.append("timestamp_rollback")

    latest = recs[-1]
    latest_green = bool(latest.get("green") is True)
    if not latest_green:
        reasons.append("latest_record_not_green")
    if drift_count > 0 and not allow_drift:
        reasons.append(f"unexpected_drift:{drift_count}")

    first_ts = times[0] if times else None
    last_ts = times[-1] if times else None
    duration_s = int((last_ts - first_ts).total_seconds()) if (first_ts and last_ts) else 0
    duration_h = round(duration_s / 3600.0, 3)

    target_met = duration_h >= min_soak_hours
    integrity_ok = len(reasons) == 0

    return {
        "status": "ok" if integrity_ok else "fail",
        "ok": integrity_ok,
        "path": str(ledger_path),
        "records": len(recs),
        "corrupt_lines": corrupt_lines,
        "schema_ok": schema_ok,
        "seq_ok": seq_ok,
        "hash_chain_ok": chain_ok,
        "timestamps_monotonic": timestamps_monotonic,
        "first_recorded_at": iso_utc(first_ts) if first_ts else None,
        "last_recorded_at": iso_utc(last_ts) if last_ts else None,
        "observed_duration_seconds": duration_s,
        "observed_hours": duration_h,
        "boot_count": len(boots),
        "boot_ids": boots,
        "total_rounds": len(rounds),
        "green_records": green_count,
        "green_rate": round(green_count / len(recs), 4),
        "drift_count": drift_count,
        "drift_transitions": drift_transitions[-20:],
        "latest_green": latest_green,
        "min_soak_hours": min_soak_hours,
        "min_soak_target_met": target_met,
        "target_72h_met": duration_h >= 72.0,
        "target_7d_met": duration_h >= 168.0,
        "tail_record_sha256": sha256_hex(canonical(latest)),
        "reasons": reasons,
    }


def verify_multi_boot(boots: List[Dict[str, Any]], min_rekor_boots: int = 3, min_total_boots: int = 4) -> Dict[str, Any]:
    """Verify multi-boot cold persistence & continuity across Rekor-anchored + observed boots."""
    reasons: List[str] = []
    if not isinstance(boots, list) or not boots:
        return {"ok": False, "reasons": ["no_boots_recorded"], "total_boots": 0, "rekor_anchored_boots": 0}

    seen_ids = set()
    rekor_boots: List[Dict[str, Any]] = []
    manifest_ids = set()
    manifest_digests = set()
    pcr11_vals = set()

    for b in boots:
        bid = b.get("boot_id")
        if not bid or not isinstance(bid, str):
            reasons.append("missing_boot_id")
            continue
        if bid in seen_ids:
            reasons.append(f"duplicate_boot_id:{bid}")
        seen_ids.add(bid)

        if b.get("rekor_anchored"):
            rekor_boots.append(b)
            comm = b.get("commitment")
            declared_hash = b.get("commitment_sha256")
            if not isinstance(comm, dict) or not declared_hash:
                reasons.append(f"missing_commitment:{bid}")
            else:
                recomputed = sha256_hex(canonical(comm))
                if recomputed != declared_hash:
                    reasons.append(f"commitment_sha256_mismatch:{bid}")
                if comm.get("boot_id") != bid:
                    reasons.append(f"commitment_boot_id_mismatch:{bid}")
                if comm.get("manifest_id"):
                    manifest_ids.add(comm["manifest_id"])
                if comm.get("manifest_digest"):
                    manifest_digests.add(comm["manifest_digest"])
                if comm.get("pcr11"):
                    pcr11_vals.add(comm["pcr11"])

    if len(seen_ids) < min_total_boots:
        reasons.append(f"insufficient_total_boots:{len(seen_ids)}<{min_total_boots}")
    if len(rekor_boots) < min_rekor_boots:
        reasons.append(f"insufficient_rekor_boots:{len(rekor_boots)}<{min_rekor_boots}")

    if len(manifest_ids) > 1:
        reasons.append(f"manifest_id_drift:{sorted(manifest_ids)}")
    if len(manifest_digests) > 1:
        reasons.append(f"manifest_digest_drift:{sorted(manifest_digests)}")
    if len(pcr11_vals) > 1:
        reasons.append(f"pcr11_drift:{sorted(pcr11_vals)}")

    prev_idx: Optional[int] = None
    prev_ts: Optional[dt.datetime] = None
    for b in rekor_boots:
        li = b.get("rekor_log_index")
        at = b.get("anchored_at")
        if not isinstance(li, int) or li <= 0:
            reasons.append(f"invalid_rekor_log_index:{b.get('boot_id')}")
        else:
            if prev_idx is not None and li <= prev_idx:
                reasons.append(f"non_monotonic_rekor_log_index:{prev_idx}->{li}")
            prev_idx = li
        if at:
            try:
                ts = parse_iso(at)
                if prev_ts is not None and ts < prev_ts:
                    reasons.append(f"non_monotonic_anchored_at:{b.get('boot_id')}")
                prev_ts = ts
            except Exception:
                reasons.append(f"invalid_anchored_at:{b.get('boot_id')}")

    return {
        "ok": len(reasons) == 0,
        "total_boots": len(seen_ids),
        "rekor_anchored_boots": len(rekor_boots),
        "boot_ids": [b.get("boot_id") for b in boots],
        "pinned_manifest_id": next(iter(manifest_ids), None),
        "pinned_manifest_digest": next(iter(manifest_digests), None),
        "pinned_pcr11": next(iter(pcr11_vals), None),
        "reasons": reasons,
    }


def verify_services(services: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    """Verify core ARDA systemd service & timer stability (active, NRestarts == 0)."""
    reasons: List[str] = []
    checked: Dict[str, Dict[str, Any]] = {}

    for unit, expected_subs in CORE_SERVICES.items():
        info = services.get(unit)
        if not isinstance(info, dict):
            reasons.append(f"missing_service:{unit}")
            continue
        active = info.get("active_state")
        sub = info.get("sub_state")
        restarts = info.get("n_restarts")
        checked[unit] = {"active_state": active, "sub_state": sub, "n_restarts": restarts}
        if active != "active":
            reasons.append(f"service_not_active:{unit}:{active}")
        if sub not in expected_subs:
            reasons.append(f"service_unexpected_substate:{unit}:{sub}")
        if not isinstance(restarts, int) or restarts != 0:
            reasons.append(f"service_restart_breach:{unit}:NRestarts={restarts}")

    for timer in CORE_TIMERS:
        info = services.get(timer)
        if not isinstance(info, dict):
            reasons.append(f"missing_timer:{timer}")
            continue
        active = info.get("active_state")
        sub = info.get("sub_state")
        checked[timer] = {"active_state": active, "sub_state": sub}
        if active != "active" or sub not in ("waiting", "running"):
            reasons.append(f"timer_not_active:{timer}:{active}/{sub}")

    return {
        "ok": len(reasons) == 0,
        "checked_units": len(checked),
        "units": checked,
        "reasons": reasons,
    }


def collect_live_snapshot(
    transparency_dir: str = DEFAULT_TRANSPARENCY_DIR,
    ledger_path: str = DEFAULT_LIVE_LEDGER,
) -> Dict[str, Any]:
    """Collect a strictly read-only, 0-spend, 0-sudo operational snapshot from the live host."""
    boots: List[Dict[str, Any]] = []
    tdir = Path(transparency_dir)
    if tdir.is_dir():
        raw_receipts: List[Dict[str, Any]] = []
        for p in sorted(tdir.glob("boot-*.json")):
            try:
                d = json.loads(p.read_text(encoding="utf-8"))
                raw_receipts.append(d)
            except Exception:
                continue
        raw_receipts.sort(key=lambda x: (x.get("anchored_at") or "", (x.get("receipt") or {}).get("log_index") or 0))
        for d in raw_receipts:
            boots.append({
                "boot_id": d.get("boot_id"),
                "rekor_anchored": True,
                "anchored_at": d.get("anchored_at"),
                "rekor_log_index": (d.get("receipt") or {}).get("log_index"),
                "github_run_id": d.get("github_run_id"),
                "commitment_sha256": d.get("commitment_sha256"),
                "commitment": d.get("commitment"),
            })

    seen_ids = {b["boot_id"] for b in boots if b.get("boot_id")}
    try:
        proc = subprocess.run(
            ["journalctl", "--list-boots", "--no-pager", "-q"],
            capture_output=True, text=True, timeout=15,
        )
        if proc.returncode == 0:
            j_boots: List[str] = []
            for line in proc.stdout.splitlines():
                parts = line.split()
                if len(parts) >= 2 and len(parts[1]) == 32:
                    raw = parts[1]
                    j_boots.append(f"{raw[0:8]}-{raw[8:12]}-{raw[12:16]}-{raw[16:20]}-{raw[20:32]}")
            if boots and boots[0]["boot_id"] in j_boots:
                start_i = j_boots.index(boots[0]["boot_id"])
                for ubid in j_boots[start_i:]:
                    if ubid not in seen_ids:
                        boots.append({
                            "boot_id": ubid,
                            "rekor_anchored": False,
                            "source": "journalctl_list_boots",
                        })
                        seen_ids.add(ubid)
    except Exception:
        pass

    try:
        cur_bid = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="utf-8").strip()
        if cur_bid and cur_bid not in seen_ids:
            boots.append({"boot_id": cur_bid, "rekor_anchored": False, "source": "proc_boot_id"})
            seen_ids.add(cur_bid)
    except OSError:
        pass

    services: Dict[str, Dict[str, Any]] = {}
    all_units = list(CORE_SERVICES.keys()) + list(CORE_TIMERS)
    for unit in all_units:
        try:
            proc = subprocess.run(
                ["systemctl", "show", unit, "-p", "ActiveState,SubState,NRestarts,ActiveEnterTimestamp,Result", "--no-pager"],
                capture_output=True, text=True, timeout=10,
            )
            kv: Dict[str, str] = {}
            for line in proc.stdout.splitlines():
                if "=" in line:
                    k, v = line.split("=", 1)
                    kv[k] = v
            n_rest = int(kv["NRestarts"]) if kv.get("NRestarts", "").isdigit() else 0
            services[unit] = {
                "active_state": kv.get("ActiveState"),
                "sub_state": kv.get("SubState"),
                "n_restarts": n_rest,
                "active_enter_timestamp": kv.get("ActiveEnterTimestamp"),
                "result": kv.get("Result"),
            }
        except Exception as e:
            services[unit] = {"active_state": "error", "sub_state": str(e), "n_restarts": -1}

    return {
        "schema": SNAPSHOT_SCHEMA,
        "collected_at": iso_utc(utcnow()),
        "mode": "live_readonly_no_sudo",
        "boots": boots,
        "services": services,
        "soak_ledger_path": ledger_path,
    }



DEFAULT_BPF_MAP_MAX_ENTRIES = 256
DEFAULT_BPF_MIN_FREE_ROWS = 64


def verify_protected_inode_map_capacity(
    map_data: Optional[Dict[str, Any]],
    *,
    min_free_rows: int = DEFAULT_BPF_MIN_FREE_ROWS,
    max_entries_default: int = DEFAULT_BPF_MAP_MAX_ENTRIES,
    require_zero_orphans: bool = True,
    rotation_transition_headroom: Optional[int] = None,
) -> Dict[str, Any]:
    """Verify foedus_protected_inode_map capacity and reconciliation health.

    Accepts either an arda.foedus.reconcile-receipt.v1 dictionary or a capacity snapshot dict
    with keys: resident (or resident_after), expected (or expected_count), orphans, missing,
    max_entries.
    """
    if map_data is None:
        return {
            "status": "not_provided",
            "ok": False,
            "reasons": ["map_snapshot_not_provided"],
        }
    if not isinstance(map_data, dict):
        return {
            "status": "invalid",
            "ok": False,
            "reasons": ["map_snapshot_not_dict"],
        }

    reasons: List[str] = []
    max_entries = map_data.get("max_entries", max_entries_default)
    resident = map_data.get("resident_after", map_data.get("resident"))
    expected = map_data.get("expected_count", map_data.get("expected"))
    missing = map_data.get("missing", 0)
    orphans = map_data.get("orphans")

    if not isinstance(max_entries, int) or isinstance(max_entries, bool) or max_entries <= 0:
        reasons.append(f"invalid_max_entries:{max_entries!r}")
        max_entries = max_entries_default
    if not isinstance(resident, int) or isinstance(resident, bool) or resident < 0:
        reasons.append(f"invalid_resident:{resident!r}")
    if expected is not None and (not isinstance(expected, int) or isinstance(expected, bool) or expected < 0):
        reasons.append(f"invalid_expected:{expected!r}")
    if not isinstance(missing, int) or isinstance(missing, bool) or missing < 0:
        reasons.append(f"invalid_missing:{missing!r}")

    if orphans is None and isinstance(resident, int) and isinstance(expected, int) and not isinstance(resident, bool) and not isinstance(expected, bool):
        orphans = max(0, resident - expected)
    elif orphans is not None and (not isinstance(orphans, int) or isinstance(orphans, bool) or orphans < 0):
        reasons.append(f"invalid_orphans:{orphans!r}")

    if map_data.get("schema") == "arda.foedus.reconcile-receipt.v1" and map_data.get("ok") is False:
        reasons.append("reconcile_receipt_not_ok")

    headroom = rotation_transition_headroom
    if headroom is None:
        headroom = map_data.get("rotation_transition_headroom", 0)
    if not isinstance(headroom, int) or isinstance(headroom, bool) or headroom < 0:
        reasons.append(f"invalid_rotation_transition_headroom:{headroom!r}")
        headroom = 0

    free_rows: Optional[int] = None
    peak_free_rows: Optional[int] = None
    if isinstance(resident, int) and not isinstance(resident, bool):
        free_rows = max_entries - resident
        peak_free_rows = max_entries - (resident + headroom)
        if resident > max_entries - min_free_rows:
            reasons.append(f"free_rows_below_minimum:{free_rows}<{min_free_rows}")
        if headroom > 0 and peak_free_rows < min_free_rows:
            reasons.append(
                f"rotation_transition_free_rows_below_minimum:{peak_free_rows}<{min_free_rows}"
            )
    if isinstance(missing, int) and not isinstance(missing, bool) and missing != 0:
        reasons.append(f"missing_protected_inodes:{missing}")
    if require_zero_orphans and isinstance(orphans, int) and not isinstance(orphans, bool) and orphans != 0:
        reasons.append(f"orphan_protected_inodes:{orphans}")

    return {
        "status": "ok" if not reasons else "capacity_or_drift_failure",
        "ok": len(reasons) == 0,
        "map_name": map_data.get("map_name", "foedus_protected_inode_map"),
        "max_entries": max_entries,
        "resident": resident,
        "expected": expected,
        "orphans": orphans,
        "missing": missing,
        "free_rows": free_rows,
        "rotation_transition_headroom": headroom,
        "peak_free_rows_during_rotation": peak_free_rows,
        "minimum_free_rows": min_free_rows,
        "reasons": reasons,
    }


DEFAULT_ROTATION_TRANSITION_HEADROOM = 3


def verify_ringbuf_zero_silent_loss(
    accounting: Optional[Dict[str, Any]],
    *,
    archive_loss_receipts: int = 0,
) -> Dict[str, Any]:
    """Verify GEN18 4-way audit accounting (produced/persisted/lost/pending) has zero silent loss.

    Passes iff accounting invariant holds (produced == persisted + lost + pending, all >= 0)
    AND either lost == 0 or every non-zero loss is explicitly attested by archive_loss_receipts > 0.
    """
    if accounting is None:
        return {
            "status": "not_provided",
            "ok": False,
            "reasons": ["audit_accounting_not_provided"],
        }
    if not isinstance(accounting, dict):
        return {
            "status": "invalid",
            "ok": False,
            "reasons": ["audit_accounting_not_dict"],
        }

    reasons: List[str] = []
    produced = accounting.get("produced")
    persisted = accounting.get("persisted")
    lost = accounting.get("lost")
    pending = accounting.get("pending")
    invariant_ok = accounting.get("invariant_ok")

    for name, val in (("produced", produced), ("persisted", persisted), ("lost", lost), ("pending", pending)):
        if not isinstance(val, int) or isinstance(val, bool) or val < 0:
            reasons.append(f"invalid_{name}:{val!r}")

    if invariant_ok is not True:
        reasons.append("accounting_invariant_not_ok")

    if not reasons and produced != persisted + lost + pending:
        reasons.append(f"accounting_sum_mismatch:{produced}!={persisted}+{lost}+{pending}")

    if isinstance(lost, int) and not isinstance(lost, bool) and lost > 0 and archive_loss_receipts <= 0:
        reasons.append(f"unattested_silent_loss:{lost}")

    return {
        "status": "ok" if not reasons else "audit_accounting_failure",
        "ok": len(reasons) == 0,
        "produced": produced,
        "persisted": persisted,
        "lost": lost,
        "pending": pending,
        "archive_loss_receipts": archive_loss_receipts,
        "reasons": reasons,
    }


def verify_snapshot(
    snapshot: Dict[str, Any],
    base_dir: Optional[Path] = None,
    ledger_override: Optional[Path] = None,
    min_soak_hours: float = 0.0,
    require_soak_target: bool = False,
    allow_unreadable_live_ledger: bool = False,
    map_snapshot: Optional[Dict[str, Any]] = None,
    min_free_rows: int = DEFAULT_BPF_MIN_FREE_ROWS,
    skip_bpf_capacity: bool = False,
    require_bpf_capacity: bool = False,
) -> Dict[str, Any]:
    """Verify a complete operational snapshot (boots + services + soak ledger)."""
    mb = verify_multi_boot(snapshot.get("boots") or [])
    sv = verify_services(snapshot.get("services") or {})

    lpath: Optional[Path] = ledger_override
    if lpath is None and snapshot.get("soak_ledger_path"):
        raw_lp = Path(snapshot["soak_ledger_path"])
        if raw_lp.is_absolute() or base_dir is None:
            lpath = raw_lp
        else:
            lpath = (base_dir / raw_lp).resolve()

    if lpath is not None:
        ledger_res = verify_ledger(lpath, min_soak_hours=min_soak_hours)
    else:
        ledger_res = {"status": "not_provided", "ok": False, "reasons": ["ledger_not_provided"]}

    ledger_unreadable_allowed = (
        allow_unreadable_live_ledger
        and ledger_res.get("status") == "permission_denied_no_sudo"
    )
    ledger_gate_ok = bool(ledger_res.get("ok")) or ledger_unreadable_allowed

    raw_map = None if skip_bpf_capacity else (map_snapshot if map_snapshot is not None else snapshot.get("foedus_protected_inode_map"))
    if skip_bpf_capacity:
        bpf_cap_res = {"status": "skipped", "ok": True, "reasons": []}
        bpf_gate_ok = True
    elif raw_map is not None:
        bpf_cap_res = verify_protected_inode_map_capacity(raw_map, min_free_rows=min_free_rows)
        bpf_gate_ok = bool(bpf_cap_res["ok"])
    else:
        bpf_cap_res = verify_protected_inode_map_capacity(None, min_free_rows=min_free_rows)
        bpf_gate_ok = not require_bpf_capacity

    already_verified = {
        "multi_boot_continuity_ok": mb["ok"],
        "service_stability_ok": sv["ok"],
        "ledger_integrity_ok": ledger_res.get("ok", False),
        "ledger_status": ledger_res.get("status"),
        "bpf_map_capacity_ok": bpf_gate_ok,
        "bpf_map_capacity_status": bpf_cap_res.get("status"),
        "ok": bool(mb["ok"] and sv["ok"] and ledger_gate_ok and bpf_gate_ok),
    }

    if ledger_res.get("status") == "permission_denied_no_sudo":
        soak_status = "unreadable_without_sudo"
        soak_target_met = False
    elif ledger_res.get("ok"):
        soak_target_met = bool(ledger_res.get("min_soak_target_met"))
        soak_status = "target_met" if soak_target_met else "accumulating"
    else:
        soak_target_met = False
        soak_status = "ledger_error"

    sustained_soak_window = {
        "status": soak_status,
        "observed_hours": ledger_res.get("observed_hours"),
        "observed_records": ledger_res.get("records"),
        "observed_boots": ledger_res.get("boot_count"),
        "observed_rounds": ledger_res.get("total_rounds"),
        "min_soak_hours_requested": min_soak_hours,
        "min_soak_target_met": soak_target_met,
        "target_72h_met": bool(ledger_res.get("target_72h_met", False)),
        "target_7d_met": bool(ledger_res.get("target_7d_met", False)),
        "require_soak_target": require_soak_target,
    }

    overall_ok = already_verified["ok"] and (soak_target_met if require_soak_target else True)

    return {
        "schema": "arda.qualification.soak_verification_report.v1",
        "overall_ok": overall_ok,
        "already_verified": already_verified,
        "sustained_soak_window": sustained_soak_window,
        "multi_boot": mb,
        "services": sv,
        "ledger": ledger_res,
        "foedus_protected_inode_map": bpf_cap_res,
    }


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--snapshot", help="Path to operational_snapshot.json")
    ap.add_argument("--ledger", help="Path to soak-history.jsonl (verifies ledger standalone or overrides snapshot ledger)")
    ap.add_argument("--live", action="store_true", help="Collect and verify live host state (read-only, 0 spend, 0 sudo)")
    ap.add_argument("--transparency-dir", default=DEFAULT_TRANSPARENCY_DIR)
    ap.add_argument("--min-soak-hours", type=float, default=0.0, help="Target soak duration in hours (e.g. 72 or 168)")
    ap.add_argument("--require-soak-target", action="store_true", help="Fail exit code if observed_hours < --min-soak-hours")
    ap.add_argument("--map-snapshot", help="Path to foedus_protected_inode_map capacity JSON or arda.foedus.reconcile-receipt.v1")
    ap.add_argument("--min-free-rows", type=int, default=DEFAULT_BPF_MIN_FREE_ROWS,
                    help=f"Minimum free slots required in foedus_protected_inode_map (default: {DEFAULT_BPF_MIN_FREE_ROWS})")
    ap.add_argument("--skip-bpf-capacity", action="store_true", help="Skip foedus_protected_inode_map capacity check")
    ap.add_argument("--require-bpf-capacity", action="store_true", help="Fail if no foedus_protected_inode_map snapshot is provided")
    ap.add_argument("--out-json", help="Optional path to write JSON verification report")
    args = ap.parse_args(argv)

    loaded_map_snap: Optional[Dict[str, Any]] = None
    if args.map_snapshot:
        try:
            loaded_map_snap = json.loads(Path(args.map_snapshot).read_text(encoding="utf-8"))
        except (OSError, ValueError) as e:
            print(json.dumps({"error": f"failed_to_read_map_snapshot:{e}"}), file=sys.stderr)
            return 2

    if args.live:
        snap = collect_live_snapshot(
            transparency_dir=args.transparency_dir,
            ledger_path=args.ledger or DEFAULT_LIVE_LEDGER,
        )
        report = verify_snapshot(
            snap,
            ledger_override=Path(args.ledger) if args.ledger else None,
            min_soak_hours=args.min_soak_hours,
            require_soak_target=args.require_soak_target,
            allow_unreadable_live_ledger=(not args.require_soak_target),
            map_snapshot=loaded_map_snap,
            min_free_rows=args.min_free_rows,
            skip_bpf_capacity=args.skip_bpf_capacity,
            require_bpf_capacity=args.require_bpf_capacity,
        )
    elif args.snapshot:
        sp = Path(args.snapshot)
        try:
            snap = json.loads(sp.read_text(encoding="utf-8"))
        except (OSError, ValueError) as e:
            print(json.dumps({"error": f"failed_to_read_snapshot:{e}"}), file=sys.stderr)
            return 2
        report = verify_snapshot(
            snap,
            base_dir=sp.parent,
            ledger_override=Path(args.ledger) if args.ledger else None,
            min_soak_hours=args.min_soak_hours,
            require_soak_target=args.require_soak_target,
            map_snapshot=loaded_map_snap,
            min_free_rows=args.min_free_rows,
            skip_bpf_capacity=args.skip_bpf_capacity,
            require_bpf_capacity=args.require_bpf_capacity,
        )
    elif args.ledger:
        lres = verify_ledger(Path(args.ledger), min_soak_hours=args.min_soak_hours)
        ok = bool(lres.get("ok")) and (bool(lres.get("min_soak_target_met")) if args.require_soak_target else True)
        report = {
            "schema": "arda.qualification.soak_ledger_report.v1",
            "overall_ok": ok,
            "ledger": lres,
        }
    else:
        ap.error("specify --snapshot, --ledger, or --live")

    out = json.dumps(report, indent=2, sort_keys=True)
    if args.out_json:
        Path(args.out_json).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out_json).write_text(out + "\n", encoding="utf-8")
    print(out)
    return 0 if report["overall_ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
