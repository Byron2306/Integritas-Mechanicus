#!/usr/bin/env python3
"""q-40 soak/history recorder (0 spend, offline).

Appends one deduplicated JSON record per (boot_id, quorum round_id, grade fingerprint) to an append-only
history file (default /var/lib/arda/qualification/soak-history.jsonl) and can summarise the soak.

Inputs (all read-only):
  * arda-grade JSON: --grade-json FILE, or run `arda-grade` (default), or --grade-cmd CMD
  * quorum shadow state /var/lib/arda/quorum-shadow/latest.json (root-readable) for round_id/outcome/votes;
    falls back to the quorum_shadow block inside the grade JSON
  * boot transparency receipt /var/lib/arda/transparency/boot-<boot_id>.json for rekor_log_index

Never contacts a network, never signs, never spends a Cloudflare leaf or Rekor entry, never writes
outside the history file (plus its lock file). Exit status: 0 recorded or duplicate, 3 grade unavailable
or untrustworthy (nothing recorded), 2 usage/IO error.
"""
from __future__ import annotations

import argparse
import datetime as dt
import fcntl
import hashlib
import json
import os
import socket
import subprocess
import sys
from typing import Any, Dict, List, Optional, Tuple

SCHEMA = "arda.qualification.soak_record.v1"
DEFAULT_HISTORY = "/var/lib/arda/qualification/soak-history.jsonl"
DEFAULT_SHADOW = "/var/lib/arda/quorum-shadow/latest.json"
DEFAULT_TRANSPARENCY_DIR = "/var/lib/arda/transparency"
BOOT_ID_PATH = "/proc/sys/kernel/random/boot_id"


def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def iso(d: dt.datetime) -> str:
    return d.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(s: str) -> dt.datetime:
    s = s.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    d = dt.datetime.fromisoformat(s)
    return d if d.tzinfo else d.replace(tzinfo=dt.timezone.utc)


def canonical(o: Any) -> bytes:
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def read_json(path: str) -> Tuple[Optional[Any], Optional[str]]:
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f), None
    except FileNotFoundError:
        return None, "missing"
    except PermissionError:
        return None, "permission_denied"
    except (OSError, ValueError) as e:
        return None, "%s: %s" % (type(e).__name__, e)


def boot_id(path: str = BOOT_ID_PATH) -> Optional[str]:
    try:
        return open(path).read().strip()
    except OSError:
        return None


def boot_time() -> Optional[str]:
    try:
        for line in open("/proc/stat"):
            if line.startswith("btime "):
                return iso(dt.datetime.fromtimestamp(int(line.split()[1]), dt.timezone.utc))
    except (OSError, ValueError):
        pass
    return None


def load_grade(args) -> Tuple[Optional[Dict[str, Any]], Optional[str], Optional[int]]:
    if args.grade_json:
        g, err = read_json(args.grade_json)
        if err:
            return None, "grade_json_" + err, None
        return g, None, None
    cmd = args.grade_cmd or "arda-grade"
    try:
        p = subprocess.run(cmd, shell=isinstance(cmd, str), capture_output=True, timeout=args.grade_timeout)
    except (OSError, subprocess.TimeoutExpired) as e:
        return None, "grade_command_failed: %s" % e, None
    out = p.stdout.decode("utf-8", "replace")
    try:
        g = json.loads(out[out.index("{"):])
    except (ValueError, json.JSONDecodeError):
        return None, "grade_output_not_json", p.returncode
    return g, None, p.returncode


def check_counts(d: Any) -> Dict[str, int]:
    if not isinstance(d, dict):
        return {"passed": 0, "total": 0}
    vals = [v for v in d.values() if isinstance(v, bool)]
    return {"passed": sum(1 for v in vals if v), "total": len(vals)}


def unprivileged_grade(grade: Dict[str, Any]) -> bool:
    """An unprivileged arda-grade cannot read root-only BPF/projection state and reports shadow errors or
    software checks failing for permission reasons. Such output must not enter the soak history."""
    qs = grade.get("quorum_shadow") or {}
    if qs.get("status") == "shadow_error" and "PermissionError" in str(qs.get("error", "")):
        return True
    return False


def build_record(grade: Dict[str, Any], grade_rc: Optional[int], shadow: Optional[Dict[str, Any]],
                 shadow_err: Optional[str], receipt: Optional[Dict[str, Any]], receipt_err: Optional[str],
                 bid: str, now: dt.datetime, source: str) -> Dict[str, Any]:
    qs_grade = grade.get("quorum_shadow") if isinstance(grade.get("quorum_shadow"), dict) else {}
    qs = shadow if isinstance(shadow, dict) else qs_grade
    qs_source = "quorum-shadow/latest.json" if isinstance(shadow, dict) else "arda-grade.quorum_shadow"
    cert = qs.get("certificate") if isinstance(qs.get("certificate"), dict) else {}
    votes: Dict[str, Any] = {}
    witnesses = qs.get("witnesses") if isinstance(qs.get("witnesses"), dict) else {}
    for wid, w in sorted(witnesses.items()):
        if isinstance(w, dict):
            votes[wid] = w.get("decision") or w.get("status") or w.get("outcome")
        else:
            votes[wid] = w
    for key, decision in (("approvals", "approve"), ("rejects", "reject"), ("abstains", "abstain")):
        for wid in (qs.get(key) or cert.get(key) or []):
            votes.setdefault(wid, decision)
    bt = grade.get("boot_transparency") if isinstance(grade.get("boot_transparency"), dict) else {}
    rekor_index = None
    if isinstance(receipt, dict):
        rekor_index = (receipt.get("receipt") or {}).get("log_index")
    if rekor_index is None:
        rekor_index = bt.get("rekor_log_index")
    verdict_age = grade.get("verdict_age_seconds")
    rec = {
        "schema": SCHEMA,
        "recorded_at": iso(now),
        "source": source,
        "hostname": socket.gethostname(),
        "boot_id": bid,
        "boot_time": boot_time(),
        "grade": {
            "rc": grade_rc,
            "ok": grade.get("ok"),
            "hardware_rooted_os_grade": grade.get("hardware_rooted_os_grade"),
            "failures": grade.get("failures") or [],
            "active_generation": grade.get("active_generation"),
            "active_manifest_id": grade.get("active_manifest_id"),
            "hardware_checks": check_counts(grade.get("hardware_checks")),
            "software_checks": check_counts(grade.get("software_checks")),
        },
        "verdict_age_seconds": round(float(verdict_age), 3) if isinstance(verdict_age, (int, float)) else None,
        "quorum": {
            "source": qs_source,
            "shadow_read_error": shadow_err if not isinstance(shadow, dict) else None,
            "round_id": qs.get("round_id") or cert.get("round_id"),
            "outcome": qs.get("outcome") or cert.get("outcome"),
            "status": qs.get("status"),
            "mode": qs.get("mode"),
            "tier": qs.get("tier"),
            "k": qs.get("k"),
            "policy_sha256": qs.get("policy_sha256"),
            "collected_at": qs.get("collected_at"),
            "approvals": qs.get("approvals") or cert.get("approvals") or [],
            "rejects": qs.get("rejects") or cert.get("rejects") or [],
            "witness_votes": votes,
        },
        "transparency": {
            "status": bt.get("status"),
            "verified": bt.get("verified"),
            "rekor_log_index": rekor_index,
            "commitment_sha256": bt.get("commitment_sha256") or (receipt or {}).get("commitment_sha256"),
            "receipt_read_error": receipt_err,
        },
    }
    rec["green"] = bool(rec["grade"]["ok"] is True and rec["grade"]["hardware_rooted_os_grade"] is True
                        and not rec["grade"]["failures"] and rec["quorum"]["outcome"] == "green")
    fp_src = {k: rec[k] for k in ("boot_id", "grade", "quorum", "transparency")}
    fp_src["quorum"] = {k: v for k, v in rec["quorum"].items()}
    rec["fingerprint"] = sha256(canonical(fp_src))
    rec["dedup_key"] = sha256(canonical([bid, rec["quorum"]["round_id"], rec["fingerprint"]]))
    return rec


def read_history(path: str) -> Tuple[List[Dict[str, Any]], int]:
    recs, bad = [], 0
    if not os.path.exists(path):
        return recs, bad
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                recs.append(json.loads(line))
            except ValueError:
                bad += 1
    return recs, bad


def append_record(path: str, rec: Dict[str, Any]) -> str:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    lock_path = path + ".lock"
    with open(lock_path, "a+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        recs, _ = read_history(path)
        if any(r.get("dedup_key") == rec["dedup_key"] for r in recs):
            return "duplicate"
        prev = recs[-1] if recs else None
        rec["seq"] = (prev.get("seq", len(recs) - 1) + 1) if prev else 0
        rec["prev_record_sha256"] = sha256(canonical(prev)) if prev else None
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, sort_keys=True, separators=(",", ":")) + "\n")
            f.flush()
            os.fsync(f.fileno())
        return "appended"


def summarize(path: str, now: Optional[dt.datetime] = None) -> Dict[str, Any]:
    recs, bad = read_history(path)
    now = now or utcnow()
    if not recs:
        return {"history": path, "records": 0, "corrupt_lines": bad}
    times = [parse_iso(r["recorded_at"]) for r in recs]
    boots = []
    for r in recs:
        if r["boot_id"] not in boots:
            boots.append(r["boot_id"])
    rounds = {(r["boot_id"], r["quorum"].get("round_id")) for r in recs if r["quorum"].get("round_id")}
    green = sum(1 for r in recs if r.get("green"))
    drift = 0
    transitions = []
    for a, b in zip(recs, recs[1:]):
        changed = []
        if a.get("green") != b.get("green"):
            changed.append("green")
        if a["quorum"].get("outcome") != b["quorum"].get("outcome"):
            changed.append("quorum_outcome")
        if a["grade"].get("active_manifest_id") != b["grade"].get("active_manifest_id"):
            changed.append("active_manifest_id")
        if a["grade"].get("failures") != b["grade"].get("failures"):
            changed.append("failures")
        if changed:
            drift += 1
            transitions.append({"seq": b.get("seq"), "at": b["recorded_at"], "changed": changed})
    chain_ok = True
    for i, r in enumerate(recs):
        expect = sha256(canonical(recs[i - 1])) if i else None
        if r.get("prev_record_sha256") != expect:
            chain_ok = False
    first, last = min(times), max(times)
    return {
        "history": path,
        "records": len(recs),
        "corrupt_lines": bad,
        "hash_chain_ok": chain_ok,
        "first_recorded_at": iso(first),
        "last_recorded_at": iso(last),
        "soak_duration_seconds": int((last - first).total_seconds()),
        "soak_duration_hours": round((last - first).total_seconds() / 3600, 3),
        "age_since_last_record_seconds": int((now - last).total_seconds()),
        "boot_count": len(boots),
        "boot_ids": boots,
        "total_rounds": len(rounds),
        "green_records": green,
        "green_rate": round(green / len(recs), 4),
        "drift_count": drift,
        "drift_transitions": transitions[-20:],
        "latest": {"boot_id": recs[-1]["boot_id"], "round_id": recs[-1]["quorum"].get("round_id"),
                   "green": recs[-1].get("green"), "quorum_outcome": recs[-1]["quorum"].get("outcome"),
                   "failures": recs[-1]["grade"].get("failures")},
    }


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--history", default=os.environ.get("ARDA_SOAK_HISTORY", DEFAULT_HISTORY))
    ap.add_argument("--grade-json", help="read arda-grade output from this file instead of running arda-grade")
    ap.add_argument("--grade-cmd", help="command that prints arda-grade JSON (default: arda-grade)")
    ap.add_argument("--grade-timeout", type=int, default=180)
    ap.add_argument("--shadow", default=DEFAULT_SHADOW)
    ap.add_argument("--transparency-dir", default=DEFAULT_TRANSPARENCY_DIR)
    ap.add_argument("--boot-id", help="override boot id (default /proc/sys/kernel/random/boot_id)")
    ap.add_argument("--summarize", action="store_true")
    ap.add_argument("--dry-run", action="store_true", help="build and print the record without appending")
    ap.add_argument("--allow-unprivileged", action="store_true",
                    help="record even if the grade looks like an unprivileged run (not recommended)")
    a = ap.parse_args(argv)
    if a.summarize:
        print(json.dumps(summarize(a.history), indent=2, sort_keys=True))
        return 0
    now = utcnow()
    bid = a.boot_id or boot_id()
    if not bid:
        print(json.dumps({"status": "error", "reason": "boot_id_unavailable"}))
        return 2
    grade, err, rc = load_grade(a)
    if grade is None:
        print(json.dumps({"status": "not_recorded", "reason": err}))
        return 3
    if unprivileged_grade(grade) and not a.allow_unprivileged:
        print(json.dumps({"status": "not_recorded", "reason": "grade_unprivileged_or_unreadable_state",
                          "hint": "run as root (systemd unit) so arda-grade can read quorum-shadow and BPF state"}))
        return 3
    shadow, shadow_err = read_json(a.shadow)
    receipt, receipt_err = read_json(os.path.join(a.transparency_dir, "boot-%s.json" % bid))
    source = "grade-json:" + a.grade_json if a.grade_json else "command:" + (a.grade_cmd or "arda-grade")
    rec = build_record(grade, rc, shadow, shadow_err, receipt, receipt_err, bid, now, source)
    if a.dry_run:
        print(json.dumps({"status": "dry_run", "record": rec}, indent=2, sort_keys=True))
        return 0
    try:
        status = append_record(a.history, rec)
    except OSError as e:
        print(json.dumps({"status": "error", "reason": "%s: %s" % (type(e).__name__, e)}))
        return 2
    print(json.dumps({"status": status, "boot_id": bid, "round_id": rec["quorum"]["round_id"],
                      "green": rec["green"], "outcome": rec["quorum"]["outcome"], "seq": rec.get("seq"),
                      "history": a.history}, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
