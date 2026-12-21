#!/usr/bin/env python3
"""wave1_grade_check.py -- fail-closed arda-grade gate for the Wave 1 post-soak scripts.

Reads an arda-grade JSON report from stdin (or --file) and exits 0 only if ALL hold:
  ok is True, hardware_rooted_os_grade is True, software_os_grade is True,
  hardware_checks has exactly 12 entries and all are True,
  software_checks has exactly 7 entries and all are True,
  quorum is green with quorum_ok True and >= 2 approvals, and the quorum is enforcing
  (mode/enforcement_mode contains "enforc" or equals "mandatory").
Anything missing or unparsable is a FAIL.
"""
from __future__ import annotations

import argparse
import json
import sys
from typing import Any, Dict, Optional


def _int(v: Any) -> Optional[int]:
    if isinstance(v, bool) or v is None:
        return None
    if isinstance(v, int):
        return v
    if isinstance(v, str) and v.strip().isdigit():
        return int(v.strip())
    return None


def approvals(qs: Dict[str, Any]) -> Optional[int]:
    n = _int(qs.get("approvals_count"))
    if n is not None:
        return n
    ap = qs.get("approvals")
    if isinstance(ap, (list, tuple)):
        return len(ap)
    return _int(ap)


def evaluate(d: Any) -> Dict[str, Any]:
    reasons = []
    if not isinstance(d, dict):
        return {"pass": False, "reasons": ["grade_not_object"]}
    for k in ("ok", "hardware_rooted_os_grade", "software_os_grade"):
        if d.get(k) is not True:
            reasons.append(f"{k}={d.get(k)!r}")
    hw = d.get("hardware_checks") if isinstance(d.get("hardware_checks"), dict) else {}
    sw = d.get("software_checks") if isinstance(d.get("software_checks"), dict) else {}
    hw_true = sum(1 for v in hw.values() if v is True)
    sw_true = sum(1 for v in sw.values() if v is True)
    if not (len(hw) == 12 and hw_true == 12):
        reasons.append(f"hardware_checks_true={hw_true}/{len(hw)} (need 12/12)")
    if not (len(sw) == 7 and sw_true == 7):
        reasons.append(f"software_checks_true={sw_true}/{len(sw)} (need 7/7)")
    qs = d.get("quorum_shadow") if isinstance(d.get("quorum_shadow"), dict) else (
        d.get("quorum") if isinstance(d.get("quorum"), dict) else {})
    appr = approvals(qs)
    green = qs.get("outcome") == "green" and qs.get("quorum_ok") is True and appr is not None and appr >= 2
    if not green:
        reasons.append(f"quorum outcome={qs.get('outcome')!r} quorum_ok={qs.get('quorum_ok')!r} approvals={appr!r}")
    modes = [str(qs.get(k)).lower() for k in ("mode", "enforcement_mode") if qs.get(k) is not None]
    enforcing = any(("enforc" in m) or m == "mandatory" for m in modes)
    if not enforcing:
        reasons.append(f"quorum_not_enforcing modes={modes!r}")
    return {
        "pass": not reasons,
        "reasons": reasons,
        "ok": d.get("ok"),
        "hardware_checks_true": f"{hw_true}/{len(hw)}",
        "software_checks_true": f"{sw_true}/{len(sw)}",
        "quorum_outcome": qs.get("outcome"),
        "quorum_ok": qs.get("quorum_ok"),
        "approvals": appr,
        "quorum_modes": modes,
        "active_generation": d.get("active_generation"),
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--file")
    ap.add_argument("--label", default="GRADE_GATE")
    a = ap.parse_args()
    try:
        raw = open(a.file, encoding="utf-8").read() if a.file else sys.stdin.read()
        d = json.loads(raw)
    except (OSError, ValueError) as exc:
        print(f"{a.label}=FAIL reason=grade_json_unavailable:{type(exc).__name__}")
        return 1
    r = evaluate(d)
    print(f"{a.label}={'PASS' if r['pass'] else 'FAIL'} ok={r.get('ok')} hw={r.get('hardware_checks_true')} "
          f"sw={r.get('software_checks_true')} quorum={r.get('quorum_outcome')} quorum_ok={r.get('quorum_ok')} "
          f"approvals={r.get('approvals')} modes={r.get('quorum_modes')} gen={r.get('active_generation')}")
    for x in r["reasons"]:
        print(f"  reason: {x}")
    return 0 if r["pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
