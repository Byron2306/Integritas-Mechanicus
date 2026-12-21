#!/usr/bin/env python3
"""Robust, fail-closed JSON readers for the Gen18 Phase 2 scripts.

Usage:
  arda-grade | gen18_phase2_json.py grade-quorum --label POST_CUSTODIA_QUORUM --require-2of2
  arda-grade | gen18_phase2_json.py grade-quorum --label POST_ROLLBACK_QUORUM
  arda-grade | gen18_phase2_json.py grade-summary
  gen18_phase2_json.py quorum-state --file /var/lib/arda/gen18/quorum_state_v1.json
  gen18_phase2_json.py portable-proofs --file /var/lib/arda/gen18/portable-proofs/portable-proofs-receipt.json
  <selftest json> | gen18_phase2_json.py r24c-selftest

Real live schema (root arda-grade, quorum_enforcement.enforce_on_grade_report):
  quorum_shadow.approvals        -> LIST of approving witness ids (may be absent)
  quorum_shadow.approvals_count  -> INT (may be absent)
  quorum_shadow.quorum_ok        -> BOOL
  quorum_shadow.outcome          -> "green" | "insufficient" | "missing" | ...
"""
from __future__ import annotations

import argparse
import json
import sys
from typing import Any, Dict, Optional, Tuple


def load_json(path: Optional[str]) -> Tuple[Optional[Any], Optional[str]]:
    try:
        raw = open(path, encoding="utf-8").read() if path else sys.stdin.read()
    except OSError as exc:
        return None, f"read_error:{type(exc).__name__}"
    if not raw.strip():
        return None, "empty_input"
    try:
        return json.loads(raw), None
    except json.JSONDecodeError as exc:
        return None, f"invalid_json:{exc.msg}"


def _as_int(v: Any) -> Optional[int]:
    if isinstance(v, bool) or v is None:
        return None
    if isinstance(v, int):
        return v
    if isinstance(v, float) and v.is_integer():
        return int(v)
    if isinstance(v, str) and v.strip().lstrip("-").isdigit():
        return int(v.strip())
    return None


def approval_count(qs: Dict[str, Any]) -> Tuple[Optional[int], str]:
    """Return (count, source). Never raises on None / list / str / missing."""
    n = _as_int(qs.get("approvals_count"))
    if n is not None:
        return n, "approvals_count"
    ap = qs.get("approvals")
    if isinstance(ap, (list, tuple, set)):
        return len(ap), "len(approvals)"
    n = _as_int(ap)
    if n is not None:
        return n, "approvals"
    w = qs.get("witnesses")
    if isinstance(w, dict):
        c = 0
        for v in w.values():
            if isinstance(v, dict) and v.get("status") == "counted" and v.get("decision") in ("approve", "approved", "yes"):
                c += 1
        return c, "counted_approve_witnesses"
    return None, "unknown"


def quorum_view(d: Any) -> Dict[str, Any]:
    if not isinstance(d, dict):
        return {"outcome": None, "status": None, "quorum_ok": None, "approvals": None, "approvals_source": "not_object",
                "distinct_domains": None, "mode": None, "enforcement_mode": None, "green_2of2": False}
    qs = d.get("quorum_shadow")
    if not isinstance(qs, dict):
        qs = d.get("quorum") if isinstance(d.get("quorum"), dict) else {}
    count, src = approval_count(qs)
    dd = qs.get("distinct_domains")
    dd_n = len(dd) if isinstance(dd, (list, tuple, set)) else _as_int(dd)
    outcome = qs.get("outcome")
    qok = qs.get("quorum_ok")
    green = (outcome == "green") and (qok is True) and (count is not None and count >= 2)
    # Older shadow-mode reports may omit quorum_ok; accept outcome green + >=2 approvals only if quorum_ok absent.
    if not green and outcome == "green" and "quorum_ok" not in qs and count is not None and count >= 2:
        green = True
    return {
        "outcome": outcome,
        "status": qs.get("status"),
        "quorum_ok": qok,
        "approvals": count,
        "approvals_source": src,
        "distinct_domains": dd_n,
        "mode": qs.get("mode"),
        "enforcement_mode": qs.get("enforcement_mode"),
        "green_2of2": bool(green),
    }


def fmt(v: Any) -> str:
    return "null" if v is None else str(v)


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("mode", choices=["grade-quorum", "grade-summary", "quorum-state", "portable-proofs", "r24c-selftest"])
    p.add_argument("--file", default=None)
    p.add_argument("--label", default="QUORUM")
    p.add_argument("--require-2of2", action="store_true")
    a = p.parse_args()

    d, err = load_json(a.file)
    if err is not None:
        print(f"  {a.label}: JSON_UNAVAILABLE ({err}) -> treated as NOT 2/2 green" if a.mode == "grade-quorum"
              else f"  {a.mode}: JSON_UNAVAILABLE ({err})")
        return 1 if (a.require_2of2 or a.mode == "r24c-selftest") else 0

    if a.mode == "grade-quorum":
        v = quorum_view(d)
        print(f"{a.label}: outcome={fmt(v['outcome'])} status={fmt(v['status'])} quorum_ok={fmt(v['quorum_ok'])} "
              f"approvals={fmt(v['approvals'])} (source={v['approvals_source']}) distinct_domains={fmt(v['distinct_domains'])} "
              f"mode={fmt(v['mode'])} enforcement_mode={fmt(v['enforcement_mode'])} green_2of2={v['green_2of2']}")
        if a.require_2of2 and not v["green_2of2"]:
            return 1
        return 0

    if a.mode == "grade-summary":
        dd = d if isinstance(d, dict) else {}
        v = quorum_view(d)
        hw = dd.get("hardware_checks") if isinstance(dd.get("hardware_checks"), dict) else {}
        sw = dd.get("software_checks") if isinstance(dd.get("software_checks"), dict) else {}
        hw_pass = sum(1 for x in hw.values() if x is True)
        sw_pass = sum(1 for x in sw.values() if x is True)
        print(f"  grade.ok={fmt(dd.get('ok'))} hardware_rooted_os_grade={fmt(dd.get('hardware_rooted_os_grade'))} "
              f"software_os_grade={fmt(dd.get('software_os_grade'))} gen={fmt(dd.get('active_generation'))} "
              f"manifest={fmt(dd.get('active_manifest_id'))}")
        print(f"  hardware_checks_true={hw_pass}/{len(hw)} software_checks_true={sw_pass}/{len(sw)}")
        print(f"  quorum.outcome={fmt(v['outcome'])} quorum_ok={fmt(v['quorum_ok'])} approvals={fmt(v['approvals'])} "
              f"distinct_domains={fmt(v['distinct_domains'])} mode={fmt(v['mode'])} green_2of2={v['green_2of2']}")
        fails = dd.get("failures")
        if isinstance(fails, list) and fails:
            print(f"  failures={fails}")
        return 0

    dd = d if isinstance(d, dict) else {}
    if a.mode == "quorum-state":
        print(f"  quorum_state_v1: outcome={fmt(dd.get('quorum_outcome'))} approvals={fmt(dd.get('approvals'))} "
              f"c_abi_verified={fmt(dd.get('c_abi_verified'))} c_abi_rc={fmt(dd.get('c_abi_rc'))} reason={fmt(dd.get('c_abi_reason'))} "
              f"writer_rc={fmt(dd.get('writer_rc'))}")
        return 0
    if a.mode == "portable-proofs":
        print(f"  eat_export_rc={fmt(dd.get('eat_export_rc'))} eat_verify_ok={fmt(dd.get('eat_verify_ok'))} "
              f"tlog_tiles={fmt(dd.get('tlog_tiles_status'))} cf_rekor_spend={fmt(dd.get('cf_rekor_spend'))}")
        return 0
    if a.mode == "r24c-selftest":
        print(f"  ok={fmt(dd.get('ok'))} elapsed_ms={fmt(dd.get('elapsed_ms'))} checks={json.dumps(dd.get('checks'), sort_keys=True)}")
        return 0 if dd.get("ok") is True else 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
