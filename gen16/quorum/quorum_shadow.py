"""Shadow-mode quorum evaluator for valinor_os_grade_live.py.

Records quorum policy pin status and evaluates any staged votes in /var/lib/arda/quorum-shadow/
WITHOUT ever modifying report["ok"], report["failures"], or the grader exit code.
"""
from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

try:
    from . import verdict_quorum as vq  # installed alongside grader in backend/services/
except ImportError:
    import verdict_quorum as vq  # local repo / unit test import

DEFAULT_POLICY_DIR = Path("/etc/arda/quorum")
DEFAULT_STATE_DIR = Path("/var/lib/arda/quorum-shadow")


def _read_json(path: Path) -> Optional[Dict[str, Any]]:
    if not path.is_file():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def evaluate_shadow(
    *,
    policy_dir: Path = DEFAULT_POLICY_DIR,
    state_dir: Path = DEFAULT_STATE_DIR,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    now = now or datetime.now(timezone.utc)
    cfg = _read_json(policy_dir / "shadow-mode.json")
    if not cfg or cfg.get("mode") != "shadow":
        return {"mode": "disabled", "altered_verdict": False}

    tier = cfg.get("tier", "routine")
    pol_path = policy_dir / f"policy-{tier}.json"
    pin_path = policy_dir / f"policy-{tier}.sha256"
    pol = _read_json(pol_path)
    if not pol:
        return {"mode": "shadow", "tier": tier, "status": "policy_missing", "altered_verdict": False}

    actual_sha = vq.policy_sha256(pol)
    pinned_sha = pin_path.read_text(encoding="utf-8").strip() if pin_path.is_file() else ""
    pin_ok = bool(pinned_sha) and (actual_sha == pinned_sha)

    result: Dict[str, Any] = {
        "mode": "shadow",
        "tier": tier,
        "policy_id": pol.get("policy_id"),
        "policy_sha256": actual_sha,
        "policy_pin_verified": pin_ok,
        "evaluated_at": vq.fmt_time(now),
        "altered_verdict": False,
    }
    if not pin_ok:
        result["status"] = "policy_pin_mismatch"
        return result

    req = _read_json(state_dir / "latest-request.json")
    votes_raw = _read_json(state_dir / "latest-votes.json")
    if not req or not isinstance(votes_raw, dict) or not isinstance(votes_raw.get("votes"), list):
        result["status"] = "awaiting_votes"
        result["votes_seen"] = 0
        return result

    cert = vq.grade_quorum(req, votes_raw["votes"], pol, now=now)
    result["status"] = "evaluated"
    result["outcome"] = cert.get("outcome")
    result["approvals"] = len(cert.get("approvals") or [])
    result["rejects"] = len(cert.get("rejects") or [])
    result["dropped"] = len(cert.get("dropped") or [])
    result["certificate_sha256"] = cert.get("certificate_sha256")
    result["certificate"] = cert
    return result


def attach_quorum_shadow(
    report: Dict[str, Any],
    *,
    policy_dir: Path = DEFAULT_POLICY_DIR,
    state_dir: Path = DEFAULT_STATE_DIR,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Attach report['quorum_shadow'] in shadow mode. Never mutates report['ok'] or report['failures']."""
    try:
        shadow = evaluate_shadow(policy_dir=policy_dir, state_dir=state_dir, now=now)
    except Exception as exc:
        shadow = {
            "mode": "shadow",
            "status": "shadow_error",
            "error": f"{type(exc).__name__}: {exc}",
            "altered_verdict": False,
        }
    report["quorum_shadow"] = shadow
    try:
        if state_dir.is_dir() and os.access(state_dir, os.W_OK):
            tmp = state_dir / f".latest.json.tmp.{os.getpid()}"
            tmp.write_text(json.dumps(shadow, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            os.replace(tmp, state_dir / "latest.json")
    except Exception:
        pass
    return shadow
