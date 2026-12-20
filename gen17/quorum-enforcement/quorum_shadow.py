"""Shadow/live/mandatory-enforcement quorum evaluator for valinor_os_grade_live.py (gen17, v3).

Drop-in upgrade over gen16 quorum_shadow.v2:
  * When /etc/arda/quorum/enforcement.json exists, delegates to
    quorum_enforcement.enforce_on_grade_report(...) with strict fail-closed
    semantics.
  * When enforcement.json is NOT present, preserves gen16 v2 shadow-mode.json
    behavior byte-for-byte.
  * Preserves attach_boot_transparency and atomic latest.json persistence.
"""
from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

try:
    from . import verdict_quorum as vq
except ImportError:
    import verdict_quorum as vq

try:
    from . import quorum_enforcement as qe
except ImportError:
    import quorum_enforcement as qe

DEFAULT_POLICY_DIR = Path("/etc/arda/quorum")
DEFAULT_STATE_DIR = Path("/var/lib/arda/quorum-shadow")
DEFAULT_TRANSPARENCY_DIR = Path("/var/lib/arda/transparency")
BOOT_ID_PATH = Path("/proc/sys/kernel/random/boot_id")
SLH_SCHEME = qe.SLH_SCHEME
SLH_SPKI_PREFIX = qe.SLH_SPKI_PREFIX
MODES = ("shadow", "live", "enforcing", "mandatory")
VERSION = "quorum_shadow.v3"


def _read_json(path: Path) -> Optional[Dict[str, Any]]:
    if not path.is_file():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def slh_dsa_sha2_192s_verify(pub: bytes, msg: bytes, sig: bytes) -> bool:
    return qe.slh_dsa_sha2_192s_verify(pub, msg, sig)


def quorum_verifiers() -> Dict[str, Any]:
    return qe.default_live_verifiers()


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
    result["certificate_sha256"] = cert.get("certificate_digest") or cert.get("certificate_sha256")
    result["certificate"] = cert
    return result


def _age_s(ts: Optional[str], now: datetime) -> Optional[int]:
    if not ts:
        return None
    try:
        return int((now - vq.parse_time(ts)).total_seconds())
    except Exception:
        return None


def evaluate_live(
    mode: str,
    cfg: Dict[str, Any],
    *,
    policy_dir: Path = DEFAULT_POLICY_DIR,
    state_dir: Path = DEFAULT_STATE_DIR,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    now = now or datetime.now(timezone.utc)
    tier = cfg.get("tier", "routine")
    result: Dict[str, Any] = {
        "mode": mode,
        "tier": tier,
        "evaluator": VERSION,
        "evaluated_at": vq.fmt_time(now),
        "never_alters_verdict": mode != "enforcing",
        "altered_verdict": False,
        "quorum_ok": False,
    }
    pol = _read_json(policy_dir / f"policy-{tier}.json")
    if not pol:
        result["status"] = "policy_missing"
        return result
    pin_path = policy_dir / f"policy-{tier}.sha256"
    actual_sha = vq.policy_sha256(pol)
    pinned_sha = pin_path.read_text(encoding="utf-8").strip() if pin_path.is_file() else ""
    pin_ok = bool(pinned_sha) and actual_sha == pinned_sha
    result.update(
        policy_id=pol.get("policy_id"),
        policy_sha256=actual_sha,
        policy_pin_verified=pin_ok,
        k=pol.get("k"),
        n=len(pol.get("witnesses") or []),
    )
    if not pin_ok:
        result["status"] = "policy_pin_mismatch"
        return result

    enrolled = {w["witness_id"]: w for w in pol.get("witnesses") or []}
    witnesses: Dict[str, Dict[str, Any]] = {
        wid: {
            "status": "missing",
            "decision": None,
            "sig_scheme": w.get("sig_scheme"),
            "failure_domain": w.get("failure_domain"),
        }
        for wid, w in enrolled.items()
    }
    result["witnesses"] = witnesses

    req = _read_json(state_dir / "latest-request.json")
    votes_raw = _read_json(state_dir / "latest-votes.json")
    if not req or not isinstance(votes_raw, dict) or not isinstance(votes_raw.get("votes"), list):
        result["status"] = "awaiting_votes"
        result["votes_seen"] = 0
        return result

    votes: List[Any] = votes_raw["votes"]
    result["votes_seen"] = len(votes)
    result["round_id"] = (req.get("round") or {}).get("round_id")
    result["boot_id"] = votes_raw.get("boot_id") or req.get("boot_id")
    result["collected_at"] = votes_raw.get("collected_at")
    result["collector"] = votes_raw.get("collector")
    if isinstance(votes_raw.get("witness_errors"), dict):
        for wid, err in votes_raw["witness_errors"].items():
            if wid in witnesses:
                witnesses[wid]["collector_error"] = str(err)[:200]

    cert = vq.grade_quorum(req, votes, pol, now=now, verifiers=quorum_verifiers())
    by_sha = {}
    for v in votes:
        if isinstance(v, dict):
            try:
                by_sha[vq.vote_sha256(v)] = v
            except Exception:
                pass
    counted = {c["witness_id"]: c for c in cert.get("counted_votes") or []}
    invalid: Dict[str, List[str]] = {}
    for item in cert.get("invalid") or []:
        invalid.setdefault(item.get("witness_id"), []).append(item.get("reason"))
    for wid in enrolled:
        w = witnesses[wid]
        if wid in counted:
            c = counted[wid]
            v = by_sha.get(c.get("vote_sha256")) or {}
            w.update(
                status="counted",
                decision=c.get("decision"),
                vote_sha256=c.get("vote_sha256"),
                issued_at=v.get("issued_at"),
                expires_at=v.get("expires_at"),
                vote_age_s=_age_s(v.get("issued_at"), now),
                failed_checks=[x.get("name") for x in (v.get("checks") or []) if x.get("result") == "fail"],
            )
        elif wid in (cert.get("equivocating") or []):
            w["status"] = "equivocating"
        elif wid in invalid:
            w.update(status="invalid", reasons=invalid[wid])
    approvals = cert.get("approvals") or []
    result.update(
        status="evaluated",
        outcome=cert.get("outcome"),
        approvals=approvals,
        approvals_count=len(approvals),
        rejects=cert.get("rejects") or [],
        abstains=cert.get("abstains") or [],
        invalid=cert.get("invalid") or [],
        equivocating=cert.get("equivocating") or [],
        distinct_domains=cert.get("distinct_domains") or [],
        reasons=cert.get("reasons") or [],
        certificate_sha256=cert.get("certificate_digest"),
        quorum_ok=cert.get("outcome") == "green",
    )
    ages = [w["vote_age_s"] for w in witnesses.values() if isinstance(w.get("vote_age_s"), int)]
    result["oldest_counted_vote_age_s"] = max(ages) if ages else None
    return result


def evaluate(
    *,
    policy_dir: Path = DEFAULT_POLICY_DIR,
    state_dir: Path = DEFAULT_STATE_DIR,
    boot_id_path: Path = BOOT_ID_PATH,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    enf_path = policy_dir / "enforcement.json"
    if enf_path.exists():
        return qe.evaluate_mandatory_quorum(
            config_path=enf_path,
            policy_dir=policy_dir,
            state_dir=state_dir,
            boot_id_path=boot_id_path,
            now=now,
        )
    cfg = _read_json(policy_dir / "shadow-mode.json")
    mode = (cfg or {}).get("mode")
    if mode in ("live", "enforcing"):
        return evaluate_live(mode, cfg, policy_dir=policy_dir, state_dir=state_dir, now=now)
    return evaluate_shadow(policy_dir=policy_dir, state_dir=state_dir, now=now)


def read_boot_transparency(
    *,
    transparency_dir: Path = DEFAULT_TRANSPARENCY_DIR,
    boot_id: Optional[str] = None,
) -> Dict[str, Any]:
    out: Dict[str, Any] = {"status": "not_anchored", "verified": False}
    try:
        boot_id = boot_id or BOOT_ID_PATH.read_text(encoding="utf-8").strip()
        out["boot_id"] = boot_id
        path = transparency_dir / f"boot-{boot_id}.json"
        rec = _read_json(path)
        if not rec:
            return out
        commitment = rec.get("commitment") or {}
        digest_ok = (
            isinstance(commitment, dict)
            and commitment.get("boot_id") == boot_id
            and rec.get("commitment_sha256") == hashlib.sha256(vq.canonical(commitment)).hexdigest()
        )
        receipt = rec.get("receipt") or {}
        verified = bool(digest_ok and rec.get("verified") is True and receipt.get("log_index") is not None)
        out.update(
            status="anchored" if verified else "receipt_unverified",
            verified=verified,
            commitment_sha256=rec.get("commitment_sha256"),
            rekor_log_index=receipt.get("log_index"),
            rekor_uuid=receipt.get("uuid"),
            rekor_log=receipt.get("log"),
            anchored_at=rec.get("anchored_at"),
            anchor_method=rec.get("anchor_method"),
            receipt_path=str(path),
        )
    except Exception as exc:
        out.update(status="error", error=type(exc).__name__, verified=False)
    return out


def _persist_latest(state_dir: Path, shadow: Dict[str, Any]) -> None:
    try:
        if state_dir.is_dir() and os.access(state_dir, os.W_OK):
            tmp = state_dir / f".latest.json.tmp.{os.getpid()}"
            tmp.write_text(json.dumps(shadow, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            os.replace(tmp, state_dir / "latest.json")
    except Exception:
        pass


def attach_quorum_shadow(
    report: Dict[str, Any],
    *,
    policy_dir: Path = DEFAULT_POLICY_DIR,
    state_dir: Path = DEFAULT_STATE_DIR,
    boot_id_path: Path = BOOT_ID_PATH,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Attach report['quorum_shadow']. Enforces fail-closed when enforcement.json is present."""
    enf_path = policy_dir / "enforcement.json"
    if enf_path.exists():
        shadow = qe.enforce_on_grade_report(
            report,
            config_path=enf_path,
            policy_dir=policy_dir,
            state_dir=state_dir,
            boot_id_path=boot_id_path,
            now=now,
        )
        _persist_latest(state_dir, shadow)
        return shadow

    try:
        shadow = evaluate(policy_dir=policy_dir, state_dir=state_dir, boot_id_path=boot_id_path, now=now)
    except Exception as exc:
        shadow = {
            "mode": "shadow",
            "status": "shadow_error",
            "error": f"{type(exc).__name__}: {exc}",
            "altered_verdict": False,
        }
    if shadow.get("mode") == "enforcing" and shadow.get("quorum_ok") is not True:
        reason = shadow.get("outcome") or shadow.get("status") or "unknown"
        failures = report.get("failures")
        if not isinstance(failures, list):
            failures = []
            report["failures"] = failures
        failures.append(f"routine_quorum_not_green:{reason}")
        report["ok"] = False
        if "hardware_rooted_os_grade" in report:
            report["hardware_rooted_os_grade"] = False
        shadow["altered_verdict"] = True
    report["quorum_shadow"] = shadow
    _persist_latest(state_dir, shadow)
    return shadow


def attach_boot_transparency(
    report: Dict[str, Any],
    *,
    transparency_dir: Path = DEFAULT_TRANSPARENCY_DIR,
) -> Dict[str, Any]:
    """Attach report['boot_transparency'] (informational; never alters the verdict)."""
    try:
        bt = read_boot_transparency(transparency_dir=transparency_dir)
    except Exception as exc:
        bt = {"status": "error", "verified": False, "error": type(exc).__name__}
    report["boot_transparency"] = bt
    return bt
