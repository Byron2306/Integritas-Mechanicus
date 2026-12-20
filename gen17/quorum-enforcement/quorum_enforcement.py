"""Mandatory Production Quorum Enforcement for ARDA (gen17 under gen16).

Evaluates routine quorum state against a pinned enforcement config
(/etc/arda/quorum/enforcement.json, schema arda.quorum.enforcement_config.v1)
and enforces fail-closed gating on:
  1. arda-grade (enforce_on_grade_report), and
  2. arda-sophia-foedus-refresh.service (evaluate_foedus_refresh_gate).

Design invariants:
  * Fail-closed: if enforcement.json is corrupt, invalid, or an internal error
    occurs during mandatory enforcement, the verdict is forced ok=False and
    FOEDUS projection refresh is refused.
  * Pinning: routine policy file must match both policy-<tier>.sha256 and the
    pinned_policy_id / pinned_policy_sha256 in enforcement.json.
  * Boot binding: when require_boot_id_match is true, the quorum round
    boot_id must match the live kernel boot ID (/proc/sys/kernel/random/boot_id).
  * Freshness & quorum thresholds: counted approvals must be within
    max_vote_age_s, free of signed reject vetoes, and meet both
    min_approvals and min_distinct_domains.
  * Shadow compatibility: mode "shadow" preserves legacy non-altering behavior.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple


def _import_verdict_quorum():
    try:
        from . import verdict_quorum as _vq  # installed in backend/services/
        return _vq
    except ImportError:
        pass
    try:
        import verdict_quorum as _vq  # installed in quorum-live/ or on PYTHONPATH
        return _vq
    except ImportError:
        pass
    # Repo fallback: gen17/quorum-enforcement -> gen16/quorum
    repo_quorum = Path(__file__).resolve().parents[2] / "gen16" / "quorum"
    if repo_quorum.is_dir():
        s = str(repo_quorum)
        if s not in sys.path:
            sys.path.append(s)
        import verdict_quorum as _vq
        return _vq
    raise ImportError("Unable to locate verdict_quorum module")


vq = _import_verdict_quorum()

SCHEMA_ENFORCEMENT_CONFIG = "arda.quorum.enforcement_config.v1"
SCHEMA_FOEDUS_GATE = "arda.foedus.quorum_gate.v1"
ENFORCEMENT_MODES = ("mandatory", "shadow")
VERSION = "quorum_enforcement.v1"

DEFAULT_POLICY_DIR = Path("/etc/arda/quorum")
DEFAULT_STATE_DIR = Path("/var/lib/arda/quorum-shadow")
DEFAULT_CONFIG_PATH = DEFAULT_POLICY_DIR / "enforcement.json"
DEFAULT_BOOT_ID_PATH = Path("/proc/sys/kernel/random/boot_id")

SLH_SCHEME = "slh-dsa-sha2-192s"
SLH_SPKI_PREFIX = bytes.fromhex("3040300b0609608648016503040316033100")

VerifierMap = Dict[str, Callable[[bytes, bytes, bytes], bool]]


def slh_dsa_sha2_192s_verify(pub: bytes, msg: bytes, sig: bytes) -> bool:
    """Verify an SLH-DSA-SHA2-192s signature using system OpenSSL (>= 3.5)."""
    if not isinstance(pub, bytes) or len(pub) != 66 or not pub.startswith(SLH_SPKI_PREFIX):
        return False
    if not isinstance(sig, bytes) or len(sig) != 16224 or not isinstance(msg, bytes) or not msg:
        return False
    openssl = shutil.which("openssl") or "/usr/bin/openssl"
    try:
        with tempfile.TemporaryDirectory(prefix="arda-slh-verify-") as d:
            kp, mp, sp = (os.path.join(d, n) for n in ("key.der", "msg", "sig"))
            Path(kp).write_bytes(pub)
            Path(mp).write_bytes(msg)
            Path(sp).write_bytes(sig)
            r = subprocess.run(
                [
                    openssl, "pkeyutl", "-verify", "-pubin", "-keyform", "DER",
                    "-inkey", kp, "-rawin", "-in", mp, "-sigfile", sp,
                ],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=20,
                env={"PATH": os.defpath, "OPENSSL_CONF": "/dev/null"},
            )
            return r.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def default_live_verifiers() -> VerifierMap:
    return {SLH_SCHEME: slh_dsa_sha2_192s_verify}


def _read_json_strict(path: Path) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    if not path.is_file():
        return None, "file_missing"
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        return None, f"read_error:{type(exc).__name__}"
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, ValueError) as exc:
        return None, f"json_corrupt:{type(exc).__name__}"
    if not isinstance(data, dict):
        return None, "not_json_object"
    return data, None


def _read_boot_id(boot_id_path: Path) -> Tuple[Optional[str], Optional[str]]:
    if not boot_id_path.is_file():
        return None, "boot_id_missing"
    try:
        val = boot_id_path.read_text(encoding="utf-8").strip()
    except OSError as exc:
        return None, f"boot_id_read_error:{type(exc).__name__}"
    if not val:
        return None, "boot_id_empty"
    return val, None


def _is_hex_sha256(s: Any) -> bool:
    return isinstance(s, str) and len(s) == 64 and all(c in "0123456789abcdef" for c in s)


def validate_enforcement_config(cfg: Dict[str, Any]) -> List[str]:
    """Return list of validation errors; empty list means valid."""
    errs: List[str] = []
    if cfg.get("schema") != SCHEMA_ENFORCEMENT_CONFIG:
        errs.append("invalid_schema")
    mode = cfg.get("mode")
    if mode not in ENFORCEMENT_MODES:
        errs.append("invalid_mode")
    if not isinstance(cfg.get("fail_closed"), bool):
        errs.append("invalid_fail_closed")
    elif mode == "mandatory" and cfg.get("fail_closed") is not True:
        errs.append("mandatory_requires_fail_closed_true")
    if not isinstance(cfg.get("enforce_on_grade"), bool):
        errs.append("invalid_enforce_on_grade")
    if not isinstance(cfg.get("enforce_on_foedus_refresh"), bool):
        errs.append("invalid_enforce_on_foedus_refresh")
    tier = cfg.get("required_tier")
    if not isinstance(tier, str) or not tier.strip():
        errs.append("invalid_required_tier")
    pid = cfg.get("pinned_policy_id")
    if not isinstance(pid, str) or not pid.strip():
        errs.append("invalid_pinned_policy_id")
    if not _is_hex_sha256(cfg.get("pinned_policy_sha256")):
        errs.append("invalid_pinned_policy_sha256")
    for int_field in ("max_vote_age_s", "min_approvals", "min_distinct_domains"):
        v = cfg.get(int_field)
        if not isinstance(v, int) or isinstance(v, bool) or v < 1:
            errs.append(f"invalid_{int_field}")
    if not isinstance(cfg.get("require_boot_id_match"), bool):
        errs.append("invalid_require_boot_id_match")
    return errs


def load_enforcement_config(
    config_path: Path = DEFAULT_CONFIG_PATH,
) -> Tuple[Optional[Dict[str, Any]], Optional[str], List[str]]:
    """Load and validate enforcement.json.

    Returns (cfg, error_code, error_details).
    If file does not exist, returns (None, "config_missing", ["file_missing"]).
    If file is corrupt or fails schema validation, returns (None, "config_corrupt", [...]).
    """
    raw, read_err = _read_json_strict(config_path)
    if read_err == "file_missing":
        return None, "config_missing", ["file_missing"]
    if read_err is not None or raw is None:
        return None, "config_corrupt", [read_err or "read_error"]
    val_errs = validate_enforcement_config(raw)
    if val_errs:
        return None, "config_corrupt", val_errs
    return raw, None, []


def _age_s(ts: Optional[str], now: datetime) -> Optional[int]:
    if not ts:
        return None
    try:
        return int((now - vq.parse_time(ts)).total_seconds())
    except Exception:
        return None


def _fail_closed_result(
    *,
    now: datetime,
    reason: str,
    status: str,
    details: Optional[List[str]] = None,
    tier: str = "routine",
    mode: str = "mandatory",
    enforced: bool = True,
    enforce_on_grade: bool = True,
    enforce_on_foedus_refresh: bool = True,
) -> Dict[str, Any]:
    return {
        "mode": "enforcing" if mode == "mandatory" else mode,
        "enforcement_mode": mode,
        "enforced": enforced,
        "enforce_on_grade": enforce_on_grade,
        "enforce_on_foedus_refresh": enforce_on_foedus_refresh,
        "fail_closed": True,
        "never_alters_verdict": not enforced,
        "altered_verdict": False,
        "evaluator": VERSION,
        "evaluated_at": vq.fmt_time(now),
        "tier": tier,
        "status": status,
        "outcome": "fail_closed",
        "quorum_ok": False,
        "enforcement_reason": reason,
        "reasons": list(details or [reason]),
    }


def evaluate_mandatory_quorum(
    *,
    config_path: Path = DEFAULT_CONFIG_PATH,
    policy_dir: Path = DEFAULT_POLICY_DIR,
    state_dir: Path = DEFAULT_STATE_DIR,
    boot_id_path: Path = DEFAULT_BOOT_ID_PATH,
    live_boot_id: Optional[str] = None,
    now: Optional[datetime] = None,
    verifiers: Optional[VerifierMap] = None,
) -> Dict[str, Any]:
    """Evaluate routine quorum under enforcement.json rules (fail-closed)."""
    now = now or datetime.now(timezone.utc)
    cfg, cfg_err, cfg_details = load_enforcement_config(config_path)
    if cfg_err is not None or cfg is None:
        return _fail_closed_result(
            now=now,
            reason=cfg_err or "config_corrupt",
            status=cfg_err or "config_corrupt",
            details=cfg_details,
        )

    mode = cfg["mode"]
    is_mandatory = mode == "mandatory"
    tier = cfg["required_tier"]
    enforce_grade = bool(is_mandatory and cfg["enforce_on_grade"])
    enforce_foedus = bool(is_mandatory and cfg["enforce_on_foedus_refresh"])

    result: Dict[str, Any] = {
        "mode": "enforcing" if is_mandatory else "shadow",
        "enforcement_mode": mode,
        "enforced": is_mandatory,
        "enforce_on_grade": enforce_grade,
        "enforce_on_foedus_refresh": enforce_foedus,
        "fail_closed": bool(cfg["fail_closed"]),
        "never_alters_verdict": not is_mandatory,
        "altered_verdict": False,
        "evaluator": VERSION,
        "evaluated_at": vq.fmt_time(now),
        "tier": tier,
        "quorum_ok": False,
        "enforcement_reason": "invalid",
        "reasons": [],
    }

    # 1. Policy file & pin verification
    pol_path = policy_dir / f"policy-{tier}.json"
    pin_path = policy_dir / f"policy-{tier}.sha256"
    pol, pol_err = _read_json_strict(pol_path)
    if pol_err is not None or pol is None:
        result["status"] = "policy_missing" if pol_err == "file_missing" else "policy_corrupt"
        result["outcome"] = "policy_error"
        result["enforcement_reason"] = "policy_mismatch"
        result["reasons"] = [f"policy_file:{pol_err}"]
        return result

    actual_sha = vq.policy_sha256(pol)
    pinned_file_sha = pin_path.read_text(encoding="utf-8").strip() if pin_path.is_file() else ""
    pin_file_ok = bool(pinned_file_sha) and (actual_sha == pinned_file_sha)
    pin_cfg_sha_ok = actual_sha == cfg["pinned_policy_sha256"]
    pin_cfg_id_ok = pol.get("policy_id") == cfg["pinned_policy_id"]
    pin_ok = pin_file_ok and pin_cfg_sha_ok and pin_cfg_id_ok

    result.update(
        policy_id=pol.get("policy_id"),
        policy_sha256=actual_sha,
        pinned_policy_id=cfg["pinned_policy_id"],
        pinned_policy_sha256=cfg["pinned_policy_sha256"],
        policy_pin_verified=pin_ok,
        k=pol.get("k"),
        n=len(pol.get("witnesses") or []),
    )
    if not pin_ok:
        pin_reasons: List[str] = []
        if not pin_file_ok:
            pin_reasons.append("policy_sha256_file_mismatch")
        if not pin_cfg_sha_ok:
            pin_reasons.append("enforcement_pinned_policy_sha256_mismatch")
        if not pin_cfg_id_ok:
            pin_reasons.append("enforcement_pinned_policy_id_mismatch")
        result["status"] = "policy_mismatch"
        result["outcome"] = "policy_mismatch"
        result["enforcement_reason"] = "policy_mismatch"
        result["reasons"] = pin_reasons
        return result

    # 2. Witness roster scaffold
    enrolled = {w["witness_id"]: w for w in pol.get("witnesses") or [] if isinstance(w, dict) and w.get("witness_id")}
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

    # 3. Quorum state files (latest-request.json & latest-votes.json)
    req, req_err = _read_json_strict(state_dir / "latest-request.json")
    votes_raw, votes_err = _read_json_strict(state_dir / "latest-votes.json")
    if req_err is not None or votes_err is not None or req is None or votes_raw is None:
        result["status"] = "missing"
        result["outcome"] = "missing"
        result["votes_seen"] = 0
        result["enforcement_reason"] = "missing"
        result["reasons"] = [
            r for r in (f"request:{req_err}" if req_err else None, f"votes:{votes_err}" if votes_err else None) if r
        ]
        return result

    votes = votes_raw.get("votes")
    if not isinstance(votes, list):
        result["status"] = "invalid"
        result["outcome"] = "invalid"
        result["votes_seen"] = 0
        result["enforcement_reason"] = "invalid"
        result["reasons"] = ["votes_not_a_list"]
        return result

    result["votes_seen"] = len(votes)
    result["round_id"] = (req.get("round") or {}).get("round_id")
    state_boot_id = votes_raw.get("boot_id") or req.get("boot_id")
    req_boot_id = req.get("boot_id")
    votes_boot_id = votes_raw.get("boot_id")
    result["boot_id"] = state_boot_id
    result["collected_at"] = votes_raw.get("collected_at")
    result["collector"] = votes_raw.get("collector")
    if isinstance(votes_raw.get("witness_errors"), dict):
        for wid, err in votes_raw["witness_errors"].items():
            if wid in witnesses:
                witnesses[wid]["collector_error"] = str(err)[:200]

    # 4. Boot ID binding check (cross-boot replay prevention)
    if cfg["require_boot_id_match"]:
        if live_boot_id is not None:
            actual_boot_id = live_boot_id.strip()
            bid_err = None if actual_boot_id else "boot_id_empty"
        else:
            actual_boot_id, bid_err = _read_boot_id(boot_id_path)
        result["live_boot_id"] = actual_boot_id
        boot_mismatches: List[str] = []
        if bid_err is not None or not actual_boot_id:
            boot_mismatches.append(bid_err or "live_boot_id_unavailable")
        if not state_boot_id:
            boot_mismatches.append("quorum_state_missing_boot_id")
        if req_boot_id is not None and actual_boot_id and req_boot_id != actual_boot_id:
            boot_mismatches.append("request_boot_id_mismatch")
        if votes_boot_id is not None and actual_boot_id and votes_boot_id != actual_boot_id:
            boot_mismatches.append("votes_boot_id_mismatch")
        if state_boot_id and actual_boot_id and state_boot_id != actual_boot_id:
            if "request_boot_id_mismatch" not in boot_mismatches and "votes_boot_id_mismatch" not in boot_mismatches:
                boot_mismatches.append("state_boot_id_mismatch")
        if boot_mismatches:
            result["status"] = "boot_id_mismatch"
            result["outcome"] = "boot_id_mismatch"
            result["enforcement_reason"] = "boot_id_mismatch"
            result["reasons"] = boot_mismatches
            return result

    # 5. Cryptographic & quorum grading
    active_verifiers = verifiers if verifiers is not None else default_live_verifiers()
    cert = vq.grade_quorum(req, votes, pol, now=now, verifiers=active_verifiers)

    by_sha: Dict[str, Dict[str, Any]] = {}
    for v in votes:
        if isinstance(v, dict):
            try:
                by_sha[vq.vote_sha256(v)] = v
            except Exception:
                pass

    counted = {c["witness_id"]: c for c in cert.get("counted_votes") or []}
    invalid_by_wid: Dict[str, List[str]] = {}
    for item in cert.get("invalid") or []:
        invalid_by_wid.setdefault(item.get("witness_id"), []).append(item.get("reason"))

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
        elif wid in invalid_by_wid:
            w.update(status="invalid", reasons=invalid_by_wid[wid])

    approvals = list(cert.get("approvals") or [])
    rejects = list(cert.get("rejects") or [])
    distinct_domains = list(cert.get("distinct_domains") or [])
    cert_outcome = cert.get("outcome") or "invalid"
    cert_reasons = list(cert.get("reasons") or [])

    ages = [w["vote_age_s"] for w in witnesses.values() if isinstance(w.get("vote_age_s"), int)]
    oldest_age = max(ages) if ages else None
    max_vote_age_s = int(cfg["max_vote_age_s"])
    approval_ages = [
        witnesses[wid]["vote_age_s"]
        for wid in approvals
        if wid in witnesses and isinstance(witnesses[wid].get("vote_age_s"), int)
    ]
    oldest_approval_age = max(approval_ages) if approval_ages else None

    result.update(
        status="evaluated",
        outcome=cert_outcome,
        approvals=approvals,
        approvals_count=len(approvals),
        rejects=rejects,
        abstains=list(cert.get("abstains") or []),
        invalid=list(cert.get("invalid") or []),
        equivocating=list(cert.get("equivocating") or []),
        distinct_domains=distinct_domains,
        reasons=cert_reasons,
        certificate_sha256=cert.get("certificate_digest"),
        oldest_counted_vote_age_s=oldest_age,
    )

    # 6. Enforcement classification (strictly fail-closed)
    invalid_reasons = {str(item.get("reason", "")) for item in (cert.get("invalid") or []) if isinstance(item, dict)}

    if cert_outcome == "contested" or len(rejects) > 0:
        result["quorum_ok"] = False
        result["enforcement_reason"] = "contested"
        if "reject_veto" not in result["reasons"]:
            result["reasons"].append("reject_veto")
        return result

    if oldest_approval_age is not None and oldest_approval_age > max_vote_age_s:
        result["quorum_ok"] = False
        result["outcome"] = "stale"
        result["enforcement_reason"] = "stale"
        result["reasons"].append(f"vote_age_exceeded:{oldest_approval_age}>{max_vote_age_s}")
        return result

    if cert_outcome != "green":
        result["quorum_ok"] = False
        if any("expired" in r for r in invalid_reasons) or any(
            "expired" in str(r) for r in cert_reasons
        ):
            result["enforcement_reason"] = "stale"
        elif len(approvals) < int(cfg["min_approvals"]) or len(distinct_domains) < int(cfg["min_distinct_domains"]):
            result["enforcement_reason"] = "insufficient"
        else:
            result["enforcement_reason"] = "invalid"
        return result

    # Double-check enforcement config thresholds even when cert_outcome == "green"
    if len(approvals) < int(cfg["min_approvals"]):
        result["quorum_ok"] = False
        result["outcome"] = "insufficient"
        result["enforcement_reason"] = "insufficient"
        result["reasons"].append(f"approvals_below_min:{len(approvals)}<{cfg['min_approvals']}")
        return result

    if len(distinct_domains) < int(cfg["min_distinct_domains"]):
        result["quorum_ok"] = False
        result["outcome"] = "insufficient"
        result["enforcement_reason"] = "insufficient"
        result["reasons"].append(f"distinct_domains_below_min:{len(distinct_domains)}<{cfg['min_distinct_domains']}")
        return result

    result["quorum_ok"] = True
    result["enforcement_reason"] = "green"
    return result


def enforce_on_grade_report(
    report: Dict[str, Any],
    *,
    config_path: Path = DEFAULT_CONFIG_PATH,
    policy_dir: Path = DEFAULT_POLICY_DIR,
    state_dir: Path = DEFAULT_STATE_DIR,
    boot_id_path: Path = DEFAULT_BOOT_ID_PATH,
    live_boot_id: Optional[str] = None,
    now: Optional[datetime] = None,
    verifiers: Optional[VerifierMap] = None,
) -> Dict[str, Any]:
    """Attach report['quorum_shadow'] and enforce fail-closed grading when mandatory."""
    now = now or datetime.now(timezone.utc)
    try:
        res = evaluate_mandatory_quorum(
            config_path=config_path,
            policy_dir=policy_dir,
            state_dir=state_dir,
            boot_id_path=boot_id_path,
            live_boot_id=live_boot_id,
            now=now,
            verifiers=verifiers,
        )
    except Exception as exc:
        res = _fail_closed_result(
            now=now,
            reason="internal_error",
            status="enforcement_error",
            details=[f"{type(exc).__name__}: {exc}"],
        )

    if res.get("enforced") is True and res.get("enforce_on_grade") is True:
        if res.get("quorum_ok") is not True:
            reason = res.get("enforcement_reason") or res.get("outcome") or res.get("status") or "unknown"
            failures = report.get("failures")
            if not isinstance(failures, list):
                failures = []
                report["failures"] = failures
            tag = f"quorum:{reason}"
            if tag not in failures:
                failures.append(tag)
            report["ok"] = False
            if "hardware_rooted_os_grade" in report:
                report["hardware_rooted_os_grade"] = False
            res["altered_verdict"] = True
        else:
            res["altered_verdict"] = False
    else:
        res["altered_verdict"] = False

    report["quorum_shadow"] = res
    return res


def evaluate_foedus_refresh_gate(
    *,
    config_path: Path = DEFAULT_CONFIG_PATH,
    policy_dir: Path = DEFAULT_POLICY_DIR,
    state_dir: Path = DEFAULT_STATE_DIR,
    boot_id_path: Path = DEFAULT_BOOT_ID_PATH,
    live_boot_id: Optional[str] = None,
    now: Optional[datetime] = None,
    verifiers: Optional[VerifierMap] = None,
) -> Dict[str, Any]:
    """Fail-closed pre-flight gate for arda-sophia-foedus-refresh.service."""
    now = now or datetime.now(timezone.utc)
    try:
        res = evaluate_mandatory_quorum(
            config_path=config_path,
            policy_dir=policy_dir,
            state_dir=state_dir,
            boot_id_path=boot_id_path,
            live_boot_id=live_boot_id,
            now=now,
            verifiers=verifiers,
        )
    except Exception as exc:
        res = _fail_closed_result(
            now=now,
            reason="internal_error",
            status="enforcement_error",
            details=[f"{type(exc).__name__}: {exc}"],
        )

    enforced = bool(res.get("enforced") is True and res.get("enforce_on_foedus_refresh") is True)
    if enforced:
        allowed = bool(res.get("quorum_ok") is True)
    else:
        allowed = True

    reason = "green" if (enforced and allowed) else (
        "shadow_bypass" if not enforced else (res.get("enforcement_reason") or res.get("outcome") or "unknown")
    )

    return {
        "schema": SCHEMA_FOEDUS_GATE,
        "evaluated_at": vq.fmt_time(now),
        "decision": "allow" if allowed else "refuse",
        "allowed": allowed,
        "enforced": enforced,
        "enforcement_mode": res.get("enforcement_mode"),
        "reason": reason,
        "quorum_ok": bool(res.get("quorum_ok") is True),
        "round_id": res.get("round_id"),
        "boot_id": res.get("boot_id"),
        "policy_id": res.get("policy_id"),
        "policy_sha256": res.get("policy_sha256"),
        "approvals_count": res.get("approvals_count"),
        "distinct_domains": res.get("distinct_domains"),
        "oldest_counted_vote_age_s": res.get("oldest_counted_vote_age_s"),
        "reasons": res.get("reasons") or [],
    }
