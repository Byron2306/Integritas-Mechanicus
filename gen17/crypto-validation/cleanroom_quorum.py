"""Clean-room ARDA quorum canonical hashing, RFC 8032 Ed25519, FIPS 205 SLH-DSA-SHA2-192s,
RFC 8554 HSS/LMS, and admission/routine quorum grading verifier.

Zero ARDA imports. Uses only Python stdlib, cryptography, OpenSSL CLI (for FIPS 205 SLH-DSA),
and sibling cleanroom_hss_lms.
"""
from __future__ import annotations

import base64
import datetime
import hashlib
import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from cleanroom_hss_lms import parse_hss_public_key, verify_hss_signature

REQUEST_DOMAIN = b"ARDA-GEN16-VERDICT-REQUEST\x00"
VOTE_DOMAIN = b"ARDA-GEN16-QUORUM-VOTE\x00"
POLICY_DOMAIN = b"ARDA-GEN16-QUORUM-POLICY\x00"
CERT_DOMAIN = b"ARDA-GEN16-QUORUM-CERT\x00"

# DER OID for id-slh-dsa-sha2-192s (2.16.840.1.101.3.4.3.22): 06 09 60 86 48 01 65 03 04 03 16
SLH_DSA_SHA2_192S_OID_DER = bytes.fromhex("0609608648016503040316")
SLH_DSA_SHA2_192S_SIG_LEN = 16224


class QuorumValidationError(ValueError):
    """Raised when quorum policy, signature, or round verification fails."""


def _reject_floats(obj: Any) -> None:
    if isinstance(obj, float):
        raise QuorumValidationError("floats are forbidden in canonical JSON")
    if isinstance(obj, dict):
        for v in obj.values():
            _reject_floats(v)
    elif isinstance(obj, list):
        for item in obj:
            _reject_floats(item)


def canonical_json(obj: Any) -> bytes:
    """Deterministic canonical JSON serialization (no floats, sorted keys, compact separators, ASCII)."""
    _reject_floats(obj)
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def compute_policy_sha256(policy: Dict[str, Any]) -> str:
    return sha256_hex(POLICY_DOMAIN + canonical_json(policy))


def compute_request_digest(request: Dict[str, Any]) -> str:
    return sha256_hex(REQUEST_DOMAIN + canonical_json(request))


def compute_vote_signing_bytes(vote: Dict[str, Any]) -> bytes:
    body = {k: v for k, v in vote.items() if k != "signature"}
    return VOTE_DOMAIN + canonical_json(body)


def compute_certificate_digest(cert: Dict[str, Any]) -> str:
    body = {k: v for k, v in cert.items() if k != "certificate_digest"}
    return sha256_hex(CERT_DOMAIN + canonical_json(body))


def parse_utc(ts: str) -> datetime.datetime:
    if not isinstance(ts, str):
        raise QuorumValidationError(f"timestamp must be string, got {type(ts).__name__}")
    s = ts[:-1] + "+00:00" if ts.endswith("Z") else ts
    dt = datetime.datetime.fromisoformat(s)
    if dt.tzinfo is None:
        raise QuorumValidationError(f"timestamp missing timezone: {ts}")
    return dt.astimezone(datetime.timezone.utc)


def openssl_version_tuple() -> Optional[Tuple[int, int, int]]:
    """Return (major, minor, patch) of system openssl CLI, or None if unavailable."""
    if not shutil.which("openssl"):
        return None
    proc = subprocess.run(["openssl", "version"], capture_output=True, text=True)
    if proc.returncode != 0:
        return None
    m = re.search(r"OpenSSL\s+(\d+)\.(\d+)\.(\d+)", proc.stdout)
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def verify_ed25519(pub_bytes: bytes, message: bytes, sig_bytes: bytes) -> None:
    """RFC 8032 Ed25519 verification via cryptography."""
    if len(pub_bytes) != 32:
        raise QuorumValidationError(f"Ed25519 public key must be 32 bytes, got {len(pub_bytes)}")
    if len(sig_bytes) != 64:
        raise QuorumValidationError(f"Ed25519 signature must be 64 bytes, got {len(sig_bytes)}")
    try:
        Ed25519PublicKey.from_public_bytes(pub_bytes).verify(sig_bytes, message)
    except Exception as exc:
        raise QuorumValidationError(f"Ed25519 signature invalid: {exc}") from exc


def verify_slh_dsa_sha2_192s(
    pub_der: bytes,
    message: bytes,
    sig_bytes: bytes,
    allow_skip_old_openssl: bool = False,
) -> str:
    """FIPS 205 SLH-DSA-SHA2-192s verification via OpenSSL 3.5+ CLI.

    Returns 'verified' on cryptographic verification or 'skipped_openssl_lt_3_5' if
    allow_skip_old_openssl=True and OpenSSL < 3.5.
    """
    if SLH_DSA_SHA2_192S_OID_DER not in pub_der:
        raise QuorumValidationError("SLH-DSA public key DER missing id-slh-dsa-sha2-192s OID")
    if len(sig_bytes) != SLH_DSA_SHA2_192S_SIG_LEN:
        raise QuorumValidationError(
            f"SLH-DSA-SHA2-192s signature length {len(sig_bytes)} != {SLH_DSA_SHA2_192S_SIG_LEN}"
        )
    ver = openssl_version_tuple()
    if ver is None or ver < (3, 5, 0):
        if allow_skip_old_openssl:
            return "skipped_openssl_lt_3_5"
        raise QuorumValidationError(
            f"OpenSSL >= 3.5.0 required for FIPS 205 SLH-DSA-SHA2-192s verification (found {ver})"
        )
    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        pub_p = td_path / "pub.der"
        msg_p = td_path / "msg.bin"
        sig_p = td_path / "sig.bin"
        pub_p.write_bytes(pub_der)
        msg_p.write_bytes(message)
        sig_p.write_bytes(sig_bytes)
        proc = subprocess.run(
            [
                "openssl",
                "pkeyutl",
                "-verify",
                "-pubin",
                "-keyform",
                "DER",
                "-inkey",
                str(pub_p),
                "-rawin",
                "-in",
                str(msg_p),
                "-sigfile",
                str(sig_p),
            ],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            raise QuorumValidationError(
                f"SLH-DSA-SHA2-192s verification failed: {(proc.stdout + proc.stderr).strip()}"
            )
    return "verified"


def verify_policy(
    policy: Dict[str, Any],
    expected_sha256: Optional[str] = None,
) -> Dict[str, Any]:
    """Validate quorum policy canonical digest and every witness key binding."""
    psha = compute_policy_sha256(policy)
    if expected_sha256 and psha != expected_sha256.strip():
        raise QuorumValidationError(f"policy sha256 {psha} != expected {expected_sha256.strip()}")

    witnesses_summary = []
    for w in policy.get("witnesses", []):
        pub = base64.b64decode(w["public_key_b64"])
        computed_kid = sha256_hex(pub)
        if computed_kid != w["key_id"]:
            raise QuorumValidationError(
                f"witness {w['witness_id']} key_id {w['key_id']} != sha256(pub) {computed_kid}"
            )
        scheme = w["sig_scheme"]
        extra: Dict[str, Any] = {}
        if scheme == "ed25519":
            if len(pub) != 32:
                raise QuorumValidationError(f"witness {w['witness_id']} Ed25519 pub len != 32")
        elif scheme == "slh-dsa-sha2-192s":
            if SLH_DSA_SHA2_192S_OID_DER not in pub:
                raise QuorumValidationError(f"witness {w['witness_id']} missing SLH-DSA-SHA2-192s OID")
        elif scheme.startswith("hss-lms"):
            extra = parse_hss_public_key(pub)
        else:
            raise QuorumValidationError(f"unsupported sig_scheme in policy: {scheme}")
        witnesses_summary.append(
            {
                "witness_id": w["witness_id"],
                "sig_scheme": scheme,
                "key_id": w["key_id"],
                "failure_domain": w["failure_domain"],
                "required": bool(w.get("required", False)),
                "extra": extra,
            }
        )

    return {
        "ok": True,
        "policy_id": policy["policy_id"],
        "tier": policy["tier"],
        "policy_sha256": psha,
        "k": policy["k"],
        "n": len(policy["witnesses"]),
        "min_distinct_domains": policy["min_distinct_domains"],
        "witnesses": witnesses_summary,
    }


def verify_quorum_round(
    request: Dict[str, Any],
    votes: Iterable[Dict[str, Any]],
    policy: Dict[str, Any],
    certificate: Optional[Dict[str, Any]] = None,
    now_utc: Optional[datetime.datetime] = None,
    allow_skip_old_openssl: bool = False,
) -> Dict[str, Any]:
    """Independently verify all votes in a quorum round and grade the outcome."""
    psha = compute_policy_sha256(policy)
    rdig = compute_request_digest(request)
    rnd = request["round"]
    round_id = rnd["round_id"]
    nonce = rnd["nonce"]
    round_issued = parse_utc(rnd["issued_at"])
    round_expires = parse_utc(rnd["expires_at"])
    skew = datetime.timedelta(seconds=int(policy.get("max_clock_skew_s", 120)))
    now = now_utc or round_issued

    witness_map = {w["witness_id"]: w for w in policy["witnesses"]}
    approvals: Dict[str, Dict[str, Any]] = {}
    rejects: Dict[str, Dict[str, Any]] = {}
    invalid: List[Dict[str, str]] = []
    vote_details: List[Dict[str, Any]] = []

    for v in votes:
        wid = v.get("witness_id", "<unknown>")
        w = witness_map.get(wid)
        if w is None:
            invalid.append({"witness_id": wid, "reason": "unknown_witness"})
            continue
        if v.get("quorum_policy_sha256") != psha:
            invalid.append({"witness_id": wid, "reason": "policy_sha256_mismatch"})
            continue
        if v.get("request_digest") != rdig:
            invalid.append({"witness_id": wid, "reason": "request_digest_mismatch"})
            continue
        if v.get("round_id") != round_id or v.get("nonce") != nonce:
            invalid.append({"witness_id": wid, "reason": "round_or_nonce_mismatch"})
            continue
        if v.get("tier") != policy["tier"]:
            invalid.append({"witness_id": wid, "reason": "tier_mismatch"})
            continue
        if v.get("key_id") != w["key_id"] or v.get("sig_scheme") != w["sig_scheme"]:
            invalid.append({"witness_id": wid, "reason": "key_id_or_scheme_mismatch"})
            continue

        v_issued = parse_utc(v["issued_at"])
        v_expires = parse_utc(v["expires_at"])
        w_not_after = parse_utc(w["not_after"])
        if now > w_not_after:
            invalid.append({"witness_id": wid, "reason": "witness_key_expired"})
            continue
        if now > round_expires + skew or now > v_expires + skew:
            invalid.append({"witness_id": wid, "reason": "round_or_vote_expired"})
            continue
        if v_issued > now + skew:
            invalid.append({"witness_id": wid, "reason": "vote_from_future"})
            continue

        pub_bytes = base64.b64decode(w["public_key_b64"])
        sig_bytes = base64.b64decode(v["signature"])
        msg = compute_vote_signing_bytes(v)
        scheme = w["sig_scheme"]
        sig_status = "verified"
        try:
            if scheme == "ed25519":
                verify_ed25519(pub_bytes, msg, sig_bytes)
            elif scheme == "slh-dsa-sha2-192s":
                sig_status = verify_slh_dsa_sha2_192s(
                    pub_bytes, msg, sig_bytes, allow_skip_old_openssl=allow_skip_old_openssl
                )
            elif scheme.startswith("hss-lms"):
                verify_hss_signature(pub_bytes, msg, sig_bytes)
            else:
                raise QuorumValidationError(f"unsupported scheme {scheme}")
        except Exception as exc:
            invalid.append({"witness_id": wid, "reason": f"signature_invalid:{exc}"})
            continue

        decision = v.get("decision")
        vote_details.append(
            {
                "witness_id": wid,
                "sig_scheme": scheme,
                "key_id": w["key_id"][:16],
                "failure_domain": w["failure_domain"],
                "decision": decision,
                "sig_status": sig_status,
            }
        )
        if decision == "approve":
            approvals[wid] = w
        elif decision == "reject":
            rejects[wid] = w
        elif decision == "abstain":
            pass
        else:
            invalid.append({"witness_id": wid, "reason": f"invalid_decision:{decision}"})

    # Determine outcome
    reasons: List[str] = []
    if policy.get("reject_veto", True) and rejects:
        outcome = "contested"
        reasons.append("reject_veto:" + ",".join(sorted(rejects)))
    else:
        missing_req = [
            w["witness_id"]
            for w in policy["witnesses"]
            if w.get("required") and w["witness_id"] not in approvals
        ]
        domains = sorted({w["failure_domain"] for w in approvals.values()})
        if missing_req:
            reasons.append("missing_required:" + ",".join(missing_req))
        if len(approvals) < int(policy["k"]):
            reasons.append(f"approvals {len(approvals)} < k {policy['k']}")
        if len(domains) < int(policy["min_distinct_domains"]):
            reasons.append(f"domains {len(domains)} < min {policy['min_distinct_domains']}")
        outcome = "green" if not reasons else "insufficient"

    cert_digest_ok: Optional[bool] = None
    if certificate is not None:
        recomputed_cdig = compute_certificate_digest(certificate)
        if recomputed_cdig != certificate.get("certificate_digest"):
            raise QuorumValidationError(
                f"certificate_digest mismatch: {recomputed_cdig} != {certificate.get('certificate_digest')}"
            )
        if certificate.get("outcome") != outcome:
            raise QuorumValidationError(
                f"graded outcome {outcome} != certificate outcome {certificate.get('outcome')}"
            )
        cert_digest_ok = True

    return {
        "ok": True,
        "round_id": round_id,
        "request_digest": rdig,
        "policy_sha256": psha,
        "outcome": outcome,
        "approvals": sorted(approvals),
        "rejects": sorted(rejects),
        "invalid": invalid,
        "reasons": reasons,
        "distinct_domains": sorted({w["failure_domain"] for w in approvals.values()}),
        "votes": vote_details,
        "certificate_digest_ok": cert_digest_ok,
    }
