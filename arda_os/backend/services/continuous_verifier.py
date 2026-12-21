"""Continuous, off-box attestation verifier (Keylime mechanism, Arda-shaped).

Borrowed mechanism: Keylime's Verifier. The verifier -- *not* the prover --
issues the challenge nonce, receives quote + measured-boot log evidence,
re-runs ``tpm2_checkquote`` itself, replays the event log
(``measured_boot_replay``), compares PCRs to baseline policy, and emits a
signed-style verdict. On failure the ``on_failure`` hook is invoked
(Keylime: revocation notification / failure actions; Arda: advance the
kernel generation to a quarantine/delist generation).

Hard rules enforced here (fixes to earlier Arda behaviour):
  * Embedded ``quote_verification.ok`` in evidence is NEVER trusted.
  * Locally generated nonces do not satisfy a verifier challenge: the
    evidence nonce must equal the outstanding verifier-issued nonce,
    consumed exactly once, within TTL.
  * Missing ``tpm2_checkquote`` tool = failure, not a pass.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import secrets
import shutil
import subprocess
import tempfile
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

try:  # package-relative, matching neighbouring services
    from .measured_boot_replay import parse_tcg2_event_log, verify_replay
except Exception:  # pragma: no cover - direct-module test imports
    from measured_boot_replay import parse_tcg2_event_log, verify_replay  # type: ignore

logger = logging.getLogger(__name__)


@dataclass
class Verdict:
    ok: bool
    node_id: str
    failures: List[str] = field(default_factory=list)
    quote_verification: Dict[str, Any] = field(default_factory=dict)
    replay_mismatches: Dict[str, Any] = field(default_factory=dict)
    nonce: str = ""
    checked_at: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class ChallengeStore:
    """One-time, expiring verifier nonces (the anti-replay core)."""

    def __init__(self, ttl_seconds: int = 120) -> None:
        self.ttl_seconds = ttl_seconds
        self._outstanding: Dict[str, float] = {}

    def issue(self) -> str:
        nonce = secrets.token_hex(32)
        self._outstanding[nonce] = time.time() + self.ttl_seconds
        return nonce

    def consume(self, nonce: str) -> bool:
        expiry = self._outstanding.pop(nonce, None)  # one-time: always consumed
        return expiry is not None and expiry >= time.time()

    def purge_expired(self) -> None:
        now = time.time()
        self._outstanding = {n: e for n, e in self._outstanding.items() if e >= now}


def _write_temp(directory: str, name: str, payload: bytes) -> str:
    path = Path(directory) / name
    path.write_bytes(payload)
    return str(path)


def verify_quote_locally(
    *,
    ak_public_b64: str,
    quote_blob_b64: str,
    signature_blob_b64: str,
    pcr_blob_b64: str = "",
    pcr_values: Optional[Dict[Any, str]] = None,
    nonce: str,
    hash_alg: str = "sha256",
    tool_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Run tpm2_checkquote *in the verifier*. Missing tool => ok=False."""
    tool = tool_path or shutil.which("tpm2_checkquote")
    if tool is None:
        return {"ok": False, "tool": "tpm2_checkquote", "reason": "tool_unavailable"}
    try:
        ak_pub = base64.b64decode(ak_public_b64, validate=True)
        quote = base64.b64decode(quote_blob_b64, validate=True)
        sig = base64.b64decode(signature_blob_b64, validate=True)
    except Exception as exc:
        return {"ok": False, "tool": "tpm2_checkquote", "reason": f"invalid_base64:{exc}"}
    with tempfile.TemporaryDirectory(prefix="arda-verifier-quote-") as tmp:
        pub = _write_temp(tmp, "ak.pem", ak_pub)
        msg = _write_temp(tmp, "quote.bin", quote)
        sig_path = _write_temp(tmp, "quote.sig", sig)
        if pcr_blob_b64:
            try:
                pcr_path = _write_temp(tmp, "quote.pcr", base64.b64decode(pcr_blob_b64, validate=True))
            except Exception as exc:
                return {"ok": False, "tool": "tpm2_checkquote", "reason": f"invalid_pcr_blob:{exc}"}
        elif pcr_values:
            lines = [f"{hash_alg}:"]
            for idx in sorted(pcr_values, key=lambda v: int(v)):
                lines.append(f"  {idx}: 0x{str(pcr_values[idx]).upper()}")
            pcr_path = _write_temp(tmp, "quote.pcr", ("\n".join(lines) + "\n").encode())
        else:
            return {"ok": False, "tool": "tpm2_checkquote", "reason": "pcr_blob_missing"}
        try:
            result = subprocess.run(
                [tool, "-u", pub, "-m", msg, "-s", sig_path, "-f", pcr_path,
                 "-g", hash_alg, "-q", nonce],
                capture_output=True, text=True, timeout=30, check=False,
            )
        except OSError as exc:
            return {"ok": False, "tool": tool, "reason": f"exec_failed:{exc}"}
    return {
        "ok": result.returncode == 0,
        "tool": tool,
        "returncode": result.returncode,
        "reason": "" if result.returncode == 0 else "tpm_quote_signature_invalid",
    }


class ContinuousVerifier:
    """Polling verifier core. Transport (pull/push) is the caller's job:

    call ``challenge()``, hand the nonce to the agent, then pass the
    returned evidence dict to ``verify_evidence``. ``run_once`` shows the
    loop shape with a caller-supplied evidence provider.
    """

    def __init__(
        self,
        *,
        baseline_pcrs: Optional[Dict[Any, str]] = None,
        required_pcrs: tuple = (0, 1, 7, 11),
        challenge_ttl_seconds: int = 120,
        on_failure: Optional[Callable[[Verdict], None]] = None,
        on_success: Optional[Callable[[Verdict], None]] = None,
        checkquote_tool: Optional[str] = None,
    ) -> None:
        self.baseline_pcrs = {int(k): str(v).lower() for k, v in (baseline_pcrs or {}).items()}
        self.required_pcrs = tuple(int(p) for p in required_pcrs)
        self.challenges = ChallengeStore(challenge_ttl_seconds)
        self.on_failure = on_failure
        self.on_success = on_success
        self.checkquote_tool = checkquote_tool
        self.last_verdict: Optional[Verdict] = None

    def challenge(self) -> str:
        self.challenges.purge_expired()
        return self.challenges.issue()

    def verify_evidence(
        self,
        evidence: Dict[str, Any],
        *,
        expected_nonce: str,
        event_log_bytes: Optional[bytes] = None,
        require_event_log_replay: bool = False,
    ) -> Verdict:
        failures: List[str] = []
        node_id = str(evidence.get("node_id") or evidence.get("machine_id") or "unknown")
        quote = evidence.get("tpm_pcr_quote") or evidence.get("tpm_quote") or {}
        pcr_values = {int(k): str(v).lower() for k, v in (quote.get("pcr_values") or {}).items()}

        # 1. Anti-replay: evidence must answer OUR nonce, exactly once.
        evidence_nonce = str(quote.get("nonce") or "")
        if not self.challenges.consume(expected_nonce):
            failures.append("verifier_challenge_expired_or_unknown")
        if evidence_nonce != expected_nonce:
            failures.append("evidence_nonce_mismatch")
        if str(quote.get("nonce_source") or "") == "locally_generated":
            failures.append("locally_generated_nonce")

        # 2. Required PCRs present and (if baselined) equal.
        for pcr in self.required_pcrs:
            if pcr not in pcr_values:
                failures.append(f"pcr_{pcr}_missing")
            elif pcr in self.baseline_pcrs and self.baseline_pcrs[pcr] != pcr_values[pcr]:
                failures.append(f"pcr_{pcr}_baseline_mismatch")
        if pcr_values.get(11) in (None, "", "0" * 64):
            failures.append("pcr_11_zero")

        # 3. Cryptographic quote verification, performed HERE. Any
        #    embedded verification claim in the evidence is ignored.
        quote_verification = verify_quote_locally(
            ak_public_b64=str(quote.get("ak_public_b64") or ""),
            quote_blob_b64=str(quote.get("quote_blob_b64") or ""),
            signature_blob_b64=str(quote.get("signature_blob_b64") or ""),
            pcr_blob_b64=str(quote.get("pcr_blob_b64") or ""),
            pcr_values=pcr_values,
            nonce=evidence_nonce,
            tool_path=self.checkquote_tool,
        )
        if not quote_verification.get("ok"):
            failures.append(f"quote_verification:{quote_verification.get('reason', 'failed')}")

        # 4. Measured-boot replay (Keylime MBA): recompute PCRs from the
        #    log and compare with the quoted values.
        replay_mismatches: Dict[str, Any] = {}
        if event_log_bytes is None and require_event_log_replay:
            failures.append("event_log_missing")
        if event_log_bytes:
            try:
                events = parse_tcg2_event_log(event_log_bytes)
                result = verify_replay(events, pcr_values, banks=["sha256"])
                replay_mismatches = {
                    str(pcr): banks for pcr, banks in result.mismatches.items()
                }
                if replay_mismatches:
                    failures.append("measured_boot_replay_mismatch")
            except Exception as exc:
                failures.append(f"event_log_parse_error:{exc}")

        verdict = Verdict(
            ok=not failures,
            node_id=node_id,
            failures=failures,
            quote_verification=quote_verification,
            replay_mismatches=replay_mismatches,
            nonce=evidence_nonce,
            checked_at=time.time(),
        )
        # Evidence-digest binding: record what was verified, always.
        verdict.quote_verification = {
            **verdict.quote_verification,
            "evidence_digest": "sha256:" + hashlib.sha256(
                json.dumps(evidence, sort_keys=True, default=str).encode()
            ).hexdigest(),
        }
        self.last_verdict = verdict
        callback = self.on_success if verdict.ok else self.on_failure
        if callback is not None:
            try:
                callback(verdict)
            except Exception:  # failure action must not mask the verdict
                logger.exception("verifier callback failed for node %s", node_id)
        return verdict

    def run_once(self, evidence_provider: Callable[[str], Dict[str, Any]], **kwargs: Any) -> Verdict:
        """One poll iteration: challenge -> collect evidence -> verify."""
        nonce = self.challenge()
        evidence = evidence_provider(nonce)
        return self.verify_evidence(evidence, expected_nonce=nonce, **kwargs)
