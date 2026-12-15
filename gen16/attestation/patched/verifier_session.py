"""gen16 Acer-side verifier hardening: verifier-issued nonce, own quote check, own EK chain check, own baseline,
and AK MakeCredential/ActivateCredential binding.

Protocol (two round trips, both over the existing Tailscale link):

  1. Lenovo -> POST /challenge/phase4  {ak_public_tpm2b_b64, ek_public_tpm2b_b64, ek_certificate_b64,
                                         ek_intermediates_b64: [...]}
     Acer: checks the EK chain to ITS OWN pinned Pluton anchors, checks the EK cert key == the EK public, computes the
     AK name from the AK TPM2B_PUBLIC, draws a fresh nonce (secrets) and a 32-byte credential secret, runs
     tpm2_makecredential (-T none: no TPM needed on the Acer) for (EK public, AK name, secret), stores
     {nonce, sha256 of everything, secret} under a random session_id for SESSION_TTL seconds, single use.
     -> {session_id, nonce, expires_at, credential_blob_b64, verifier_id}

  2. Lenovo: tpm2_activatecredential with the EK (only a TPM holding that EK, with the AK loaded under it, can recover
     the secret), quotes with the Acer's nonce, and sends
     credential_proof = HMAC-SHA256(secret, nonce_bytes || sha256(quote attest)) with the evidence.
     -> POST /verify/phase4 {..., session_id, credential_proof}

     Acer: pops the session (single use, expiry), verifies the quote ITSELF (tpm_quote_verify: signature with the AK
     from the session, nonce == session nonce, selection == its own policy, PCR digest), requires the evidence AK/EK to
     be the ones from the challenge, verifies the proof, and evaluates PCRs against ITS OWN baseline. A baseline,
     policy or quote_verification sent by the Lenovo is ignored (reported as ignored).

Config (Acer, JSON at $ARDA_VERIFIER_CONFIG; absent -> gen15 behaviour):
  {"verifier_id": "arda-acer-r15-20261016", "pcr_policy_path": ".../pcr-policy.json",
   "pcr_baseline_path": ".../approved-pcr-baseline.json", "ek_trust_dir": ".../microsoft-pluton",
   "require_session": true, "require_ak_credential": true, "session_ttl_seconds": 300}
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import shutil
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

SESSION_TTL = 300
MAX_SESSIONS = 64


class VerifierConfigError(ValueError):
    pass


@dataclass
class VerifierConfig:
    verifier_id: str
    pcr_policy_path: str
    pcr_baseline_path: str
    ek_trust_dir: str
    require_session: bool = True
    require_ak_credential: bool = True
    session_ttl_seconds: int = SESSION_TTL
    source: str = ""

    @property
    def enabled(self) -> bool:
        return True


def load_verifier_config(path: Optional[str] = None) -> Optional[VerifierConfig]:
    """None means 'gen15 mode' (no config installed). A present but broken config raises (fail closed)."""
    candidate = path or os.environ.get("ARDA_VERIFIER_CONFIG")
    if not candidate:
        return None
    with open(candidate, "r", encoding="utf-8") as handle:
        raw = json.load(handle)
    missing = [k for k in ("verifier_id", "pcr_policy_path", "pcr_baseline_path", "ek_trust_dir") if not raw.get(k)]
    if missing:
        raise VerifierConfigError("verifier config missing: " + ", ".join(missing))
    return VerifierConfig(
        verifier_id=str(raw["verifier_id"]),
        pcr_policy_path=str(raw["pcr_policy_path"]),
        pcr_baseline_path=str(raw["pcr_baseline_path"]),
        ek_trust_dir=str(raw["ek_trust_dir"]),
        require_session=bool(raw.get("require_session", True)),
        require_ak_credential=bool(raw.get("require_ak_credential", True)),
        session_ttl_seconds=int(raw.get("session_ttl_seconds", SESSION_TTL)),
        source=candidate,
    )


def _b64(text: Optional[str]) -> bytes:
    if not text:
        return b""
    return base64.b64decode(text, validate=True)


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def credential_proof(secret: bytes, nonce_hex: str, attest_sha256_hex: str) -> str:
    return hmac.new(secret, bytes.fromhex(nonce_hex) + bytes.fromhex(attest_sha256_hex), hashlib.sha256).hexdigest()


def make_credential(ek_public_tpm2b: bytes, ak_name_hex: str, secret: bytes,
                    runner: Optional[Callable[..., Any]] = None) -> bytes:
    """tpm2_makecredential -T none: pure software on the verifier; output is the credential blob for
    tpm2_activatecredential -i on the attester."""
    tool = shutil.which("tpm2_makecredential")
    multiplexer = shutil.which("tpm2")
    if tool:
        base = [tool]
    elif multiplexer:
        base = [multiplexer, "makecredential"]
    else:
        raise RuntimeError("tpm2_makecredential not available on the verifier")
    run = runner or subprocess.run
    with tempfile.TemporaryDirectory(prefix="arda-mkcred-") as tmp:
        ek_path, secret_path, out_path = (os.path.join(tmp, n) for n in ("ek.pub", "secret.bin", "cred.blob"))
        with open(ek_path, "wb") as handle:
            handle.write(ek_public_tpm2b)
        fd = os.open(secret_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(secret)
        completed = run(base + ["-T", "none", "-u", ek_path, "-s", secret_path, "-n", ak_name_hex, "-o", out_path],
                        capture_output=True, text=True, check=False)
        if completed.returncode != 0:
            raise RuntimeError("tpm2_makecredential failed: " + (completed.stderr or "").strip()[:300])
        with open(out_path, "rb") as handle:
            return handle.read()


def check_ek_chain(ek_certificate: bytes, ek_intermediates: List[bytes], ek_public: bytes, trust_dir: str) -> Dict[str, Any]:
    """EK cert -> DEVICE EKICA -> Pluton factory -> policy -> root, against the VERIFIER's anchors (pins enforced),
    plus EK cert SPKI == the TPM EK public the quote/credential use."""
    from backend.services.tpm_ek_chain import verify_pluton_ek

    if not ek_certificate or not ek_intermediates:
        return {"ok": False, "reason": "ek_certificate_or_intermediate_missing"}
    with tempfile.TemporaryDirectory(prefix="arda-ekchain-") as tmp:
        paths = {}
        for name, data in (("ek.der", ek_certificate), ("ekica.der", ek_intermediates[0]), ("ek.pub", ek_public)):
            paths[name] = os.path.join(tmp, name)
            with open(paths[name], "wb") as handle:
                handle.write(data)
        result = verify_pluton_ek(paths["ek.der"], paths["ekica.der"], paths["ek.pub"] if ek_public else None, trust_dir)
    ok = bool(result.get("chain_verified")) and bool(result.get("spki_match"))
    return {"ok": ok, "chain_verified": bool(result.get("chain_verified")), "spki_match": bool(result.get("spki_match")),
            "reason": result.get("reason"), "anchor": result.get("root_sha256"), "checked_by": "verifier"}


@dataclass
class Session:
    session_id: str
    nonce: str
    issued_at: float
    expires_at: float
    ak_public_tpm2b_sha256: str
    ek_public_sha256: str
    ak_name: str
    ek_chain: Dict[str, Any]
    secret: Optional[bytes] = field(default=None, repr=False)
    ak_public_tpm2b: bytes = field(default=b"", repr=False)
    ek_public_tpm2b: bytes = field(default=b"", repr=False)


class SessionStore:
    def __init__(self, ttl: int = SESSION_TTL, clock: Callable[[], float] = time.time) -> None:
        self.ttl = ttl
        self.clock = clock
        self._sessions: Dict[str, Session] = {}
        self._lock = threading.Lock()

    def _prune(self) -> None:
        now = self.clock()
        for key in [k for k, s in self._sessions.items() if s.expires_at < now]:
            del self._sessions[key]
        while len(self._sessions) >= MAX_SESSIONS:
            oldest = min(self._sessions.values(), key=lambda s: s.issued_at)
            del self._sessions[oldest.session_id]

    def put(self, session: Session) -> None:
        with self._lock:
            self._prune()
            self._sessions[session.session_id] = session

    def pop(self, session_id: Optional[str]) -> Tuple[Optional[Session], Optional[str]]:
        if not session_id:
            return None, "verifier_session_missing"
        with self._lock:
            session = self._sessions.pop(str(session_id), None)
        if session is None:
            return None, "verifier_session_unknown_or_used"
        if session.expires_at < self.clock():
            return None, "verifier_session_expired"
        return session, None


def issue_challenge(
    store: SessionStore,
    config: VerifierConfig,
    request: Dict[str, Any],
    *,
    makecredential: Callable[[bytes, str, bytes], bytes] = make_credential,
    ek_chain_checker: Callable[..., Dict[str, Any]] = check_ek_chain,
) -> Dict[str, Any]:
    from backend.services.tpm_quote_verify import load_public_key, spki_sha256, tpm_name

    ak_tpm2b = _b64(request.get("ak_public_tpm2b_b64"))
    ek_tpm2b = _b64(request.get("ek_public_tpm2b_b64"))
    if not ak_tpm2b or not ek_tpm2b:
        raise ValueError("ak_public_tpm2b_b64 and ek_public_tpm2b_b64 are required")
    _, ak_format, ak_tpmt = load_public_key(ak_tpm2b)
    _, ek_format, ek_tpmt = load_public_key(ek_tpm2b)
    if ak_tpmt is None or ek_tpmt is None:
        raise ValueError("AK and EK must be TPM2B_PUBLIC (names are computed from them)")
    ak_name = tpm_name(ak_tpmt).hex()
    ek_chain = ek_chain_checker(
        _b64(request.get("ek_certificate_b64")),
        [_b64(x) for x in request.get("ek_intermediates_b64") or ()],
        ek_tpm2b,
        config.ek_trust_dir,
    )
    nonce = secrets.token_hex(16)
    now = store.clock()
    session = Session(
        session_id="sess-" + secrets.token_hex(16),
        nonce=nonce,
        issued_at=now,
        expires_at=now + config.session_ttl_seconds,
        ak_public_tpm2b_sha256=_sha(ak_tpm2b),
        ek_public_sha256=_sha(ek_tpm2b),
        ak_name=ak_name,
        ek_chain=ek_chain,
        ak_public_tpm2b=ak_tpm2b,
        ek_public_tpm2b=ek_tpm2b,
    )
    response: Dict[str, Any] = {
        "session_id": session.session_id,
        "nonce": nonce,
        "verifier_id": config.verifier_id,
        "expires_at": datetime.fromtimestamp(session.expires_at, timezone.utc).isoformat(),
        "ak_name": ak_name,
        "ek_chain": {k: ek_chain.get(k) for k in ("ok", "reason", "anchor")},
        "credential_blob_b64": None,
    }
    if config.require_ak_credential:
        secret = secrets.token_bytes(32)
        blob = makecredential(ek_tpm2b, ak_name, secret)
        session.secret = secret
        response["credential_blob_b64"] = base64.b64encode(blob).decode("ascii")
    store.put(session)
    return response


def verify_with_session(
    store: SessionStore,
    config: VerifierConfig,
    *,
    session_id: Optional[str],
    credential_proof_hex: Optional[str],
    evidence_bundle: Dict[str, Any],
    pcr_policy_selection: str,
) -> Dict[str, Any]:
    """Verifier-side checks that do not depend on the attester's own verdicts. Returns
    {"failures": [...], "quote_check": {...}, "ek_chain": {...}, "ak_credential": {...}, "session": {...}}."""
    from backend.services.tpm_quote_verify import verify_quote

    failures: List[str] = []
    out: Dict[str, Any] = {"failures": failures, "quote_check": None, "ek_chain": None, "ak_credential": None,
                           "session": None}
    session, error = store.pop(session_id)
    if session is None:
        if config.require_session:
            failures.append(error or "verifier_session_missing")
        return out
    out["session"] = {"session_id": session.session_id, "nonce": session.nonce, "ak_name": session.ak_name}
    out["ek_chain"] = session.ek_chain
    if not session.ek_chain.get("ok"):
        failures.append("verifier_ek_chain_unverified")

    quote = evidence_bundle.get("tpm_pcr_quote") or {}
    if str(quote.get("nonce") or "").lower() != session.nonce:
        failures.append("verifier_nonce_mismatch")
    ev_ak_tpm2b = _b64(quote.get("ak_public_tpm2b_b64"))
    if ev_ak_tpm2b and _sha(ev_ak_tpm2b) != session.ak_public_tpm2b_sha256:
        failures.append("verifier_ak_differs_from_challenge")
    ev_ek = _b64(quote.get("ek_public_b64"))
    if ev_ek and _sha(ev_ek) != session.ek_public_sha256:
        failures.append("verifier_ek_differs_from_challenge")
    try:
        attest = _b64(quote.get("quote_blob_b64"))
        signature = _b64(quote.get("signature_blob_b64"))
    except Exception:  # noqa: BLE001
        attest, signature = b"", b""
    quote_check = verify_quote(
        attest=attest,
        signature=signature,
        ak_public=session.ak_public_tpm2b,  # the AK from the challenge, not whatever the evidence names
        expected_nonce_hex=session.nonce,
        expected_selection=pcr_policy_selection,
        pcr_values={str(k): v for k, v in (quote.get("pcr_values") or {}).items()},
        ek_public_tpm2b=session.ek_public_tpm2b,
    )
    out["quote_check"] = quote_check
    if not quote_check.get("ok"):
        failures.append("verifier_quote_check_failed")

    if config.require_ak_credential:
        proof_ok = False
        if session.secret is not None and credential_proof_hex and quote_check.get("attest_sha256"):
            expected = credential_proof(session.secret, session.nonce, quote_check["attest_sha256"])
            proof_ok = hmac.compare_digest(expected, str(credential_proof_hex).lower())
        out["ak_credential"] = {"ok": proof_ok, "method": "makecredential/activatecredential+hmac(nonce||attest)"}
        if not proof_ok:
            failures.append("verifier_ak_credential_unproven")
    return out
