"""gen16 piece 5 (Lenovo side): verifier-issued nonce + AK MakeCredential/ActivateCredential binding.

Pairs with the Acer's piece 3 endpoints (verifier_session.py):

  1. After this capture's AK/EK exist (but BEFORE the quote), the post-boot gate calls
     VerifierSessionClient.begin(evidence_dir):
       - reads ak/ak.pub, 03_ek_public.pem (both TPM2B_PUBLIC), the EK certificate and the Pluton DEVICE EKICA
         from the evidence dir;
       - POST <verifier>/challenge/phase4 {ak_public_tpm2b_b64, ek_public_tpm2b_b64, ek_certificate_b64,
         ek_intermediates_b64};
       - checks the returned ak_name against the AK name computed locally, and refuses if the Acer reports its
         EK chain check failed or no credential blob was issued;
       - tpm2_activatecredential -c <ak.ctx> -C <primary.ctx> -i <blob> -o <secret>: only this TPM, with this AK
         loaded under its EK, can recover the secret;
       - returns the Acer's nonce, which the capture quotes.
  2. After the quote, finish(evidence_dir) computes
       credential_proof = HMAC-SHA256(secret, nonce_bytes || sha256(04_tpm_quote.bin))
     and returns {session_id, credential_proof} for the POST /verify/phase4 body. The secret never leaves this
     process and is dropped by finish().

Enabled only by ARDA_GEN16_VERIFIER_SESSION=1 (plus the unchanged ARDA_VERIFIER_URL); otherwise gen15 behaviour.
Nothing here prints or stores the credential secret. No root or TPM is needed for the offline tests: the HTTP
poster, the TPM runner and the tool lookup are injectable.
"""
from __future__ import annotations

import base64
import glob
import hashlib
import hmac
import json
import os
import re
import shutil
import subprocess
import tempfile
import urllib.error
import urllib.request
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import urlsplit, urlunsplit

SESSION_ENV = "ARDA_GEN16_VERIFIER_SESSION"
NONCE_RE = re.compile(r"^[0-9a-f]{32,128}$")
SESSION_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")


class AkCredentialClientError(RuntimeError):
    """Any failure in the challenge / activation exchange. The caller must fail closed (no local nonce)."""


def session_mode_enabled(environ: Optional[Dict[str, str]] = None) -> bool:
    env = os.environ if environ is None else environ
    return str(env.get(SESSION_ENV, "")).strip().lower() in {"1", "true", "yes", "on"}


def challenge_url_for(verifier_url: str) -> str:
    """http://host:8766/verify/phase4 -> http://host:8766/challenge/phase4 (query/fragment dropped)."""
    parts = urlsplit(verifier_url)
    path = parts.path.rstrip("/")
    if path.endswith("/verify/phase4"):
        path = path[: -len("/verify/phase4")] + "/challenge/phase4"
    else:
        path = path + "/challenge/phase4"
    return urlunsplit((parts.scheme, parts.netloc, path, "", ""))


def _read(path: str) -> bytes:
    with open(path, "rb") as handle:
        return handle.read()


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def ak_name_from_tpm2b(ak_tpm2b: bytes) -> str:
    from backend.services.tpm_quote_verify import load_public_key, tpm_name

    _, _, tpmt = load_public_key(ak_tpm2b)
    if tpmt is None:
        raise AkCredentialClientError("ak/ak.pub is not a TPM2B_PUBLIC")
    return tpm_name(tpmt).hex()


def challenge_material(evidence_dir: str) -> Dict[str, Any]:
    """Public identity material for /challenge/phase4, from the capture that is in progress."""
    ak_pub = os.path.join(evidence_dir, "ak", "ak.pub")
    ek_pub = os.path.join(evidence_dir, "03_ek_public.pem")
    for path in (ak_pub, ek_pub):
        if not os.path.isfile(path) or os.path.getsize(path) == 0:
            raise AkCredentialClientError(f"challenge material missing: {os.path.basename(path)}")
    ak_tpm2b, ek_tpm2b = _read(ak_pub), _read(ek_pub)
    cert = b""
    identity_path = os.path.join(evidence_dir, "03_tpm_identity.json")
    if os.path.isfile(identity_path):
        try:
            identity = json.loads(_read(identity_path).decode("utf-8"))
            candidate = str(((identity.get("ek_certificate") or {}).get("certificate_path")) or "")
            # Only accept a certificate that lives in this evidence dir.
            if candidate and os.path.realpath(candidate).startswith(os.path.realpath(evidence_dir) + os.sep) \
                    and os.path.isfile(candidate):
                cert = _read(candidate)
        except (ValueError, OSError):
            cert = b""
    if not cert:
        for candidate in sorted(glob.glob(os.path.join(evidence_dir, "03_ek_cert_0x*.bin"))):
            if os.path.getsize(candidate) > 0:
                cert = _read(candidate)
                break
    ekica_path = os.path.join(evidence_dir, "03_pluton_device_ekica.der")
    ekica = _read(ekica_path) if os.path.isfile(ekica_path) else b""
    return {
        "ak_public_tpm2b_b64": _b64(ak_tpm2b),
        "ek_public_tpm2b_b64": _b64(ek_tpm2b),
        "ek_certificate_b64": _b64(cert) if cert else None,
        "ek_intermediates_b64": [_b64(ekica)] if ekica else [],
        "_ak_name": ak_name_from_tpm2b(ak_tpm2b),
    }


def http_post_json(url: str, payload: Dict[str, Any], timeout: float = 30.0) -> Dict[str, Any]:
    request = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"),
                                     headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as error:
        try:
            detail = error.read().decode("utf-8", errors="replace")[:300]
        except Exception:  # noqa: BLE001
            detail = ""
        raise AkCredentialClientError(f"challenge rejected: HTTP {error.code} {detail}") from error
    except (urllib.error.URLError, OSError, ValueError) as error:
        raise AkCredentialClientError(f"challenge request failed: {error}") from error


def _activatecredential_command(ak_ctx: str, ek_ctx: str, blob: str, out: str) -> List[str]:
    tool = shutil.which("tpm2_activatecredential")
    if tool:
        return [tool, "-c", ak_ctx, "-C", ek_ctx, "-i", blob, "-o", out]
    multiplexer = shutil.which("tpm2")
    if multiplexer:
        return [multiplexer, "activatecredential", "-c", ak_ctx, "-C", ek_ctx, "-i", blob, "-o", out]
    raise AkCredentialClientError("tpm2_activatecredential not available")


def credential_proof(secret: bytes, nonce_hex: str, attest_sha256_hex: str) -> str:
    """Same construction as verifier_session.credential_proof on the Acer."""
    return hmac.new(secret, bytes.fromhex(nonce_hex) + bytes.fromhex(attest_sha256_hex), hashlib.sha256).hexdigest()


class VerifierSessionClient:
    def __init__(self, verifier_url: str, *, poster: Callable[[str, Dict[str, Any]], Dict[str, Any]] = http_post_json,
                 runner: Callable[..., Any] = subprocess.run,
                 command_builder: Callable[[str, str, str, str], List[str]] = _activatecredential_command) -> None:
        self.verifier_url = verifier_url
        self.challenge_url = challenge_url_for(verifier_url)
        self.poster = poster
        self.runner = runner
        self.command_builder = command_builder
        self.session_id: Optional[str] = None
        self.nonce: Optional[str] = None
        self.verifier_id: Optional[str] = None
        self.ak_name: Optional[str] = None
        self._secret: Optional[bytes] = None
        self.report: Dict[str, Any] = {"mode": "gen16_verifier_session", "challenge_url": self.challenge_url}

    # -- step 1: called by the capture between identity and quote; returns the nonce to quote
    def begin(self, evidence_dir: str) -> str:
        material = challenge_material(evidence_dir)
        local_ak_name = material.pop("_ak_name")
        response = self.poster(self.challenge_url, material)
        if not isinstance(response, dict):
            raise AkCredentialClientError("challenge response is not a JSON object")
        nonce = str(response.get("nonce") or "").lower()
        session_id = str(response.get("session_id") or "")
        if not NONCE_RE.match(nonce):
            raise AkCredentialClientError("challenge returned no valid nonce")
        if not SESSION_ID_RE.match(session_id):
            raise AkCredentialClientError("challenge returned no valid session_id")
        if str(response.get("ak_name") or "").lower() != local_ak_name:
            raise AkCredentialClientError("challenge ak_name differs from the local AK name")
        ek_chain = response.get("ek_chain") or {}
        if not ek_chain.get("ok"):
            raise AkCredentialClientError("verifier EK chain check failed: " + str(ek_chain.get("reason")))
        blob_b64 = response.get("credential_blob_b64")
        if not blob_b64:
            raise AkCredentialClientError("challenge carried no credential blob (verifier does not require AK activation?)")
        try:
            blob = base64.b64decode(blob_b64, validate=True)
        except Exception as error:  # noqa: BLE001
            raise AkCredentialClientError("credential blob is not valid base64") from error
        secret = self._activate(evidence_dir, blob)
        self.session_id, self.nonce, self._secret = session_id, nonce, secret
        self.verifier_id = response.get("verifier_id")
        self.ak_name = local_ak_name
        self.report.update({
            "session_id": session_id,
            "nonce": nonce,
            "verifier_id": self.verifier_id,
            "expires_at": response.get("expires_at"),
            "ak_name": local_ak_name,
            "verifier_ek_chain_ok": True,
            "ak_credential_activated": True,
        })
        return nonce

    def _activate(self, evidence_dir: str, blob: bytes) -> bytes:
        ak_ctx = os.path.join(evidence_dir, "ak", "ak.ctx")
        ek_ctx = os.path.join(evidence_dir, "ak", "primary.ctx")
        for path in (ak_ctx, ek_ctx):
            if not os.path.isfile(path):
                raise AkCredentialClientError(f"TPM context missing: {os.path.relpath(path, evidence_dir)}")
        with tempfile.TemporaryDirectory(prefix="arda-actcred-") as tmp:
            blob_path, out_path = os.path.join(tmp, "cred.blob"), os.path.join(tmp, "secret.bin")
            with open(blob_path, "wb") as handle:
                handle.write(blob)
            command = self.command_builder(ak_ctx, ek_ctx, blob_path, out_path)
            sess_path = None
            if self.command_builder is _activatecredential_command:
                tpm2_bin = shutil.which("tpm2") or "/usr/bin/tpm2"
                sess_path = os.path.join(tmp, "session.ctx")
                for sub in ([tpm2_bin, "startauthsession", "--policy-session", "-S", sess_path],
                            [tpm2_bin, "policysecret", "-S", sess_path, "-c", "e"]):
                    r = self.runner(sub, capture_output=True, text=True, check=False)
                    if r.returncode != 0:
                        raise AkCredentialClientError(f"{sub[1]} failed: " + (r.stderr or "").strip()[:300])
                command = [*command, "-P", f"session:{sess_path}"]
            try:
                completed = self.runner(command, capture_output=True, text=True, check=False)
            finally:
                if sess_path and os.path.isfile(sess_path):
                    self.runner([shutil.which("tpm2") or "/usr/bin/tpm2", "flushcontext", sess_path],
                                capture_output=True, text=True, check=False)
            if completed.returncode != 0:
                raise AkCredentialClientError("tpm2_activatecredential failed: "
                                              + (completed.stderr or "").strip()[:300])
            if not os.path.isfile(out_path):
                raise AkCredentialClientError("tpm2_activatecredential produced no secret")
            secret = _read(out_path)
        if not secret:
            raise AkCredentialClientError("tpm2_activatecredential returned an empty secret")
        return secret

    # -- step 2: after the quote
    def finish(self, evidence_dir: str) -> Dict[str, str]:
        if self._secret is None or self.nonce is None or self.session_id is None:
            raise AkCredentialClientError("verifier session was not started")
        quote_path = os.path.join(evidence_dir, "04_tpm_quote.bin")
        nonce_path = os.path.join(evidence_dir, "04_quote_nonce.txt")
        if not os.path.isfile(quote_path):
            raise AkCredentialClientError("quote blob missing after capture")
        quoted_nonce = _read(nonce_path).decode("ascii", errors="replace").strip().lower() if os.path.isfile(nonce_path) else ""
        if quoted_nonce != self.nonce:
            raise AkCredentialClientError("captured quote nonce differs from the verifier nonce")
        attest_sha = hashlib.sha256(_read(quote_path)).hexdigest()
        proof = credential_proof(self._secret, self.nonce, attest_sha)
        self._secret = None
        self.report.update({"quote_attest_sha256": attest_sha, "credential_proof_computed": True})
        return {"session_id": self.session_id, "credential_proof": proof}
