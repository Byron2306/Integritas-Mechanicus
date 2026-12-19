"""Off-box Phase 4 verifier service.

This service is intended to run on a verifier host rather than the attested
host. It accepts the manifest, attestation envelope, and evidence bundle as
request payloads, evaluates the Phase 4 gate, and can optionally sign the
verdict with an operator-provisioned Ed25519 key.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from backend.services.os_enforcement_service import OsEnforcementService
from backend.services.verdict_evidence import build_evidence_summary, verdict_payload_v2
from backend.services.pcr_policy import load_pcr_policy
from backend.services.verifier_session import SessionStore, issue_challenge, load_verifier_config, verify_with_session


def _canonical_json_bytes(value: Dict[str, Any]) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _read_json_path(path: str) -> Dict[str, Any]:
    return json.loads(Path(path).expanduser().read_text(encoding="utf-8"))


def _load_quote_verification_sidecar(evidence_bundle_path: str) -> Optional[Dict[str, Any]]:
    try:
        evidence_path = Path(evidence_bundle_path).expanduser().resolve()
    except Exception:
        return None
    sidecar_path = evidence_path.parent / "08_quote_verification.json"
    if not sidecar_path.is_file():
        return None
    try:
        return json.loads(sidecar_path.read_text(encoding="utf-8"))
    except Exception:
        return None


class Phase4VerifyRequest(BaseModel):
    manifest: Optional[Dict[str, Any]] = None
    manifest_path: Optional[str] = None
    attestation_envelope: Optional[Dict[str, Any]] = None
    attestation_envelope_path: Optional[str] = None
    evidence_bundle: Optional[Dict[str, Any]] = None
    evidence_bundle_path: Optional[str] = None
    quote_verification: Optional[Dict[str, Any]] = None
    quote_verification_path: Optional[str] = None
    pcr_baseline: Optional[Dict[str, Any]] = None
    pcr_baseline_path: Optional[str] = None
    require_sigstore: bool = False
    require_verifier_nonce: bool = True
    require_tpm_quote_verification: bool = True
    allow_attested_only_boot: bool = False
    allow_missing_boot_measurement_for_live_proof: bool = False
    # gen16: verifier session (nonce issued by this verifier) and AK credential proof
    session_id: Optional[str] = None
    credential_proof: Optional[str] = None

    def resolved_manifest(self) -> Dict[str, Any]:
        if self.manifest is not None:
            return self.manifest
        if self.manifest_path:
            return _read_json_path(self.manifest_path)
        raise ValueError("manifest or manifest_path is required")

    def resolved_attestation_envelope(self) -> Dict[str, Any]:
        if self.attestation_envelope is not None:
            return self.attestation_envelope
        if self.attestation_envelope_path:
            return _read_json_path(self.attestation_envelope_path)
        raise ValueError("attestation_envelope or attestation_envelope_path is required")

    def resolved_evidence_bundle(self) -> Dict[str, Any]:
        resolved_quote_verification = self.resolved_quote_verification()
        if self.evidence_bundle is not None:
            bundle = dict(self.evidence_bundle)
            if "quote_verification" not in bundle and resolved_quote_verification is not None:
                bundle["quote_verification"] = resolved_quote_verification
            elif "quote_verification" not in bundle and self.evidence_bundle_path:
                quote_verification = _load_quote_verification_sidecar(self.evidence_bundle_path)
                if quote_verification is not None:
                    bundle["quote_verification"] = quote_verification
            return bundle
        if self.evidence_bundle_path:
            bundle = _read_json_path(self.evidence_bundle_path)
            quote_verification = resolved_quote_verification or _load_quote_verification_sidecar(self.evidence_bundle_path)
            if quote_verification is not None:
                bundle["quote_verification"] = quote_verification
            return bundle
        raise ValueError("evidence_bundle or evidence_bundle_path is required")

    def resolved_quote_verification(self) -> Optional[Dict[str, Any]]:
        if self.quote_verification is not None:
            return self.quote_verification
        if self.quote_verification_path:
            return _read_json_path(self.quote_verification_path)
        return None

    def resolved_pcr_baseline(self) -> Optional[Dict[str, Any]]:
        if self.pcr_baseline is not None:
            return self.pcr_baseline
        if self.pcr_baseline_path:
            return _read_json_path(self.pcr_baseline_path)
        return None


class Phase4VerifyResponse(BaseModel):
    verifier: Dict[str, Any]
    trust_summary: Dict[str, Any]
    gate: Dict[str, Any]
    signed_verdict: Optional[Dict[str, Any]] = None


class _Ed25519VerdictSigner:
    def __init__(self, private_key_path: str, public_key_path: Optional[str] = None, *, key_id: str) -> None:
        from cryptography.hazmat.primitives import serialization

        self.key_id = key_id
        self._private = serialization.load_pem_private_key(
            Path(private_key_path).read_bytes(),
            password=None,
        )
        self._public_bytes = (
            Path(public_key_path).read_bytes()
            if public_key_path and Path(public_key_path).is_file()
            else self._private.public_key().public_bytes_raw()
        )

    @property
    def public_key_b64(self) -> str:
        return base64.b64encode(self._public_bytes).decode("ascii")

    def sign(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        signature = self._private.sign(_canonical_json_bytes(payload))
        return {
            "algorithm": "ed25519",
            "signature": base64.b64encode(signature).decode("ascii"),
            "verification_material": {
                "key_id": self.key_id,
                "public_key": self.public_key_b64,
            },
        }


def _load_signer_from_env() -> Optional[_Ed25519VerdictSigner]:
    private_key = str(os.environ.get("ARDA_VERIFIER_PRIVATE_KEY") or "").strip()
    if not private_key:
        return None
    public_key = str(os.environ.get("ARDA_VERIFIER_PUBLIC_KEY") or "").strip() or None
    key_id = str(os.environ.get("ARDA_VERIFIER_KEY_ID") or "arda-phase4-verifier").strip()
    return _Ed25519VerdictSigner(private_key, public_key, key_id=key_id)


def _signer_status_from_env() -> Dict[str, Any]:
    private_key = str(os.environ.get("ARDA_VERIFIER_PRIVATE_KEY") or "").strip()
    public_key = str(os.environ.get("ARDA_VERIFIER_PUBLIC_KEY") or "").strip() or None
    key_id = str(os.environ.get("ARDA_VERIFIER_KEY_ID") or "arda-phase4-verifier").strip()
    if not private_key:
        return {
            "configured": False,
            "enabled": False,
            "key_id": key_id,
            "error": None,
        }
    try:
        signer = _Ed25519VerdictSigner(private_key, public_key, key_id=key_id)
    except Exception as error:
        return {
            "configured": True,
            "enabled": False,
            "key_id": key_id,
            "error": str(error),
        }
    return {
        "configured": True,
        "enabled": True,
        "key_id": key_id,
        "error": None,
        "public_key_b64": signer.public_key_b64,
    }


def _build_signed_verdict(
    result: Dict[str, Any],
    signer: _Ed25519VerdictSigner,
    evidence_bundle: Optional[Dict[str, Any]] = None,
    *,
    nonce_issuer: Optional[str] = None,
    quote_check: Optional[Dict[str, Any]] = None,
    ek_chain: Optional[Dict[str, Any]] = None,
    ak_credential: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    issued_at = datetime.now(timezone.utc).isoformat()
    authorized_states = [
        state.strip()
        for state in str(os.environ.get("ARDA_VERIFIER_AUTHORIZED_STATES", "observe,enforce,lockdown,rescue")).split(",")
        if state.strip()
    ]
    # gen16: v2 payload signs the evidence summary (PCRs, quote, nonce, AK name, EK SPKI, boot id) too.
    evidence_summary = build_evidence_summary(
        result, evidence_bundle, nonce_issuer=nonce_issuer, quote_check=quote_check,
        ek_chain=ek_chain, ak_credential=ak_credential,
    )
    payload = verdict_payload_v2(
        result,
        evidence_summary,
        verdict_id="verdict-" + uuid.uuid4().hex,
        verifier_id=str(os.environ.get("ARDA_VERIFIER_ID") or "arda-phase4-remote-verifier"),
        issued_at=issued_at,
        authorized_states=authorized_states,
    )
    signed = signer.sign(payload)
    return {
        **payload,
        "signature_algorithm": signed["algorithm"],
        "signature": signed["signature"],
        "verification_material": signed["verification_material"],
    }


def _transparency_stub(result: Dict[str, Any], signed_verdict: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    seed = {
        "verdict_id": (signed_verdict or {}).get("verdict_id"),
        "manifest_id": result.get("manifest_id"),
        "manifest_digest": result.get("manifest_digest"),
        "attestation_timestamp": result.get("attestation_timestamp"),
    }
    entry_hash = "sha256:" + hashlib.sha256(_canonical_json_bytes(seed)).hexdigest()
    return {
        "integrated": False,
        "mode": "local-verifier-ledger-stub",
        "entry_hash": entry_hash,
        "verdict_id": (signed_verdict or {}).get("verdict_id"),
        "note": "append-only transparency backend not yet attached",
    }


app = FastAPI(title="ARDA Phase 4 Remote Verifier", version="1.0.0")


@app.get("/api/health")
def health() -> Dict[str, Any]:
    signer_status = _signer_status_from_env()
    return {
        "ok": True,
        "service": "arda-phase4-remote-verifier",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "signed_verdicts_enabled": signer_status["enabled"],
        "signer": signer_status,
        "verifier_id": str(os.environ.get("ARDA_VERIFIER_ID") or "arda-phase4-remote-verifier"),
    }


SESSIONS = SessionStore()


class Phase4ChallengeRequest(BaseModel):
    ak_public_tpm2b_b64: str
    ek_public_tpm2b_b64: str
    ek_certificate_b64: Optional[str] = None
    ek_intermediates_b64: Optional[list] = None


@app.post("/challenge/phase4")
def challenge_phase4(request: Phase4ChallengeRequest) -> Dict[str, Any]:
    """gen16: issue the quote nonce and an AK credential challenge (see verifier_session.py)."""
    try:
        config = load_verifier_config()
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"verifier config invalid: {exc}") from exc
    if config is None:
        raise HTTPException(status_code=404, detail="verifier sessions not configured (ARDA_VERIFIER_CONFIG unset)")
    try:
        return issue_challenge(SESSIONS, config, {
            "ak_public_tpm2b_b64": request.ak_public_tpm2b_b64,
            "ek_public_tpm2b_b64": request.ek_public_tpm2b_b64,
            "ek_certificate_b64": request.ek_certificate_b64,
            "ek_intermediates_b64": request.ek_intermediates_b64 or [],
        })
    except (ValueError, RuntimeError) as exc:
        raise HTTPException(status_code=400, detail=f"challenge failed: {exc}") from exc


@app.post("/verify/phase4", response_model=Phase4VerifyResponse)
def verify_phase4(request: Phase4VerifyRequest) -> Dict[str, Any]:
    service = OsEnforcementService(arm=False)
    try:
        try:
            manifest = request.resolved_manifest()
            attestation_envelope = request.resolved_attestation_envelope()
            evidence_bundle = request.resolved_evidence_bundle()
            pcr_baseline = request.resolved_pcr_baseline()
            # gen16: with ARDA_VERIFIER_CONFIG the verifier uses ITS OWN policy and baseline, checks the quote
            # itself against the nonce it issued, and ignores attester-supplied baseline / quote_verification.
            config = load_verifier_config()
            verifier_checks = None
            ignored_inputs = []
            if config is not None:
                if request.evidence_bundle is None or request.manifest is None or request.attestation_envelope is None:
                    raise ValueError("gen16 verifier requires inline manifest, attestation_envelope and evidence_bundle")
                if request.pcr_baseline is not None or request.pcr_baseline_path:
                    ignored_inputs.append("pcr_baseline")
                if request.quote_verification is not None or request.quote_verification_path or "quote_verification" in (request.evidence_bundle or {}):
                    ignored_inputs.append("quote_verification")
                os.environ["ARDA_PCR_POLICY_PATH"] = config.pcr_policy_path
                policy = load_pcr_policy(config.pcr_policy_path)
                pcr_baseline = _read_json_path(config.pcr_baseline_path)
                evidence_bundle = dict(request.evidence_bundle)
                evidence_bundle.pop("quote_verification", None)
                verifier_checks = verify_with_session(
                    SESSIONS, config,
                    session_id=request.session_id,
                    credential_proof_hex=request.credential_proof,
                    evidence_bundle=evidence_bundle,
                    pcr_policy_selection=policy.selection,
                )
                quote_check = verifier_checks.get("quote_check") or {}
                evidence_bundle["quote_verification"] = {
                    "ok": bool(quote_check.get("ok")),
                    "tool": quote_check.get("tool", "gen16.tpm_quote_verify"),
                    "reasons": quote_check.get("reasons") or ["no_verifier_quote_check"],
                    "verified_by": config.verifier_id,
                }
            gate = service.evaluate_phase4_attestation_gate(
                manifest,
                attestation_envelope,
                None,
                evidence_bundle,
                pcr_baseline,
                True if config is not None else request.require_tpm_quote_verification,
                False if config is not None else request.allow_attested_only_boot,
                False if config is not None else request.allow_missing_boot_measurement_for_live_proof,
                True if config is not None else request.require_verifier_nonce,
                request.require_sigstore,
            )
            if verifier_checks is not None:
                extra = list(verifier_checks["failures"])
                if extra:
                    gate["failures"] = list(gate.get("failures") or []) + extra
                    gate["ok"] = False
                    gate["local_attestation_passed"] = False
                    gate["production_ready"] = False
                gate["verifier_checks"] = {
                    "verifier_id": config.verifier_id,
                    "failures": extra,
                    "session": verifier_checks.get("session"),
                    "quote_check": verifier_checks.get("quote_check"),
                    "ek_chain": verifier_checks.get("ek_chain"),
                    "ak_credential": verifier_checks.get("ak_credential"),
                    "pcr_baseline_source": config.pcr_baseline_path,
                    "pcr_policy_source": config.pcr_policy_path,
                    "ignored_attester_inputs": ignored_inputs,
                }
        except Exception as exc:
            debug_context = {
                "error": str(exc),
                "request_flags": {
                    "require_sigstore": request.require_sigstore,
                    "require_verifier_nonce": request.require_verifier_nonce,
                    "require_tpm_quote_verification": request.require_tpm_quote_verification,
                    "allow_attested_only_boot": request.allow_attested_only_boot,
                    "allow_missing_boot_measurement_for_live_proof": request.allow_missing_boot_measurement_for_live_proof,
                },
                "paths_present": {
                    "manifest_path": bool(request.manifest_path),
                    "attestation_envelope_path": bool(request.attestation_envelope_path),
                    "evidence_bundle_path": bool(request.evidence_bundle_path),
                    "quote_verification_path": bool(request.quote_verification_path),
                    "pcr_baseline_path": bool(request.pcr_baseline_path),
                },
                "inline_present": {
                    "manifest": request.manifest is not None,
                    "attestation_envelope": request.attestation_envelope is not None,
                    "evidence_bundle": request.evidence_bundle is not None,
                    "quote_verification": request.quote_verification is not None,
                    "pcr_baseline": request.pcr_baseline is not None,
                },
                "resolved_bundle_summary": {
                    "has_quote_verification": isinstance(evidence_bundle.get("quote_verification"), dict),
                    "quote_verification_keys": sorted((evidence_bundle.get("quote_verification") or {}).keys()) if isinstance(evidence_bundle.get("quote_verification"), dict) else [],
                    "has_tpm_quote": isinstance(evidence_bundle.get("tpm_pcr_quote"), dict),
                    "bundle_keys": sorted(evidence_bundle.keys())[:40],
                } if "evidence_bundle" in locals() and isinstance(evidence_bundle, dict) else None,
            }
            raise HTTPException(status_code=400, detail={"message": f"phase4 verification failed: {exc}", "debug": debug_context}) from exc

        signer_status = _signer_status_from_env()
        if signer_status["configured"] and not signer_status["enabled"]:
            raise HTTPException(
                status_code=500,
                detail=f"verifier signer misconfigured: {signer_status['error']}",
            )
        signer = _load_signer_from_env()
        checks = gate.get("verifier_checks") or {}
        signed_verdict = (
            _build_signed_verdict(
                gate, signer, evidence_bundle,
                nonce_issuer=checks.get("verifier_id"),
                quote_check=checks.get("quote_check"),
                ek_chain=checks.get("ek_chain"),
                ak_credential=checks.get("ak_credential"),
            )
            if signer is not None
            else None
        )
        transparency_receipt = _transparency_stub(gate, signed_verdict)
        return {
            "verifier": {
                "service": "arda-phase4-remote-verifier",
                "verifier_id": str(os.environ.get("ARDA_VERIFIER_ID") or "arda-phase4-remote-verifier"),
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "signed_verdicts_enabled": signer_status["enabled"],
                "signer": signer_status,
            },
            "trust_summary": {
                "local_attestation_passed": gate.get("local_attestation_passed"),
                "externally_verifiable_attestation": gate.get("externally_verifiable_attestation"),
                "production_ready": gate.get("production_ready"),
                "attestation_envelope": {
                    "algorithm": gate.get("attestation_envelope_trust", {}).get("algorithm"),
                    "verification_mode": gate.get("attestation_envelope_trust", {}).get("verification_mode"),
                    "externally_verifiable": gate.get("attestation_envelope_trust", {}).get("externally_verifiable"),
                    "transparency_integrated": gate.get("attestation_envelope_trust", {}).get("transparency_integrated"),
                    "trust_mode": gate.get("attestation_envelope_trust", {}).get("trust_mode"),
                },
                "tpm_identity": gate.get("local_evidence", {}).get("tpm_identity"),
            },
            "gate": gate,
            "signed_verdict": signed_verdict,
            "transparency_receipt": transparency_receipt,
        }
    finally:
        service.shutdown()
