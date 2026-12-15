"""gen16: signed evidence summary and request_digest v2 for Phase 4 verifier verdicts.

gen15 signed only manifest_id/digest, attestation_timestamp, ok, production_ready and failures
(arda_phase4_verifier_service.py:212-223, post_boot_valinor_gate.py:651). PCR values, quote, nonce and identity sat
in the UNSIGNED 'gate' wrapper, and valinor_os_grade.py read them from there.

v2 puts an evidence_summary into the signed payload and folds it into request_digest:
  pcr policy id/digest/selection, every quoted PCR value, the baseline match result,
  quote attest/signature/pcr-blob sha256, nonce + who issued it, the TPM-signed clockInfo reset/restart counters,
  AK public sha256 + AK name, EK SPKI sha256 + EK chain result, attester boot_id, chain_hash, software binding.

Graders verify with verify_signed_verdict() against pinned verifier public keys and read facts ONLY from the
signed payload.
"""
from __future__ import annotations

import base64
import hashlib
import json
from typing import Any, Dict, Iterable, Optional

EVIDENCE_SCHEMA = "arda.phase4.evidence_summary.v1"
VERDICT_SCHEMA_V2 = "arda.phase4.verifier_result.v2"
SIGNATURE_FIELDS = ("signature_algorithm", "signature", "verification_material")


def canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _sha256_b64(text: Optional[str]) -> Optional[str]:
    if not text:
        return None
    try:
        return hashlib.sha256(base64.b64decode(text, validate=True)).hexdigest()
    except Exception:  # noqa: BLE001
        return None


def _ek_spki_sha256(quote: Dict[str, Any], identity: Dict[str, Any]) -> Optional[str]:
    cert = (identity.get("ek_certificate") or {})
    if cert.get("tpm_ek_spki_sha256"):
        claimed = str(cert["tpm_ek_spki_sha256"]).lower()
    else:
        claimed = None
    ek_b64 = quote.get("ek_public_b64") or (identity.get("endorsement_primary") or {}).get("public_pem_b64")
    if ek_b64:
        try:
            from backend.services.tpm_quote_verify import load_public_key, spki_sha256

            key, _, _ = load_public_key(base64.b64decode(ek_b64))
            return spki_sha256(key)
        except Exception:  # noqa: BLE001
            return claimed
    return claimed


def build_evidence_summary(
    gate_result: Dict[str, Any],
    local_evidence: Optional[Dict[str, Any]],
    *,
    nonce_issuer: Optional[str] = None,
    quote_check: Optional[Dict[str, Any]] = None,
    ek_chain: Optional[Dict[str, Any]] = None,
    ak_credential: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    local_evidence = local_evidence or {}
    quote = local_evidence.get("tpm_pcr_quote") or {}
    identity = local_evidence.get("tpm_identity") or {}
    binding = local_evidence.get("software_state_binding") or {}
    local_summary = gate_result.get("local_evidence") or {}
    evaluation = local_summary.get("pcr_evaluation") or {}
    policy = gate_result.get("pcr_policy") or evaluation.get("policy") or {}
    quote_check = quote_check or {}
    attest = quote_check.get("attest") or {}
    clock = attest.get("clock_info") or {}
    pcr_values = {str(int(k)): str(v).lower() for k, v in (quote.get("pcr_values") or {}).items()}
    return {
        "schema_version": EVIDENCE_SCHEMA,
        "boot_state": local_evidence.get("boot_state"),
        "pcr": {
            "policy_id": policy.get("policy_id"),
            "policy_digest": policy.get("policy_digest"),
            "selection": quote.get("pcr_selection"),
            "enforced_pcrs": policy.get("enforced_pcrs"),
            "values": dict(sorted(pcr_values.items(), key=lambda kv: int(kv[0]))),
            "baseline_match": evaluation.get("matched"),
            "mismatched_pcrs": sorted((evaluation.get("mismatches") or {}).keys(), key=int),
        },
        "quote": {
            "attest_sha256": quote_check.get("attest_sha256") or _sha256_b64(quote.get("quote_blob_b64")),
            "signature_sha256": quote_check.get("signature_sha256") or _sha256_b64(quote.get("signature_blob_b64")),
            "pcr_blob_sha256": _sha256_b64(quote.get("pcr_blob_b64")),
            "nonce": quote.get("nonce"),
            "nonce_source": quote.get("nonce_source"),
            "nonce_issuer": nonce_issuer,
            "verified_by": "verifier" if quote_check else "attester_embedded",
            "verified": bool(quote_check.get("ok")) if quote_check else bool((local_summary.get("tpm_quote_verification") or {}).get("ok")),
            "tpm_reset_count": clock.get("reset_count"),
            "tpm_restart_count": clock.get("restart_count"),
            "firmware_version": attest.get("firmware_version"),
        },
        "ak": {
            "public_sha256": _sha256_b64(quote.get("ak_public_b64")),
            "spki_sha256": quote_check.get("ak_spki_sha256"),
            "name": quote_check.get("ak_name") or quote.get("ak_name"),
            "qualified_signer_matches_ek_parent": quote_check.get("qualified_signer_matches_ek_parent"),
            "credential_activated": bool((ak_credential or {}).get("ok")),
        },
        "ek": {
            "spki_sha256": _ek_spki_sha256(quote, identity),
            "certificate_sha256": (identity.get("ek_certificate") or {}).get("certificate_sha256"),
            "chain_verified": bool((ek_chain or {}).get("ok")) if ek_chain is not None else None,
            "chain_checked_by": "verifier" if ek_chain is not None else None,
            "chain_root": (ek_chain or {}).get("root_subject") or (ek_chain or {}).get("anchor"),
        },
        "boot": {
            "boot_id": quote.get("boot_id") or local_evidence.get("boot_id"),
            "tpm_reset_count": clock.get("reset_count"),
        },
        "chain_hash": local_evidence.get("chain_hash"),
        "software_state_binding": {
            "bound": bool(binding.get("bound")),
            "manifest_id": binding.get("manifest_id"),
            "manifest_digest": binding.get("manifest_digest"),
            "generation": binding.get("generation"),
            "policy_generation": binding.get("policy_generation"),
        },
    }


def request_digest_v2(gate_result: Dict[str, Any], evidence_summary: Dict[str, Any]) -> str:
    return "sha256:" + hashlib.sha256(canonical({
        "manifest_id": gate_result.get("manifest_id"),
        "manifest_digest": gate_result.get("manifest_digest"),
        "attestation_timestamp": gate_result.get("attestation_timestamp"),
        "ok": bool(gate_result.get("ok")),
        "production_ready": bool(gate_result.get("production_ready")),
        "failures": list(gate_result.get("failures") or ()),
        "evidence_summary": evidence_summary,
    })).hexdigest()


def verdict_payload_v2(
    gate_result: Dict[str, Any],
    evidence_summary: Dict[str, Any],
    *,
    verdict_id: str,
    verifier_id: str,
    issued_at: str,
    authorized_states: Iterable[str],
) -> Dict[str, Any]:
    return {
        "schema_version": VERDICT_SCHEMA_V2,
        "verdict_id": verdict_id,
        "verifier_id": verifier_id,
        "manifest_id": gate_result.get("manifest_id"),
        "manifest_digest": gate_result.get("manifest_digest"),
        "attestation_timestamp": gate_result.get("attestation_timestamp"),
        "issued_at": issued_at,
        "ok": bool(gate_result.get("ok")),
        "production_ready": bool(gate_result.get("production_ready")),
        "local_attestation_passed": bool(gate_result.get("local_attestation_passed")),
        "externally_verifiable_attestation": bool(gate_result.get("externally_verifiable_attestation")),
        "failures": list(gate_result.get("failures") or ()),
        "authorized_states": list(authorized_states),
        "attestation_envelope_trust": dict(gate_result.get("attestation_envelope_trust") or {}),
        "tpm_identity": dict((gate_result.get("local_evidence") or {}).get("tpm_identity") or {}),
        "evidence_summary": evidence_summary,
        "request_digest_version": 2,
        "request_digest": request_digest_v2(gate_result, evidence_summary),
    }


def verify_signed_verdict(verdict: Dict[str, Any], trusted_keys: Dict[str, str]) -> Dict[str, Any]:
    """Check an ed25519-signed v2 verdict against pinned keys {key_id: base64 raw public key}.

    Returns {"ok", "reasons", "key_id", "payload"}; facts must be read from result["payload"] only.
    """
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    reasons = []
    material = verdict.get("verification_material") or {}
    key_id = material.get("key_id")
    payload = {k: v for k, v in verdict.items() if k not in SIGNATURE_FIELDS}
    if verdict.get("signature_algorithm") != "ed25519":
        reasons.append("signature_algorithm_not_ed25519")
    pinned = trusted_keys.get(str(key_id))
    if pinned is None:
        reasons.append("verifier_key_not_pinned")
    elif material.get("public_key") and material.get("public_key") != pinned:
        reasons.append("verification_material_differs_from_pin")
    if pinned is not None and not reasons:
        try:
            Ed25519PublicKey.from_public_bytes(base64.b64decode(pinned)).verify(
                base64.b64decode(verdict.get("signature") or ""), canonical(payload))
        except (InvalidSignature, ValueError):
            reasons.append("signature_invalid")
    if payload.get("schema_version") != VERDICT_SCHEMA_V2 or payload.get("request_digest_version") != 2:
        reasons.append("not_a_v2_verdict")
    elif payload.get("request_digest") != request_digest_v2(payload, payload.get("evidence_summary") or {}):
        reasons.append("request_digest_mismatch")
    return {"ok": not reasons, "reasons": reasons, "key_id": key_id, "payload": payload if not reasons else None}
