"""Live adapter for restored Valinor OS-grade appraisal."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any

from backend.services.boot_measurement import measure_boot_state
from backend.services.os_enforcement_service import OsEnforcementService
from backend.services.phase4_rollout_control import (
    RolloutControlError,
    TrustedVerifierVerdict,
)
try:  # GEN15 gradefix: a missing verifier must not break advisory grading
    from backend.services.tpm_ek_chain import verify_pluton_ek
except Exception as _ek_import_error:  # pragma: no cover - install-order guard
    def verify_pluton_ek(*_args, _err=repr(_ek_import_error), **_kwargs):
        return {"chain_verified": False, "spki_match": False, "reason": f"tpm_ek_chain unavailable: {_err}"}
from backend.services.valinor_os_grade import evaluate_valinor_os_grade


DEFAULT_VERDICT = Path("/var/lib/arda/verifier/latest-verdict.json")
DEFAULT_VERIFIER_KEY = Path("/etc/arda/verifier/verifier-key.pub.pem")
DEFAULT_VERIFIER_KEY_ID = "arda-phase4-verifier"


def _load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


# GEN15 gradefix gf-20/gf-21 ------------------------------------------------
DEFAULT_EVIDENCE_BUNDLE = Path("/var/lib/arda/attestation/latest/07_sovereign_attestation.json")
DEFAULT_GRADE_POLICY = Path("/etc/arda/os-grade-policy.json")
PLUTON_DEVICE_EKICA = "03_pluton_device_ekica.der"
PLUTON_EK_PUBLIC = "03_pluton_ek_public.pem"


def _sha256_path(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def require_ek_chain_from_policy(policy_path: Path | None = None) -> bool:
    """True when the operator enabled fail-closed EK chain grading (gf-21).

    Missing policy file -> advisory (False). Unreadable or malformed policy ->
    fail closed (True): a policy that cannot be read must not weaken the grade.
    """
    path = policy_path or Path(os.environ.get("ARDA_OS_GRADE_POLICY") or DEFAULT_GRADE_POLICY)
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return False
    except Exception:
        return True
    if not isinstance(payload, dict):
        return True
    return payload.get("require_ek_chain_verified") is True


def _resolve_ek_cert_name(ek, file_hashes, evidence_dir):
    """Name of the EK certificate file inside the evidence directory.

    The bundle 07_sovereign_attestation.json is assembled by
    phase4_live_attestation._assemble_bundle, which copies only a summary of
    ek_certificate (present, source, nv_index, manufacturer, certificate_sha256,
    SPKI hashes, spki_match, chain_verified) and NOT certificate_path. So:
      1. certificate_path, if the bundle carries it;
      2. 03_tpm_identity.json in the same directory, only if that file is bound
         by the bundle's file_hashes;
      3. the capture's naming convention 03_ek_cert_<nv_index>.bin.
    Returns (name or "", source/diagnostic). The caller still requires the file
    to be listed in file_hashes and to match both that hash and certificate_sha256.
    """
    name = os.path.basename(str(ek.get("certificate_path") or ""))
    if name:
        return name, "bundle.certificate_path"
    ident_path = evidence_dir / "03_tpm_identity.json"
    if "03_tpm_identity.json" in file_hashes and ident_path.is_file():
        try:
            if _sha256_path(ident_path) == file_hashes["03_tpm_identity.json"]:
                ident = _load_json(ident_path)
                iek = ident.get("ek_certificate") or {}
                name = os.path.basename(str(iek.get("certificate_path") or ""))
                if name:
                    return name, "03_tpm_identity.json"
        except Exception:
            pass
    nv = str(ek.get("nv_index") or "")
    if nv.startswith("0x") and nv[2:] and all(c in "0123456789abcdefABCDEF" for c in nv[2:]):
        cand = f"03_ek_cert_{nv}.bin"
        if cand in file_hashes:
            return cand, "nv_index"
    cands = sorted(n for n in file_hashes if n.startswith("03_ek_cert_") and ek.get("certificate_sha256")
                   and file_hashes[n] == ek.get("certificate_sha256"))
    if len(cands) == 1:
        return cands[0], "file_hashes.certificate_sha256"
    return "", "no certificate_path in bundle, no bound 03_tpm_identity.json, no nv_index match"


def inspect_ek_chain_evidence(
    verifier_result: dict[str, Any],
    bundle_path: Path | None = None,
) -> dict[str, Any]:
    """Re-verify the captured TPM EK chain in-process and bind it to the verdict.

    verified is True only when: the evidence bundle's file_hashes reproduce its
    chain_hash, that chain_hash equals the one the verifier evaluated
    (gate.local_evidence.chain_hash), the EK cert / DEVICE EKICA / live EK
    public key files still hash to file_hashes, the capture itself reported
    chain_verified, and this grader's own in-process re-verification against
    the pinned Microsoft Pluton anchors succeeds with a matching SPKI.
    """
    bundle_path = bundle_path or Path(os.environ.get("ARDA_OS_GRADE_EVIDENCE_BUNDLE") or DEFAULT_EVIDENCE_BUNDLE)
    out: dict[str, Any] = {"verified": False, "bundle_path": str(bundle_path)}
    try:
        bundle = _load_json(bundle_path)
    except Exception as exc:
        out["reason"] = f"evidence_bundle_unreadable: {type(exc).__name__}"
        return out
    file_hashes = bundle.get("file_hashes") or {}
    recomputed = hashlib.sha256(
        "".join(value for _, value in sorted(file_hashes.items())).encode("utf-8")
    ).hexdigest() if file_hashes else None
    local = (verifier_result.get("gate") or {}).get("local_evidence") or {}
    out["bundle_chain_hash"] = bundle.get("chain_hash")
    out["verdict_chain_hash"] = local.get("chain_hash")
    if not recomputed or recomputed != bundle.get("chain_hash") or recomputed != local.get("chain_hash"):
        out["reason"] = "evidence_chain_hash_mismatch"
        return out
    identity = bundle.get("tpm_identity") or {}
    ek = identity.get("ek_certificate") or {}
    out["source"] = ek.get("source")
    out["capture_chain_verified"] = ek.get("chain_verified") is True
    out["capture_spki_match"] = ek.get("spki_match") is True
    out["capture_reason"] = ek.get("reason")
    if ek.get("source") != "microsoft_pluton_tpm_nv":
        out["reason"] = "unsupported_ek_source"
        return out
    evidence_dir = bundle_path.parent
    cert_name, cert_source = _resolve_ek_cert_name(ek, file_hashes, evidence_dir)
    out["ek_cert_name"] = cert_name
    out["ek_cert_name_source"] = cert_source
    if not cert_name:
        out["reason"] = f"ek_certificate_file_unresolved:{cert_source} (bundle {bundle_path})"
        return out
    for name in (cert_name, PLUTON_DEVICE_EKICA, PLUTON_EK_PUBLIC):
        path = evidence_dir / name
        if not path.is_file():
            out["reason"] = f"evidence_file_missing:{path}"
            return out
        if file_hashes.get(name) != _sha256_path(path):
            out["reason"] = f"evidence_file_hash_mismatch:{name}"
            return out
    cert_sha = ek.get("certificate_sha256")
    if cert_sha and file_hashes.get(cert_name) != cert_sha:
        out["reason"] = f"ek_certificate_sha256_mismatch:{cert_name}"
        return out
    regrade = verify_pluton_ek(
        str(evidence_dir / cert_name),
        str(evidence_dir / PLUTON_DEVICE_EKICA),
        str(evidence_dir / PLUTON_EK_PUBLIC),
    )
    out["regrade_chain_verified"] = regrade.get("chain_verified") is True
    out["regrade_spki_match"] = regrade.get("spki_match") is True
    out["regrade_reason"] = regrade.get("reason")
    out["root_sha256"] = regrade.get("root_sha256")
    out["chain_subjects"] = [entry.get("subject") for entry in regrade.get("chain", [])]
    out["verified"] = bool(
        out["capture_chain_verified"]
        and out["capture_spki_match"]
        and out["regrade_chain_verified"]
        and out["regrade_spki_match"]
    )
    out["reason"] = "ok" if out["verified"] else "ek_chain_not_verified"
    return out


def inspect_live_valinor_os_grade(
    *,
    verdict_path: Path = DEFAULT_VERDICT,
    verifier_public_key: Path = DEFAULT_VERIFIER_KEY,
    verifier_key_id: str = DEFAULT_VERIFIER_KEY_ID,
) -> dict[str, Any]:
    if verdict_path.is_file():
        verifier_result = _load_json(verdict_path)
    else:
        verifier_result = {
            "gate": {},
            "signed_verdict": {},
            "verifier": {},
        }

    signature_verified = False
    signature_error = None

    signed_verdict_present = isinstance(
        verifier_result.get("signed_verdict"),
        dict,
    ) and bool(verifier_result.get("signed_verdict"))

    if signed_verdict_present and verifier_public_key.is_file():
        try:
            verifier = TrustedVerifierVerdict(
                str(verifier_public_key),
                key_id=verifier_key_id,
            )
            verifier.verify(verifier_result)
            signature_verified = True
        except RolloutControlError as exc:
            signature_error = str(exc)
        except Exception as exc:
            signature_error = f"{type(exc).__name__}: {exc}"
    elif signed_verdict_present:
        signature_error = f"verifier public key missing: {verifier_public_key}"
    else:
        signature_error = f"verifier verdict missing: {verdict_path}"

    service = OsEnforcementService(arm=False)
    try:
        status = service.get_status()
    finally:
        service.shutdown()

    local_evidence = (
        (verifier_result.get("gate") or {}).get("local_evidence") or {}
    )
    pcr_values = (
        (local_evidence.get("boot_measurement") or {}).get("pcrs") or {}
    )
    boot_measurement = measure_boot_state(pcrs=pcr_values)

    try:
        ek_chain = inspect_ek_chain_evidence(verifier_result)
    except Exception as exc:  # never let the advisory inspection break grading
        ek_chain = {"verified": False, "reason": f"ek_chain_inspection_error: {type(exc).__name__}"}
    report = evaluate_valinor_os_grade(
        status=status,
        verifier_result=verifier_result,
        boot_measurement=boot_measurement,
        signature_verified=signature_verified,
        ek_chain=ek_chain,
        require_ek_chain=require_ek_chain_from_policy(),
    )

    report["verifier_signature_verified"] = signature_verified
    report["verifier_signature_error"] = signature_error
    report["verdict_path"] = str(verdict_path)
    report["verifier_public_key"] = str(verifier_public_key)

    return report
