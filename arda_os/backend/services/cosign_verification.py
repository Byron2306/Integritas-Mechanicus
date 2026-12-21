"""Cosign/Sigstore bundle verification for Arda artifacts (fail-closed).

Borrowed mechanism: sigstore/cosign. Arda previously (a) accepted any
envelope labelled "sigstore" without verifying it, and (b) skipped
``cosign verify-blob`` entirely on hosts without ``/opt/arda``. This
module is the single doorway for bundle verification:

  * missing ``cosign`` binary  -> verification FAILS (ok=False), unless a
    caller explicitly passes ``allow_missing_tool_insecure=True`` (dev
    only; the flag name is deliberately loud);
  * identity-based verification pins --certificate-identity and
    --certificate-oidc-issuer (Fulcio keyless) or a --key (KMS/keypair);
  * the same wrapper signs blobs at build time (``sign_blob``) so the
    kernel, UKI, BPF objects, policy manifests and ISO all carry
    offline-verifiable Sigstore bundles.

Verification is against bundles, so it works air-gapped given a local
trusted root (``--trusted-root`` / ``~/.sigstore``), matching Arda's
sovereign/offline posture. For a fully private Sigstore deployment,
point cosign at the private Fulcio/Rekor via its signing config.
"""

from __future__ import annotations

import json
import logging
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)


@dataclass
class CosignResult:
    ok: bool
    reason: str
    stdout: str = ""
    stderr: str = ""
    command: List[str] = field(default=None)  # type: ignore[assignment]

    def to_dict(self) -> Dict[str, Any]:
        return {"ok": self.ok, "reason": self.reason, "stderr": self.stderr[-2000:]}


def _run_cosign(argv: List[str], timeout: int = 120) -> CosignResult:
    tool = shutil.which("cosign")
    if tool is None:
        return CosignResult(ok=False, reason="cosign_tool_unavailable", command=argv)
    try:
        proc = subprocess.run([tool, *argv], capture_output=True, text=True, timeout=timeout, check=False)
    except OSError as exc:
        return CosignResult(ok=False, reason=f"cosign_exec_failed:{exc}", command=argv)
    return CosignResult(
        ok=proc.returncode == 0,
        reason="ok" if proc.returncode == 0 else "cosign_verification_failed",
        stdout=proc.stdout,
        stderr=proc.stderr,
        command=argv,
    )


def verify_fulcio_certificate_identity(cert_pem: Any, expected_identity: str) -> bool:
    """Pin-check a Fulcio-issued cert's SAN identity (cosign `--certificate-identity` value).

    Ties the rounds together: fulcio_ca issues 10-minute certs whose SAN
    email/URI is the OIDC identity; verifiers extract it here instead of
    trusting a caller-supplied string.
    """
    try:
        from .fulcio_ca import certificate_identity
    except Exception:  # pragma: no cover
        from fulcio_ca import certificate_identity  # type: ignore
    try:
        return certificate_identity(cert_pem) == expected_identity
    except Exception:
        return False


def verify_blob_with_bundle(
    artifact_path: str | Path,
    bundle_path: str | Path,
    *,
    certificate_identity: Optional[str] = None,
    certificate_oidc_issuer: Optional[str] = None,
    key_path: Optional[str] = None,
    trusted_root: Optional[str] = None,
    allow_missing_tool_insecure: bool = False,
) -> CosignResult:
    """Verify *artifact_path* against a Sigstore bundle produced by sign-blob.

    Exactly one trust anchor style must be chosen: key-based (``key_path``)
    or identity-based (identity + issuer). Identity-based with only one
    of the pair set is rejected locally -- silently half-pinned
    verification is how Arda got into trouble.
    """
    if bool(certificate_identity) != bool(certificate_oidc_issuer):
        return CosignResult(ok=False, reason="identity_and_issuer_must_be_pinned_together")
    if shutil.which("cosign") is None and not allow_missing_tool_insecure:
        return CosignResult(ok=False, reason="cosign_tool_unavailable")
    argv = ["verify-blob", "--bundle", str(bundle_path), str(artifact_path)]
    if key_path:
        argv += ["--key", str(key_path)]
    elif certificate_identity:
        argv += ["--certificate-identity", certificate_identity, "--certificate-oidc-issuer", certificate_oidc_issuer]  # type: ignore[arg-type]
    if trusted_root:
        argv += ["--trusted-root", str(trusted_root)]
    result = _run_cosign(argv)
    if result.reason == "cosign_tool_unavailable" and allow_missing_tool_insecure:
        logger.warning("INSECURE: cosign missing and allow_missing_tool_insecure=True; accepting %s", artifact_path)
        return CosignResult(ok=True, reason="insecure_missing_tool_allowed", command=argv)
    return result


def sign_blob(
    artifact_path: str | Path,
    bundle_path: str | Path,
    *,
    key: Optional[str] = None,
    identity_token: Optional[str] = None,
) -> CosignResult:
    """Sign a blob, always emitting a bundle (keyless/Fulcio by default)."""
    argv = ["sign-blob", "--bundle", str(bundle_path), "--yes", str(artifact_path)]
    if key:
        argv += ["--key", key]
    if identity_token:
        argv += ["--identity-token", identity_token]
    return _run_cosign(argv, timeout=300)


def inspect_bundle(bundle_path: str | Path) -> Dict[str, Any]:
    """Structural summary of a Sigstore bundle (diagnostics only).

    Presence of tlog entries/cert material is *reported*, never treated
    as verification -- only ``verify_blob_with_bundle`` verifies.
    """
    data = json.loads(Path(bundle_path).read_text(encoding="utf-8"))
    material = data.get("verificationMaterial") or {}
    tlog = material.get("tlogEntries") or []
    cert = material.get("certificate") or (material.get("x509CertificateChain") or {}).get("certificates")
    return {
        "has_tlog_entries": bool(tlog),
        "tlog_entry_count": len(tlog) if isinstance(tlog, list) else 0,
        "has_certificate_material": bool(cert),
        "media_type": data.get("mediaType", ""),
    }
