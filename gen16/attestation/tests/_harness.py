"""Load gen16 patched modules under their production names (backend.services.*) without the ARDA runtime.

Only stubs what the modules import but the tests do not exercise (attestation_service envelope helpers,
os_enforcement_service). No root, no TPM, no network.
"""
from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import sys
import types
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
PATCHED = ROOT / "patched"
SRC = ROOT / "src"


def _ensure_pkg(name: str) -> types.ModuleType:
    if name not in sys.modules:
        module = types.ModuleType(name)
        module.__path__ = []  # type: ignore[attr-defined]
        sys.modules[name] = module
    return sys.modules[name]


def load(name: str, path: Path) -> types.ModuleType:
    _ensure_pkg("backend")
    _ensure_pkg("backend.services")
    full = f"backend.services.{name}"
    spec = importlib.util.spec_from_file_location(full, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[full] = module
    setattr(sys.modules["backend.services"], name, module)
    spec.loader.exec_module(module)
    return module


def stub_attestation_service(trust=None):
    module = types.ModuleType("backend.services.attestation_service")
    module.get_envelope_trust_report = lambda envelope: dict(trust or {"verified": True, "externally_verifiable": False})
    module.verify_envelope = lambda envelope: True
    _ensure_pkg("backend")
    _ensure_pkg("backend.services")
    sys.modules["backend.services.attestation_service"] = module
    return module


def pcr_policy():
    return load("pcr_policy", PATCHED / "pcr_policy.py")


def gate():
    stub_attestation_service()
    pcr_policy()
    return load("phase4_attestation_gate", PATCHED / "phase4_attestation_gate.py")


def hexval(seed: str) -> str:
    return hashlib.sha256(seed.encode()).hexdigest()


GEN16_PCRS = {str(i): hexval(f"pcr{i}") for i in (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 11, 14)}


def evidence(selection: str, pcrs: dict, **overrides) -> dict:
    """A local-evidence bundle shaped like 07_sovereign_attestation.json, internally consistent."""
    quote = b"quote-bytes"
    sig = b"sig-bytes"
    file_hashes = {
        "04_tpm_quote.bin": hashlib.sha256(quote).hexdigest(),
        "04_tpm_quote_sig.bin": hashlib.sha256(sig).hexdigest(),
    }
    bundle = {
        "boot_state": "LAWFUL_FULL",
        "boot_measurement": {"classification": "LAWFUL_FULL"},
        "tpm_pcr_quote": {
            "nonce": "ab" * 16,
            "nonce_source": "verifier_supplied",
            "pcr_selection": selection,
            "pcr_values": dict(pcrs),
            "quote_blob_b64": base64.b64encode(quote).decode(),
            "signature_blob_b64": base64.b64encode(sig).decode(),
            "ak_public_b64": base64.b64encode(b"ak").decode(),
            "silicon_signed": True,
        },
        "software_state_binding": {"available": True, "bound": True},
        "tpm_identity": {},
        "quote_verification": {"ok": True},
        "file_hashes": file_hashes,
        "chain_hash": hashlib.sha256("".join(v for _, v in sorted(file_hashes.items())).encode()).hexdigest(),
    }
    bundle.update(overrides)
    return bundle


def gen16_policy_dict(**overrides) -> dict:
    raw = json.loads((ROOT / "policy" / "pcr-policy-gen16.json").read_text())
    raw.update(overrides)
    return raw
