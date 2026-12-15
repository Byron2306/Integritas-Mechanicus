#!/usr/bin/env python3
"""Build the gen15 gradefix post-images from pinned pre-images (deterministic).

release/  byte copies of the live /usr/lib/arda/src/arda_os files (pinned below)
src/      new module tpm_ek_chain.py + the replacement Pluton verifier body
patched/  generated post-images (committed); --check rebuilds and compares.

None of these files is in /etc/arda/measured-paths.list or the gen15 measured
manifest, and none carries fs-verity (checked live 2026-12-15), so installing
them does not change gen15's measured identity.
"""
from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REL = HERE / "release"
SRC = HERE / "src"
OUT = HERE / "patched"

PRE = {
    "phase4_live_attestation.py": "884fd6b56695e2d0992d63f463c80414b2e62eaf5d8a0373d65f1c8d44e4a90f",
    "valinor_os_grade.py": "9f879da605f02b511f74e52e1bab1b133fae46d3c5c51758baaf89fb57793c21",
    "valinor_os_grade_live.py": "00942574bdf4d88f113b150e91ff2e0ed4975fbf19d92f08353f44d39a7dbb48",
}


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def replace_once(text: str, old: str, new: str, label: str) -> str:
    n = text.count(old)
    if n != 1:
        raise SystemExit(f"anchor {label!r} found {n} times (expected 1)")
    return text.replace(old, new)


def patch_live_attestation(text: str) -> str:
    start = text.index("    def _verify_microsoft_pluton_nv_ek_certificate(")
    end = text.index("    def _create_ak_with_createak(")
    body = (SRC / "pluton_verify_inprocess.pyfrag").read_text(encoding="utf-8")
    return text[:start] + body + text[end:]


def patch_os_grade(text: str) -> str:
    text = replace_once(
        text,
        "    signature_verified: bool,\n    now: datetime | None = None,\n) -> dict[str, Any]:\n",
        "    signature_verified: bool,\n    now: datetime | None = None,\n"
        "    ek_chain: Mapping[str, Any] | None = None,\n"
        "    require_ek_chain: bool = False,\n) -> dict[str, Any]:\n",
        "signature",
    )
    text = replace_once(
        text,
        "    hardware_rooted_os_grade = all(hardware_checks.values())\n",
        "    # GEN15 gradefix gf-20/gf-21: manufacturer_rooted in the signed verdict is\n"
        "    # computed as ek_certificate_present AND ak_certified_by_ek and ignores\n"
        "    # whether the EK chain verified. ek_chain is the grader's own in-process\n"
        "    # re-verification of the captured EK chain (valinor_os_grade_live). It is\n"
        "    # advisory until /etc/arda/os-grade-policy.json sets\n"
        "    # require_ek_chain_verified (gf-21), then it fails closed.\n"
        "    ek_chain_verified = bool((ek_chain or {}).get(\"verified\") is True)\n"
        "    if require_ek_chain:\n"
        "        hardware_checks[\"manufacturer_rooted_tpm\"] = bool(\n"
        "            hardware_checks[\"manufacturer_rooted_tpm\"] and ek_chain_verified\n"
        "        )\n\n"
        "    hardware_rooted_os_grade = all(hardware_checks.values())\n",
        "hardware_rooted",
    )
    text = replace_once(
        text,
        "        \"hardware_checks\": hardware_checks,\n        \"failures\": failures,\n    }\n",
        "        \"hardware_checks\": hardware_checks,\n        \"failures\": failures,\n"
        "        \"ek_chain\": dict(ek_chain) if ek_chain is not None else None,\n"
        "        \"ek_chain_policy\": \"fail_closed\" if require_ek_chain else \"advisory\",\n"
        "        \"advisory_checks\": {\"manufacturer_chain_verified\": ek_chain_verified},\n"
        "    }\n",
        "return",
    )
    return text


LIVE_HELPERS = '''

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
'''


def patch_os_grade_live(text: str) -> str:
    text = replace_once(text, "import json\nimport os\n", "import hashlib\nimport json\nimport os\n", "imports")
    text = replace_once(
        text,
        "from backend.services.valinor_os_grade import evaluate_valinor_os_grade\n",
        "try:  # GEN15 gradefix: a missing verifier must not break advisory grading\n"
        "    from backend.services.tpm_ek_chain import verify_pluton_ek\n"
        "except Exception as _ek_import_error:  # pragma: no cover - install-order guard\n"
        "    def verify_pluton_ek(*_args, _err=repr(_ek_import_error), **_kwargs):\n"
        "        return {\"chain_verified\": False, \"spki_match\": False, \"reason\": f\"tpm_ek_chain unavailable: {_err}\"}\n"
        "from backend.services.valinor_os_grade import evaluate_valinor_os_grade\n",
        "import grade",
    )
    text = replace_once(
        text,
        "\n\ndef _load_json(path: Path) -> dict[str, Any]:\n    return json.loads(path.read_text(encoding=\"utf-8\"))\n",
        "\n\ndef _load_json(path: Path) -> dict[str, Any]:\n    return json.loads(path.read_text(encoding=\"utf-8\"))\n" + LIVE_HELPERS,
        "helpers",
    )
    text = replace_once(
        text,
        "    report = evaluate_valinor_os_grade(\n"
        "        status=status,\n"
        "        verifier_result=verifier_result,\n"
        "        boot_measurement=boot_measurement,\n"
        "        signature_verified=signature_verified,\n"
        "    )\n",
        "    try:\n"
        "        ek_chain = inspect_ek_chain_evidence(verifier_result)\n"
        "    except Exception as exc:  # never let the advisory inspection break grading\n"
        "        ek_chain = {\"verified\": False, \"reason\": f\"ek_chain_inspection_error: {type(exc).__name__}\"}\n"
        "    report = evaluate_valinor_os_grade(\n"
        "        status=status,\n"
        "        verifier_result=verifier_result,\n"
        "        boot_measurement=boot_measurement,\n"
        "        signature_verified=signature_verified,\n"
        "        ek_chain=ek_chain,\n"
        "        require_ek_chain=require_ek_chain_from_policy(),\n"
        "    )\n",
        "evaluate call",
    )
    return text


PATCHERS = {
    "phase4_live_attestation.py": patch_live_attestation,
    "valinor_os_grade.py": patch_os_grade,
    "valinor_os_grade_live.py": patch_os_grade_live,
}


def build() -> dict[str, bytes]:
    outputs: dict[str, bytes] = {}
    for name, expected in PRE.items():
        data = (REL / name).read_bytes()
        if sha(data) != expected:
            raise SystemExit(f"pre-image {name} sha {sha(data)} != pinned {expected}")
        outputs[name] = PATCHERS[name](data.decode("utf-8")).encode("utf-8")
    outputs["tpm_ek_chain.py"] = (SRC / "tpm_ek_chain.py").read_bytes()
    return outputs


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true", help="rebuild and compare with patched/")
    ap.add_argument("--print-shas", action="store_true")
    args = ap.parse_args()
    outputs = build()
    rc = 0
    for name, data in sorted(outputs.items()):
        target = OUT / name
        if args.check:
            ok = target.is_file() and target.read_bytes() == data
            print(f"{'OK  ' if ok else 'DIFF'} {sha(data)}  {name}")
            rc |= 0 if ok else 1
        else:
            OUT.mkdir(exist_ok=True)
            target.write_bytes(data)
            print(f"{sha(data)}  {name}")
    for name, expected in PRE.items():
        if args.print_shas or not args.check:
            print(f"pre  {expected}  {name}")
    return rc


if __name__ == "__main__":
    sys.exit(main())
