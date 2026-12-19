#!/usr/bin/env python3
"""Regenerate gen16/attestation/patched/<live file> from src/ by exact, counted replacements.

Every edit must match exactly once, so a drift in the live source fails loudly instead of patching the wrong spot.
Run from anywhere:  python3 gen16/attestation/tools/make_patched.py [--check]
--check exits 1 if a patched file differs from what this script would write.
New files (pcr_policy.py, ...) live directly in patched/ and are not generated.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
OUT = ROOT / "patched"

EDITS: dict[str, list[tuple[str, str, str]]] = {}


def edit(filename: str, label: str, old: str, new: str) -> None:
    EDITS.setdefault(filename, []).append((label, old, new))


def edit_block(filename: str, label: str, start: str, end: str, new: str) -> None:
    """Replace text from the unique 'start' up to (not including) the next 'end' after it."""
    EDITS.setdefault(filename, []).append((label, ("BLOCK", start, end), new))


# ---------------------------------------------------------------- piece 1: PCR set from policy (gate)
GATE = "phase4_attestation_gate.py"
edit(GATE, "p1-import",
     "from backend.services.attestation_service import get_envelope_trust_report, verify_envelope\n",
     "from backend.services.attestation_service import get_envelope_trust_report, verify_envelope\n"
     "from backend.services.pcr_policy import PcrPolicy, PcrPolicyError, checkquote_pcr_text, evaluate_pcrs, load_pcr_policy\n")
edit(GATE, "p1-evaluate-signature",
     "        *,\n        now: Optional[datetime] = None,\n    ) -> Dict[str, Any]:\n        current_time = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)\n        failures = []\n",
     "        *,\n        now: Optional[datetime] = None,\n        pcr_policy: Optional[Dict[str, Any]] = None,\n        pcr_policy_path: Optional[str] = None,\n    ) -> Dict[str, Any]:\n        current_time = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)\n        failures = []\n"
     "        # gen16: the PCR set comes from policy (inline > path > $ARDA_PCR_POLICY_PATH > default > legacy 0,1,7,11).\n"
     "        # A policy file that exists but is invalid fails closed.\n"
     "        try:\n"
     "            policy = load_pcr_policy(pcr_policy_path, inline=pcr_policy)\n"
     "        except (PcrPolicyError, OSError, ValueError) as error:\n"
     "            policy = None\n"
     "            failures.append(\"pcr_policy_invalid\")\n"
     "            pcr_policy_error = str(error)\n"
     "        else:\n"
     "            pcr_policy_error = None\n")
edit(GATE, "p1-pass-policy",
     "                require_verifier_nonce=require_verifier_nonce,\n            )\n            failures.extend(local_failures)\n",
     "                require_verifier_nonce=require_verifier_nonce,\n                policy=policy,\n                now=current_time,\n            )\n            failures.extend(local_failures)\n")
edit(GATE, "p1-report-policy",
     "            \"local_evidence\": local_evidence_summary,\n",
     "            \"local_evidence\": local_evidence_summary,\n"
     "            \"pcr_policy\": policy.summary() if policy is not None else {\"error\": pcr_policy_error},\n")
edit(GATE, "p1-local-signature",
     "        require_verifier_nonce: bool = False,\n    ) -> Tuple[Dict[str, Any], list]:\n        failures = []\n        tpm_quote = local_evidence.get(\"tpm_pcr_quote\", {})\n        pcr_values = _normalize_pcr_map(tpm_quote.get(\"pcr_values\", {}))\n        required_pcrs = (\"0\", \"1\", \"7\", \"11\")\n",
     "        require_verifier_nonce: bool = False,\n        policy: Optional[PcrPolicy] = None,\n        now: Optional[datetime] = None,\n    ) -> Tuple[Dict[str, Any], list]:\n        failures = []\n        if policy is None:\n            policy = load_pcr_policy()\n        tpm_quote = local_evidence.get(\"tpm_pcr_quote\", {})\n        pcr_values = _normalize_pcr_map(tpm_quote.get(\"pcr_values\", {}))\n        required_pcrs = policy.enforced_keys\n")
edit(GATE, "p1-selection",
     "        if tpm_quote.get(\"pcr_selection\") != \"sha256:0,1,7,11\":\n",
     "        if tpm_quote.get(\"pcr_selection\") != policy.selection:\n")
edit(GATE, "p1-pcr11-and-missing",
     "        if pcr_values.get(\"11\") in (None, \"\", \"0\" * 64):\n            failures.append(\"local_evidence_pcr11_zero\")\n\n        missing_pcrs = [pcr for pcr in required_pcrs if pcr not in pcr_values]\n        if missing_pcrs:\n            failures.append(\"local_evidence_pcr_missing\")\n",
     "        # gen16: missing/zero PCRs and the baseline comparison come from pcr_policy.evaluate_pcrs (below).\n")
edit(GATE, "p1-baseline",
     "        baseline_pcrs = {}\n        pcr_mismatches = {}\n        if pcr_baseline is not None:\n            baseline_pcrs = _normalize_pcr_map(pcr_baseline.get(\"pcrs\", {}))\n            for pcr in required_pcrs:\n                expected = baseline_pcrs.get(pcr)\n                actual = pcr_values.get(pcr)\n                if expected and actual and expected != actual:\n                    pcr_mismatches[pcr] = {\"expected\": expected, \"actual\": actual}\n            if pcr_mismatches:\n                failures.append(\"local_evidence_pcr_mismatch\")\n",
     "        pcr_evaluation = evaluate_pcrs(policy, pcr_values, pcr_baseline, now=now)\n        failures.extend(pcr_evaluation[\"failures\"])\n        baseline_pcrs = {key: True for key in pcr_evaluation[\"baseline_pcrs\"]}\n        pcr_mismatches = pcr_evaluation[\"mismatches\"]\n")
edit(GATE, "p1-summary",
     "            \"pcr_mismatches\": pcr_mismatches,\n",
     "            \"pcr_mismatches\": pcr_mismatches,\n            \"pcr_evaluation\": pcr_evaluation,\n            \"enforced_pcrs\": list(required_pcrs),\n")
edit(GATE, "p1-checkquote-text",
     "                pcr_lines = [\"sha256:\"]\n                for pcr_index in (\"0\", \"1\", \"7\", \"11\"):\n                    value = pcr_values.get(pcr_index)\n                    if value is not None:\n                        label = f\"{pcr_index:>2}\" if pcr_index != \"11\" else \"11\"\n                        pcr_lines.append(f\"  {label}: 0x{value.upper()}\")\n                with open(pcr_path, \"w\", encoding=\"utf-8\") as handle:\n                    handle.write(\"\\n\".join(pcr_lines) + \"\\n\")\n",
     "                with open(pcr_path, \"w\", encoding=\"utf-8\") as handle:\n                    handle.write(checkquote_pcr_text(load_pcr_policy(), pcr_values))\n")

# ---------------------------------------------------------------- piece 1: PCR set from policy (live capture)
LIVE = "phase4_live_attestation.py"
edit(LIVE, "p1-class-selection",
     "    PCR_SELECTION = \"sha256:0,1,7,11\"\n",
     "    # gen16: legacy constant kept for readers; the live selection comes from the PCR policy (pcr_selection()).\n"
     "    PCR_SELECTION = \"sha256:0,1,7,11\"\n\n"
     "    def pcr_selection(self) -> str:\n"
     "        from backend.services.pcr_policy import load_pcr_policy\n\n"
     "        return load_pcr_policy().selection\n")
for old in ("        pcrs = self._read_pcr_bank(self.PCR_SELECTION, raw_path)\n",):
    edit(LIVE, "p1-pcrread", old, "        pcrs = self._read_pcr_bank(self.pcr_selection(), raw_path)\n")
edit(LIVE, "p1-quote-selection",
     "                \"-l\",\n                self.PCR_SELECTION,\n",
     "                \"-l\",\n                self.pcr_selection(),\n")
edit(LIVE, "p1-quote-metadata",
     "            \"pcr_selection\": self.PCR_SELECTION,\n            \"quote_sha256\": quote_sha,\n",
     "            \"pcr_selection\": self.pcr_selection(),\n            \"quote_sha256\": quote_sha,\n")
edit(LIVE, "p1-bundle-selection",
     "                \"pcr_selection\": self.PCR_SELECTION,\n                \"pcr_values\": pcr_values,\n",
     "                \"pcr_selection\": self.pcr_selection(),\n                \"pcr_values\": pcr_values,\n")

# ---------------------------------------------------------------- piece 2: signed evidence summary + request_digest v2
VER = "arda_phase4_verifier_service.py"
edit(VER, "p2-import",
     "from backend.services.os_enforcement_service import OsEnforcementService\n",
     "from backend.services.os_enforcement_service import OsEnforcementService\n"
     "from backend.services.verdict_evidence import build_evidence_summary, verdict_payload_v2\n")
edit(VER, "p2-build-signature",
     "def _build_signed_verdict(result: Dict[str, Any], signer: _Ed25519VerdictSigner) -> Dict[str, Any]:\n",
     "def _build_signed_verdict(\n"
     "    result: Dict[str, Any],\n"
     "    signer: _Ed25519VerdictSigner,\n"
     "    evidence_bundle: Optional[Dict[str, Any]] = None,\n"
     "    *,\n"
     "    nonce_issuer: Optional[str] = None,\n"
     "    quote_check: Optional[Dict[str, Any]] = None,\n"
     "    ek_chain: Optional[Dict[str, Any]] = None,\n"
     "    ak_credential: Optional[Dict[str, Any]] = None,\n"
     ") -> Dict[str, Any]:\n")
edit_block(VER, "p2-payload-v2",
     "    payload = {\n        \"schema_version\": \"arda.phase4.verifier_result.v1\",\n",
     "    signed = signer.sign(payload)\n",
     "    # gen16: v2 payload signs the evidence summary (PCRs, quote, nonce, AK name, EK SPKI, boot id) too.\n"
     "    evidence_summary = build_evidence_summary(\n"
     "        result, evidence_bundle, nonce_issuer=nonce_issuer, quote_check=quote_check,\n"
     "        ek_chain=ek_chain, ak_credential=ak_credential,\n"
     "    )\n"
     "    payload = verdict_payload_v2(\n"
     "        result,\n"
     "        evidence_summary,\n"
     "        verdict_id=\"verdict-\" + uuid.uuid4().hex,\n"
     "        verifier_id=str(os.environ.get(\"ARDA_VERIFIER_ID\") or \"arda-phase4-remote-verifier\"),\n"
     "        issued_at=issued_at,\n"
     "        authorized_states=authorized_states,\n"
     "    )\n"
     )
edit(VER, "p2-call",
     "        signed_verdict = _build_signed_verdict(gate, signer) if signer is not None else None\n",
     "        signed_verdict = _build_signed_verdict(gate, signer, evidence_bundle) if signer is not None else None\n")

PB = "post_boot_valinor_gate.py"
edit(PB, "p2-import",
     "from backend.services.os_enforcement_service import OsEnforcementService  # noqa: E402\n",
     "from backend.services.os_enforcement_service import OsEnforcementService  # noqa: E402\n"
     "from backend.services.verdict_evidence import build_evidence_summary, verdict_payload_v2  # noqa: E402\n")
edit(PB, "p2-build-signature",
     "def _build_signed_verdict(result: dict, signer) -> dict | None:\n",
     "def _build_signed_verdict(result: dict, signer, evidence_bundle: dict | None = None, *, nonce_issuer: str | None = None) -> dict | None:\n")
edit_block(PB, "p2-payload-v2",
     "    payload = {\n        \"schema_version\": \"arda.phase4.verifier_result.v1\",\n        \"verdict_id\": \"verdict-\" + secrets.token_hex(16),\n",
     "    signature = signer.sign(_canonical_json_bytes(payload))\n",
     "    # gen16: local fallback signs the same v2 evidence summary as the remote verifier.\n"
     "    payload = verdict_payload_v2(\n"
     "        result,\n"
     "        build_evidence_summary(result, evidence_bundle, nonce_issuer=nonce_issuer),\n"
     "        verdict_id=\"verdict-\" + secrets.token_hex(16),\n"
     "        verifier_id=str(os.environ.get(\"ARDA_VERIFIER_ID\") or \"arda-phase4-remote-verifier\"),\n"
     "        issued_at=issued_at,\n"
     "        authorized_states=authorized_states,\n"
     "    )\n"
     )
edit(PB, "p2-call",
     "        signed_verdict = _build_signed_verdict(gate, signer) if signer is not None else None\n",
     "        signed_verdict = _build_signed_verdict(gate, signer, evidence_bundle, nonce_issuer=\"attester-local-fallback\") if signer is not None else None\n")

edit(LIVE, "p2-bundle-boot-id-ak-name",
     "                \"ek_public_b64\": ek_pub_b64,\n                \"silicon_signed\": bool(tpm_quote_b64),\n",
     "                \"ek_public_b64\": ek_pub_b64,\n                \"silicon_signed\": bool(tpm_quote_b64),\n"
     "                # gen16: boot id, AK TPM2B_PUBLIC + name for request_digest v2 and the verifier's own checks.\n"
     "                \"boot_id\": self._read_boot_id(),\n"
     "                \"ak_public_tpm2b_b64\": self._b64_file(os.path.join(evidence_dir, \"ak\", \"ak.pub\")) if os.path.exists(os.path.join(evidence_dir, \"ak\", \"ak.pub\")) else \"\",\n"
     "                \"ak_name\": open(os.path.join(evidence_dir, \"ak\", \"ak.name\"), \"rb\").read().hex() if os.path.exists(os.path.join(evidence_dir, \"ak\", \"ak.name\")) else None,\n")

# ---------------------------------------------------------------- piece 3 + 5: Acer-side session, own checks, own baseline
edit(VER, "p3-import",
     "from backend.services.verdict_evidence import build_evidence_summary, verdict_payload_v2\n",
     "from backend.services.verdict_evidence import build_evidence_summary, verdict_payload_v2\n"
     "from backend.services.pcr_policy import load_pcr_policy\n"
     "from backend.services.verifier_session import SessionStore, issue_challenge, load_verifier_config, verify_with_session\n")
edit(VER, "p3-request-fields",
     "    allow_missing_boot_measurement_for_live_proof: bool = False\n\n    def resolved_manifest(self) -> Dict[str, Any]:\n",
     "    allow_missing_boot_measurement_for_live_proof: bool = False\n"
     "    # gen16: verifier session (nonce issued by this verifier) and AK credential proof\n"
     "    session_id: Optional[str] = None\n"
     "    credential_proof: Optional[str] = None\n\n    def resolved_manifest(self) -> Dict[str, Any]:\n")
edit(VER, "p3-challenge-endpoint",
     "@app.post(\"/verify/phase4\", response_model=Phase4VerifyResponse)\n",
     "SESSIONS = SessionStore()\n\n\n"
     "class Phase4ChallengeRequest(BaseModel):\n"
     "    ak_public_tpm2b_b64: str\n"
     "    ek_public_tpm2b_b64: str\n"
     "    ek_certificate_b64: Optional[str] = None\n"
     "    ek_intermediates_b64: Optional[list] = None\n\n\n"
     "@app.post(\"/challenge/phase4\")\n"
     "def challenge_phase4(request: Phase4ChallengeRequest) -> Dict[str, Any]:\n"
     "    \"\"\"gen16: issue the quote nonce and an AK credential challenge (see verifier_session.py).\"\"\"\n"
     "    try:\n"
     "        config = load_verifier_config()\n"
     "    except Exception as exc:\n"
     "        raise HTTPException(status_code=500, detail=f\"verifier config invalid: {exc}\") from exc\n"
     "    if config is None:\n"
     "        raise HTTPException(status_code=404, detail=\"verifier sessions not configured (ARDA_VERIFIER_CONFIG unset)\")\n"
     "    try:\n"
     "        return issue_challenge(SESSIONS, config, {\n"
     "            \"ak_public_tpm2b_b64\": request.ak_public_tpm2b_b64,\n"
     "            \"ek_public_tpm2b_b64\": request.ek_public_tpm2b_b64,\n"
     "            \"ek_certificate_b64\": request.ek_certificate_b64,\n"
     "            \"ek_intermediates_b64\": request.ek_intermediates_b64 or [],\n"
     "        })\n"
     "    except (ValueError, RuntimeError) as exc:\n"
     "        raise HTTPException(status_code=400, detail=f\"challenge failed: {exc}\") from exc\n\n\n"
     "@app.post(\"/verify/phase4\", response_model=Phase4VerifyResponse)\n")
edit(VER, "p3-verify-own-inputs",
     "            pcr_baseline = request.resolved_pcr_baseline()\n            gate = service.evaluate_phase4_attestation_gate(\n",
     "            pcr_baseline = request.resolved_pcr_baseline()\n"
     "            # gen16: with ARDA_VERIFIER_CONFIG the verifier uses ITS OWN policy and baseline, checks the quote\n"
     "            # itself against the nonce it issued, and ignores attester-supplied baseline / quote_verification.\n"
     "            config = load_verifier_config()\n"
     "            verifier_checks = None\n"
     "            ignored_inputs = []\n"
     "            if config is not None:\n"
     "                if request.evidence_bundle is None or request.manifest is None or request.attestation_envelope is None:\n"
     "                    raise ValueError(\"gen16 verifier requires inline manifest, attestation_envelope and evidence_bundle\")\n"
     "                if request.pcr_baseline is not None or request.pcr_baseline_path:\n"
     "                    ignored_inputs.append(\"pcr_baseline\")\n"
     "                if request.quote_verification is not None or request.quote_verification_path or \"quote_verification\" in (request.evidence_bundle or {}):\n"
     "                    ignored_inputs.append(\"quote_verification\")\n"
     "                os.environ[\"ARDA_PCR_POLICY_PATH\"] = config.pcr_policy_path\n"
     "                policy = load_pcr_policy(config.pcr_policy_path)\n"
     "                pcr_baseline = _read_json_path(config.pcr_baseline_path)\n"
     "                evidence_bundle = dict(request.evidence_bundle)\n"
     "                evidence_bundle.pop(\"quote_verification\", None)\n"
     "                verifier_checks = verify_with_session(\n"
     "                    SESSIONS, config,\n"
     "                    session_id=request.session_id,\n"
     "                    credential_proof_hex=request.credential_proof,\n"
     "                    evidence_bundle=evidence_bundle,\n"
     "                    pcr_policy_selection=policy.selection,\n"
     "                )\n"
     "                quote_check = verifier_checks.get(\"quote_check\") or {}\n"
     "                evidence_bundle[\"quote_verification\"] = {\n"
     "                    \"ok\": bool(quote_check.get(\"ok\")),\n"
     "                    \"tool\": quote_check.get(\"tool\", \"gen16.tpm_quote_verify\"),\n"
     "                    \"reasons\": quote_check.get(\"reasons\") or [\"no_verifier_quote_check\"],\n"
     "                    \"verified_by\": config.verifier_id,\n"
     "                }\n"
     "            gate = service.evaluate_phase4_attestation_gate(\n")
edit(VER, "p3-gate-flags",
     "                request.require_tpm_quote_verification,\n                request.allow_attested_only_boot,\n                request.allow_missing_boot_measurement_for_live_proof,\n                request.require_verifier_nonce,\n                request.require_sigstore,\n            )\n",
     "                True if config is not None else request.require_tpm_quote_verification,\n"
     "                False if config is not None else request.allow_attested_only_boot,\n"
     "                False if config is not None else request.allow_missing_boot_measurement_for_live_proof,\n"
     "                True if config is not None else request.require_verifier_nonce,\n"
     "                request.require_sigstore,\n            )\n"
     "            if verifier_checks is not None:\n"
     "                extra = list(verifier_checks[\"failures\"])\n"
     "                if extra:\n"
     "                    gate[\"failures\"] = list(gate.get(\"failures\") or []) + extra\n"
     "                    gate[\"ok\"] = False\n"
     "                    gate[\"local_attestation_passed\"] = False\n"
     "                    gate[\"production_ready\"] = False\n"
     "                gate[\"verifier_checks\"] = {\n"
     "                    \"verifier_id\": config.verifier_id,\n"
     "                    \"failures\": extra,\n"
     "                    \"session\": verifier_checks.get(\"session\"),\n"
     "                    \"quote_check\": verifier_checks.get(\"quote_check\"),\n"
     "                    \"ek_chain\": verifier_checks.get(\"ek_chain\"),\n"
     "                    \"ak_credential\": verifier_checks.get(\"ak_credential\"),\n"
     "                    \"pcr_baseline_source\": config.pcr_baseline_path,\n"
     "                    \"pcr_policy_source\": config.pcr_policy_path,\n"
     "                    \"ignored_attester_inputs\": ignored_inputs,\n"
     "                }\n")
edit(VER, "p3-signed-call",
     "        signed_verdict = _build_signed_verdict(gate, signer, evidence_bundle) if signer is not None else None\n",
     "        checks = gate.get(\"verifier_checks\") or {}\n"
     "        signed_verdict = (\n"
     "            _build_signed_verdict(\n"
     "                gate, signer, evidence_bundle,\n"
     "                nonce_issuer=checks.get(\"verifier_id\"),\n"
     "                quote_check=checks.get(\"quote_check\"),\n"
     "                ek_chain=checks.get(\"ek_chain\"),\n"
     "                ak_credential=checks.get(\"ak_credential\"),\n"
     "            )\n"
     "            if signer is not None\n"
     "            else None\n"
     "        )\n")


# ---------------------------------------------------------------- piece 4: LAWFUL_FULL in the envelope
# attestation_service._get_boot_context() measured the host WITHOUT PCRs, so boot_measurement.classify_boot_state()
# never saw PCR 0,1,7,11 and capped the envelope at LAWFUL_PARTIAL, while the evidence bundle (which passes the quote
# PCRs) says LAWFUL_FULL. The envelope now measures with the PCRs of the same evidence bundle its quote binding uses.
ATTEST = "attestation_service.py"
edit(ATTEST, "p4-boot-context-with-evidence-pcrs",
     'def _get_boot_context() -> dict:\n    """Gets REAL boot measurements from the substrate."""\n    try:\n        from backend.services.boot_measurement import measure_boot_state\n        return measure_boot_state()\n',
     '''def _envelope_boot_pcrs(
    quote_bundle: Optional[Dict[str, Any]] = None,
    evidence_bundle_path: Optional[str] = None,
) -> tuple[Dict[str, str], str]:
    """gen16: PCR values for the envelope boot_context, from the same bundle _quote_bundle_sign() binds
    (quote_bundle, else evidence_bundle_path, else $ARDA_PHASE4_EVIDENCE_BUNDLE, else the latest capture).
    Returns ({}, reason) when no usable PCR map is found, which keeps the old (PCR-less) measurement."""
    bundle = quote_bundle
    source = "quote_bundle"
    if bundle is None:
        bundle_path = (
            evidence_bundle_path
            or os.getenv("ARDA_PHASE4_EVIDENCE_BUNDLE")
            or DEFAULT_PHASE4_EVIDENCE_BUNDLE_PATH
        )
        bundle = _read_json_if_exists(bundle_path)
        source = str(bundle_path)
    if not isinstance(bundle, dict):
        return {}, "evidence_bundle_unavailable"
    quote = bundle.get("tpm_pcr_quote")
    raw = quote.get("pcr_values") if isinstance(quote, dict) else None
    if not isinstance(raw, dict) or not raw:
        return {}, "evidence_bundle_without_pcr_values:" + source
    pcrs: Dict[str, str] = {}
    for key, value in raw.items():
        index = str(key).strip().lower()
        if index.startswith("pcr"):
            index = index[3:].lstrip("_")
        text = str(value or "").strip().lower()
        if text.startswith("0x"):
            text = text[2:]
        if index.isdigit() and text:
            pcrs[str(int(index))] = text
    if not pcrs:
        return {}, "evidence_bundle_pcr_values_unparseable:" + source
    return pcrs, source


def _get_boot_context(
    quote_bundle: Optional[Dict[str, Any]] = None,
    evidence_bundle_path: Optional[str] = None,
) -> dict:
    """Gets REAL boot measurements from the substrate, classified with the evidence bundle's quoted PCRs."""
    try:
        from backend.services.boot_measurement import measure_boot_state
        pcrs, pcr_source = _envelope_boot_pcrs(quote_bundle, evidence_bundle_path)
        context = dict(measure_boot_state(pcrs=pcrs or None))
        context["pcr_source"] = pcr_source
        return context
''')
edit(ATTEST, "p4-create-envelope-passes-bundle",
     "    boot_context = _get_boot_context()\n",
     "    boot_context = _get_boot_context(quote_bundle=quote_bundle, evidence_bundle_path=evidence_bundle_path)\n")


# ---------------------------------------------------------------- piece 5: Lenovo-side verifier session + AK activation
LIVE = "phase4_live_attestation.py"
edit(LIVE, "p5-nonce-provider-hook",
     "from typing import Any, Dict, Optional\n",
     "from typing import Any, Callable, Dict, Optional\n\n"
     "# gen16 piece 5: optional hook set by the post-boot gate in verifier-session mode. Called once this capture's AK/EK\n"
     "# exist and before the quote; returns the verifier-issued nonce. None (default) keeps gen15 behaviour.\n"
     "QUOTE_NONCE_PROVIDER: Optional[Callable[[str], str]] = None\n")
edit(LIVE, "p5-reset-provider-nonce",
     "        nonce_source = \"verifier_supplied\" if nonce else \"locally_generated\"\n",
     "        nonce_source = \"verifier_supplied\" if nonce else \"locally_generated\"\n        self._gen16_verifier_nonce = None  # gen16: per-capture; set only when the provider supplied the nonce\n")
edit(LIVE, "p5-call-provider-after-identity",
     "        tpm_identity = self._capture_tpm_identity(ak_dir, evidence_dir, timestamp)\n        ak_context = tpm_identity[\"ak_context_path\"]\n",
     "        tpm_identity = self._capture_tpm_identity(ak_dir, evidence_dir, timestamp)\n        ak_context = tpm_identity[\"ak_context_path\"]\n"
     "        if nonce is None and QUOTE_NONCE_PROVIDER is not None:\n"
     "            # Fail closed: a provider error aborts the capture; it never falls back to a local nonce.\n"
     "            nonce = QUOTE_NONCE_PROVIDER(evidence_dir)\n"
     "            if not isinstance(nonce, str) or not re.fullmatch(r\"[0-9a-f]{32,128}\", nonce):\n"
     "                raise Phase4LiveAttestationError(\"verifier nonce provider returned an invalid nonce\")\n"
     "            nonce_source = \"verifier_supplied\"\n")
edit(LIVE, "p5-metadata-nonce-source",
     "            \"nonce_source\": \"verifier_supplied\" if os.environ.get(\"ARDA_VERIFIER_NONCE\") == nonce else \"locally_generated\",\n            \"pcr_selection\": self.pcr_selection(),\n            \"quote_sha256\"",
     "            \"nonce_source\": \"verifier_supplied\" if (getattr(self, \"_gen16_verifier_nonce\", None) == nonce or os.environ.get(\"ARDA_VERIFIER_NONCE\") == nonce) else \"locally_generated\",\n            \"pcr_selection\": self.pcr_selection(),\n            \"quote_sha256\"")
# the bundle records nonce_source from the env only; the gate requires "verifier_supplied" when the verifier
# requires its nonce (gen16 Acer). Record the provider nonce on the service instance for _assemble_bundle.
edit(LIVE, "p5-remember-provider-nonce",
     "                raise Phase4LiveAttestationError(\"verifier nonce provider returned an invalid nonce\")\n",
     "                raise Phase4LiveAttestationError(\"verifier nonce provider returned an invalid nonce\")\n            self._gen16_verifier_nonce = nonce\n            quote_nonce = nonce\n")
edit(LIVE, "p5-bundle-nonce-source",
     "                \"nonce_source\": \"verifier_supplied\" if os.environ.get(\"ARDA_VERIFIER_NONCE\") == nonce else \"locally_generated\",\n",
     "                \"nonce_source\": \"verifier_supplied\" if (getattr(self, \"_gen16_verifier_nonce\", None) == nonce or os.environ.get(\"ARDA_VERIFIER_NONCE\") == nonce) else \"locally_generated\",\n")

POST = "post_boot_valinor_gate.py"
edit(POST, "p5-import",
     "from backend.services.verdict_evidence import build_evidence_summary, verdict_payload_v2  # noqa: E402\n",
     "from backend.services.verdict_evidence import build_evidence_summary, verdict_payload_v2  # noqa: E402\n"
     "from backend.services import phase4_live_attestation as _live_attestation  # noqa: E402\n"
     "from backend.services.ak_credential_client import VerifierSessionClient, session_mode_enabled  # noqa: E402\n")
edit(POST, "p5-post-session-fields",
     "    require_tpm_quote_verification: bool = True,\n) -> dict:\n",
     "    require_tpm_quote_verification: bool = True,\n    session_fields: dict | None = None,\n) -> dict:\n")
edit(POST, "p5-post-session-payload",
     "        \"require_tpm_quote_verification\": require_tpm_quote_verification,\n",
     "        \"require_tpm_quote_verification\": require_tpm_quote_verification,\n"
     "        **({k: session_fields[k] for k in (\"session_id\", \"credential_proof\")} if session_fields else {}),\n")
edit(POST, "p5-session-nonce",
     "                    nonce = secrets.token_hex(16)\n",
     "                    nonce = secrets.token_hex(16)\n"
     "                    # gen16 piece 5: with ARDA_GEN16_VERIFIER_SESSION=1 the nonce comes from the Acer's\n"
     "                    # /challenge/phase4 (requested inside the capture once the AK exists) and the AK credential\n"
     "                    # is activated on the TPM. Any failure raises: no local nonce is substituted.\n"
     "                    session_client = None\n"
     "                    if session_mode_enabled():\n"
     "                        session_client = VerifierSessionClient(verifier_url)\n"
     "                        _live_attestation.QUOTE_NONCE_PROVIDER = session_client.begin\n"
     "                        nonce = None\n"
     "                        attestation_context[\"verifier_session\"] = session_client.report\n")
edit(POST, "p5-session-capture",
     "                    capture = service.capture_phase4_live_attestation(str(DEFAULT_ATTEST_DIR), nonce=nonce)\n",
     "                    try:\n"
     "                        capture = service.capture_phase4_live_attestation(str(DEFAULT_ATTEST_DIR), nonce=nonce)\n"
     "                    finally:\n"
     "                        if session_client is not None:\n"
     "                            _live_attestation.QUOTE_NONCE_PROVIDER = None\n")
edit(POST, "p5-session-verify",
     "                        pcr_baseline_path=_resolve_pcr_baseline_path(),\n                        require_verifier_nonce=False,\n                    )\n",
     "                        pcr_baseline_path=_resolve_pcr_baseline_path(),\n                        require_verifier_nonce=session_client is not None,\n"
     "                        session_fields=session_client.finish(str(DEFAULT_ATTEST_DIR)) if session_client is not None else None,\n                    )\n")


def build() -> dict[str, str]:
    results = {}
    for filename, edits in EDITS.items():
        text = (SRC / filename).read_text(encoding="utf-8")
        for label, old, new in edits:
            if isinstance(old, tuple):
                _, start, end = old
                if text.count(start) != 1:
                    raise SystemExit(f"{filename}: block {label} start matched {text.count(start)} times (expected 1)")
                a = text.index(start)
                b = text.index(end, a)
                old = text[a:b]
            count = text.count(old)
            if count != 1:
                raise SystemExit(f"{filename}: edit {label} matched {count} times (expected 1)")
            text = text.replace(old, new)
        results[filename] = text
    return results


def main(argv: list[str]) -> int:
    results = build()
    drift = []
    for filename, text in results.items():
        target = OUT / filename
        if "--check" in argv:
            if not target.exists() or target.read_text(encoding="utf-8") != text:
                drift.append(filename)
        else:
            target.write_text(text, encoding="utf-8")
            print(f"wrote patched/{filename} ({sum(1 for e in EDITS[filename])} edits)")
    if drift:
        print("patched files out of date: " + ", ".join(drift))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
