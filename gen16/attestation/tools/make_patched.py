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
