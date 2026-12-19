"""gen16 PCR policy: which PCRs are quoted and enforced comes from a policy file, not from code.

The gate (phase4_attestation_gate.py), the live capture (phase4_live_attestation.py) and the Acer verifier all
read the same schema. Each side loads its OWN copy: the Lenovo from ARDA_PCR_POLICY_PATH or
/etc/arda/attestation/pcr-policy.json, the Acer from its verifier config. The Acer never takes a policy or a
baseline from the request (see arda_phase4_verifier_service.py, gen16).

Schema arda.pcr_policy.v1:
{
  "schema_version": "arda.pcr_policy.v1",
  "policy_id": "gen16-pcr-0-1-4-7-8-9-11",
  "bank": "sha256",
  "enforced_pcrs": [0, 1, 4, 7, 8, 9, 11],     # quoted, must equal baseline (or a live pre-approved candidate)
  "advisory_pcrs": [2, 3, 5, 6, 14],            # quoted and reported, never fail the gate
  "nonzero_pcrs": [11],                         # must not be all-zero / missing
  "strict_baseline": true,                      # a missing baseline value for an enforced PCR fails
  "pre_approved": [                             # predicted values for a pending kernel/grub update
    {"candidate_id": "...", "reason": "...", "approved_by": "byron", "not_after": "2027-01-01T00:00:00Z",
     "pcrs": {"4": "<hex>", "8": "<hex>", "9": "<hex>"}, "source": {...prediction report digest...}}
  ]
}

With no policy file the legacy gen15 behaviour (0,1,7,11, lenient baseline) is kept so that shipping this code
alone changes nothing until a policy is installed.
"""
from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple

SCHEMA_VERSION = "arda.pcr_policy.v1"
DEFAULT_POLICY_PATH = "/etc/arda/attestation/pcr-policy.json"
LEGACY_ENFORCED = (0, 1, 7, 11)
GEN16_TARGET_ENFORCED = (0, 1, 4, 7, 8, 9, 11)
ZERO = "0" * 64
MAX_CANDIDATE_DAYS = 30


class PcrPolicyError(ValueError):
    pass


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _parse_utc(text: str) -> datetime:
    parsed = datetime.fromisoformat(str(text).replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _pcr_list(values: Iterable[Any], what: str) -> Tuple[int, ...]:
    out = []
    for value in values or ():
        try:
            index = int(value)
        except (TypeError, ValueError) as error:
            raise PcrPolicyError(f"{what}: not an integer PCR index: {value!r}") from error
        if not 0 <= index <= 23:
            raise PcrPolicyError(f"{what}: PCR index out of range: {index}")
        out.append(index)
    if len(set(out)) != len(out):
        raise PcrPolicyError(f"{what}: duplicate PCR index")
    return tuple(sorted(out))


def normalize_pcr_map(values: Optional[Dict[Any, Any]]) -> Dict[str, str]:
    normalized: Dict[str, str] = {}
    for key, value in (values or {}).items():
        text = str(value).strip().lower()
        if text.startswith("0x"):
            text = text[2:]
        normalized[str(int(key))] = text
    return normalized


@dataclass(frozen=True)
class PcrPolicy:
    policy_id: str
    bank: str
    enforced_pcrs: Tuple[int, ...]
    advisory_pcrs: Tuple[int, ...] = ()
    nonzero_pcrs: Tuple[int, ...] = (11,)
    strict_baseline: bool = False
    pre_approved: Tuple[Dict[str, Any], ...] = ()
    source: str = "builtin-legacy"
    digest: str = ""
    raw: Dict[str, Any] = field(default_factory=dict, compare=False, repr=False)

    @property
    def quoted_pcrs(self) -> Tuple[int, ...]:
        return tuple(sorted(set(self.enforced_pcrs) | set(self.advisory_pcrs)))

    @property
    def selection(self) -> str:
        """tpm2-tools PCR selection for quote/pcrread, e.g. sha256:0,1,4,7,8,9,11."""
        return f"{self.bank}:" + ",".join(str(p) for p in self.quoted_pcrs)

    @property
    def enforced_keys(self) -> Tuple[str, ...]:
        return tuple(str(p) for p in self.enforced_pcrs)

    def summary(self) -> Dict[str, Any]:
        return {
            "policy_id": self.policy_id,
            "policy_digest": self.digest,
            "source": self.source,
            "bank": self.bank,
            "selection": self.selection,
            "enforced_pcrs": list(self.enforced_pcrs),
            "advisory_pcrs": list(self.advisory_pcrs),
            "strict_baseline": self.strict_baseline,
            "pre_approved_candidates": [c.get("candidate_id") for c in self.pre_approved],
        }


def legacy_policy() -> PcrPolicy:
    raw = {"schema_version": SCHEMA_VERSION, "policy_id": "legacy-gen15-0-1-7-11", "bank": "sha256",
           "enforced_pcrs": list(LEGACY_ENFORCED), "advisory_pcrs": [], "nonzero_pcrs": [11],
           "strict_baseline": False, "pre_approved": []}
    return parse_policy(raw, source="builtin-legacy")


def parse_policy(raw: Dict[str, Any], *, source: str = "inline") -> PcrPolicy:
    if not isinstance(raw, dict):
        raise PcrPolicyError("policy must be a JSON object")
    if raw.get("schema_version") != SCHEMA_VERSION:
        raise PcrPolicyError(f"unsupported schema_version {raw.get('schema_version')!r}")
    bank = str(raw.get("bank") or "sha256")
    if bank != "sha256":
        raise PcrPolicyError("only the sha256 bank is supported")
    enforced = _pcr_list(raw.get("enforced_pcrs"), "enforced_pcrs")
    if not enforced:
        raise PcrPolicyError("enforced_pcrs is empty")
    advisory = _pcr_list(raw.get("advisory_pcrs") or (), "advisory_pcrs")
    if set(advisory) & set(enforced):
        raise PcrPolicyError("a PCR cannot be both enforced and advisory")
    nonzero = _pcr_list(raw.get("nonzero_pcrs") or (), "nonzero_pcrs")
    if not set(nonzero) <= set(enforced):
        raise PcrPolicyError("nonzero_pcrs must be enforced")
    candidates = []
    for candidate in raw.get("pre_approved") or ():
        if not isinstance(candidate, dict) or not candidate.get("candidate_id"):
            raise PcrPolicyError("pre_approved entry needs candidate_id")
        if not candidate.get("not_after"):
            raise PcrPolicyError(f"pre_approved {candidate['candidate_id']}: not_after is required")
        _parse_utc(candidate["not_after"])
        pcrs = normalize_pcr_map(candidate.get("pcrs"))
        if not pcrs:
            raise PcrPolicyError(f"pre_approved {candidate['candidate_id']}: no pcrs")
        if not set(pcrs) <= {str(p) for p in enforced}:
            raise PcrPolicyError(f"pre_approved {candidate['candidate_id']}: pcrs outside enforced set")
        for value in pcrs.values():
            if len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
                raise PcrPolicyError(f"pre_approved {candidate['candidate_id']}: not a sha256 hex value")
        candidates.append({**candidate, "pcrs": pcrs})
    return PcrPolicy(
        policy_id=str(raw.get("policy_id") or "unnamed"),
        bank=bank,
        enforced_pcrs=enforced,
        advisory_pcrs=advisory,
        nonzero_pcrs=nonzero,
        strict_baseline=bool(raw.get("strict_baseline", True)),
        pre_approved=tuple(candidates),
        source=source,
        digest="sha256:" + hashlib.sha256(_canonical(raw)).hexdigest(),
        raw=raw,
    )


def load_pcr_policy(path: Optional[str] = None, *, inline: Optional[Dict[str, Any]] = None) -> PcrPolicy:
    """Load the policy. Precedence: inline dict, explicit path, $ARDA_PCR_POLICY_PATH, default path, legacy.

    A policy file that exists but does not parse raises (fail closed); only an absent file falls back.
    """
    if inline is not None:
        return parse_policy(inline, source="inline")
    candidate = path or os.environ.get("ARDA_PCR_POLICY_PATH") or DEFAULT_POLICY_PATH
    if not os.path.exists(candidate):
        if path:
            raise PcrPolicyError(f"policy file not found: {candidate}")
        return legacy_policy()
    with open(candidate, "r", encoding="utf-8") as handle:
        raw = json.load(handle)
    return parse_policy(raw, source=candidate)


def evaluate_pcrs(
    policy: PcrPolicy,
    pcr_values: Dict[Any, Any],
    baseline: Optional[Dict[str, Any]],
    *,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Compare quoted PCRs with the baseline under the policy.

    Returns {"failures": [...], "mismatches": {...}, "matched": "baseline"|"pre_approved:<id>"|None, ...}.
    A pre-approved candidate overrides only the PCRs it names; every enforced PCR must still match the merged
    expectation, and the candidate must not be expired. Candidates never apply without a baseline.
    """
    current = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    actual = normalize_pcr_map(pcr_values)
    failures: List[str] = []
    missing = [k for k in policy.enforced_keys if k not in actual]
    if missing:
        failures.append("local_evidence_pcr_missing")
    for index in policy.nonzero_pcrs:
        if actual.get(str(index)) in (None, "", ZERO):
            failures.append(f"local_evidence_pcr{index}_zero")

    baseline_pcrs = normalize_pcr_map((baseline or {}).get("pcrs")) if baseline is not None else {}
    result: Dict[str, Any] = {
        "policy": policy.summary(),
        "present_pcrs": sorted(actual, key=int),
        "missing_enforced_pcrs": missing,
        "baseline_present": baseline is not None,
        "baseline_pcrs": sorted(baseline_pcrs, key=int),
        "baseline_missing_enforced": [],
        "mismatches": {},
        "advisory_mismatches": {},
        "matched": None,
        "expired_candidates": [],
    }
    if baseline is None:
        if policy.strict_baseline:
            failures.append("local_evidence_pcr_baseline_missing")
        result["failures"] = failures
        return result

    baseline_missing = [k for k in policy.enforced_keys if not baseline_pcrs.get(k)]
    result["baseline_missing_enforced"] = baseline_missing
    if baseline_missing and policy.strict_baseline:
        failures.append("local_evidence_pcr_baseline_incomplete")

    def mismatches_against(expected: Dict[str, str]) -> Dict[str, Dict[str, str]]:
        out = {}
        for key in policy.enforced_keys:
            want = expected.get(key)
            got = actual.get(key)
            if not want or not got:
                continue  # missing values are reported separately above
            if want != got:
                out[key] = {"expected": want, "actual": got}
        return out

    base_mismatch = mismatches_against(baseline_pcrs)
    for index in policy.advisory_pcrs:
        key = str(index)
        if baseline_pcrs.get(key) and actual.get(key) and baseline_pcrs[key] != actual[key]:
            result["advisory_mismatches"][key] = {"expected": baseline_pcrs[key], "actual": actual[key]}

    if not base_mismatch:
        result["matched"] = "baseline"
    else:
        for candidate in policy.pre_approved:
            if _parse_utc(candidate["not_after"]) < current:
                result["expired_candidates"].append(candidate["candidate_id"])
                continue
            merged = {**baseline_pcrs, **candidate["pcrs"]}
            if not mismatches_against(merged):
                result["matched"] = "pre_approved:" + str(candidate["candidate_id"])
                result["matched_candidate"] = {
                    "candidate_id": candidate["candidate_id"],
                    "reason": candidate.get("reason"),
                    "approved_by": candidate.get("approved_by"),
                    "not_after": candidate["not_after"],
                }
                break
        if result["matched"] is None:
            result["mismatches"] = base_mismatch
            failures.append("local_evidence_pcr_mismatch")
    result["failures"] = failures
    return result


def checkquote_pcr_text(policy: PcrPolicy, pcr_values: Dict[Any, Any]) -> str:
    """The text PCR file tpm2_checkquote -f accepts when no binary PCR blob is available."""
    actual = normalize_pcr_map(pcr_values)
    lines = [f"{policy.bank}:"]
    for index in policy.quoted_pcrs:
        value = actual.get(str(index))
        if value is not None:
            lines.append(f"  {index:>2}: 0x{value.upper()}")
    return "\n".join(lines) + "\n"


def add_candidate(raw_policy: Dict[str, Any], candidate: Dict[str, Any], *, now: Optional[datetime] = None) -> Dict[str, Any]:
    """Return a new policy dict with the candidate pre-approved (replacing one with the same id).

    Enforces not_after <= now + MAX_CANDIDATE_DAYS and validates the result with parse_policy.
    """
    current = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    not_after = _parse_utc(candidate["not_after"])
    if not_after <= current:
        raise PcrPolicyError("candidate already expired")
    if (not_after - current).days > MAX_CANDIDATE_DAYS:
        raise PcrPolicyError(f"candidate not_after more than {MAX_CANDIDATE_DAYS} days ahead")
    updated = json.loads(json.dumps(raw_policy))
    others = [c for c in updated.get("pre_approved") or () if c.get("candidate_id") != candidate["candidate_id"]]
    updated["pre_approved"] = others + [candidate]
    parse_policy(updated)
    return updated


def prune_expired(raw_policy: Dict[str, Any], *, now: Optional[datetime] = None) -> Dict[str, Any]:
    current = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    updated = json.loads(json.dumps(raw_policy))
    updated["pre_approved"] = [c for c in updated.get("pre_approved") or () if _parse_utc(c["not_after"]) >= current]
    return updated
