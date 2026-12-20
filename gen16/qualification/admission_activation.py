"""Admission activation gate for the gen16 admission-tier quorum (offline, 0 spend).

QUORUM-DESIGN.md: the admission tier is 3-of-4 with Acer required and 3 distinct failure domains, and
"the quorum certificate must be anchored in Rekor before activation". verdict_quorum.grade_quorum records
anchor_required=true for such policies but returns outcome=green without looking at any anchor. This gate
is the activation decision on top of the grader certificate:

  activate  only if outcome == green AND (anchor not required OR a verified anchor binds this certificate)
  blocked   otherwise, with reasons (grader reasons, anchor_required, anchor_unverified,
            anchor_certificate_mismatch)

It performs no network I/O and writes nothing.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

ANCHOR_SCHEMA = "arda.quorum.anchor_evidence.v1"


def evaluate_activation(cert: Dict[str, Any], anchor: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    reasons: List[str] = []
    if cert.get("outcome") != "green":
        reasons.append("quorum_" + str(cert.get("outcome")))
        reasons.extend(cert.get("reasons") or [])
    if cert.get("anchor_required"):
        if anchor is None:
            reasons.append("anchor_required")
        else:
            if anchor.get("schema") != ANCHOR_SCHEMA or anchor.get("verified") is not True:
                reasons.append("anchor_unverified")
            if anchor.get("certificate_digest") != cert.get("certificate_digest"):
                reasons.append("anchor_certificate_mismatch")
    return {"activation": "activate" if not reasons else "blocked", "reasons": reasons,
            "certificate_digest": cert.get("certificate_digest"), "anchor_required": bool(cert.get("anchor_required"))}


def test_anchor_for(cert: Dict[str, Any]) -> Dict[str, Any]:
    """Test-only anchor evidence describing a verified Rekor inclusion of this certificate (no real entry)."""
    return {"schema": ANCHOR_SCHEMA, "verified": True, "certificate_digest": cert.get("certificate_digest"),
            "note": "TEST FIXTURE ONLY - not a real Rekor entry"}
