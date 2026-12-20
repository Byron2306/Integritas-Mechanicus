#!/usr/bin/env python3
"""Controlled failure-mode proof harness for Mandatory Production Quorum Enforcement (gen17).

Runs completely offline/isolated (0 root writes, 0 network, 0 Cloudflare/Rekor spend)
using deterministic Ed25519 witness keys and evaluates all 10 mandatory enforcement
scenarios against BOTH the arda-grade evaluator and the FOEDUS Sophia projection
refresh pre-flight gate. Emits a deterministic JSON report + canonical SHA-256 digest.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import quorum_enforcement as qe  # noqa: E402
import quorum_shadow as qs  # noqa: E402

vq = qe.vq

SCHEMA_PROOF_REPORT = "arda.gen17.mandatory_quorum_enforcement_proof.v1"
FIXED_NOW = datetime(2026, 12, 20, 9, 0, 0, tzinfo=timezone.utc)
LIVE_BOOT_ID = "82ca22e1-f55d-47fd-9453-5b3adf60b1c6"
OTHER_BOOT_ID = "9e545504-f5e6-484c-b2a0-eff558427943"


def _det_key(label: str) -> Ed25519PrivateKey:
    seed = hashlib.sha256(f"arda-gen17-proof-witness:{label}".encode("utf-8")).digest()
    return Ed25519PrivateKey.from_private_bytes(seed)


def _raw_pub(sk: Ed25519PrivateKey) -> bytes:
    return sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _make_fixture(domains: Optional[Dict[str, str]] = None, *, min_distinct_domains: int = 2):
    domains = domains or {
        "acer:debian-1": "lan-acer",
        "hf:Byron230686.arda-pq-policy-witness": "cloud-hf",
        "github:Byron2306.arda-pq-witnesses.routine": "cloud-github",
    }
    classes = {
        "acer:debian-1": "lan-hardware",
        "hf:Byron230686.arda-pq-policy-witness": "cloud-space",
        "github:Byron2306.arda-pq-witnesses.routine": "ci-workflow",
    }
    keys: Dict[str, Ed25519PrivateKey] = {}
    witnesses: List[Dict[str, Any]] = []
    for wid in sorted(domains.keys()):
        sk = _det_key(wid)
        pub = _raw_pub(sk)
        keys[wid] = sk
        witnesses.append({
            "witness_id": wid,
            "witness_class": classes[wid],
            "failure_domain": domains[wid],
            "sig_scheme": "ed25519",
            "key_id": hashlib.sha256(pub).hexdigest(),
            "public_key_b64": base64.b64encode(pub).decode("ascii"),
            "required": False,
            "not_after": "2027-12-31T23:59:59Z",
        })
    policy = {
        "schema": "arda.quorum.policy.v1",
        "policy_id": "arda-gen17-proof-routine-v1",
        "tier": "routine",
        "k": 2,
        "min_distinct_domains": min_distinct_domains,
        "reject_veto": True,
        "require_rekor": False,
        "round_ttl_s": 900,
        "max_clock_skew_s": 120,
        "max_vote_ttl_s": 900,
        "witnesses": witnesses,
    }
    psha = vq.policy_sha256(policy)
    rnd = vq.new_round(policy, FIXED_NOW, rand=lambda n: bytes((i * 7 + 3) % 256 for i in range(n)))
    pcrs = {p: hashlib.sha256(f"pcr-{p}".encode("utf-8")).hexdigest() for p in vq.REQUIRED_PCRS}
    request = {
        "schema": "arda.verdict_request.v16",
        "generation": 16,
        "host": {
            "ek_pub_sha256": "11" * 32,
            "ak_pub_sha256": "22" * 32,
            "ak_pub_pem": "-----BEGIN PUBLIC KEY-----\nPROOF\n-----END PUBLIC KEY-----\n",
        },
        "round": rnd,
        "manifest": {"manifest_id": "measured-6524e9b6e6264525a57af8a4636cdda9", "manifest_digest": "33" * 32},
        "attestation_timestamp": vq.fmt_time(FIXED_NOW - timedelta(seconds=10)),
        "quote": {
            "attest_b64": "AA==",
            "signature_b64": "AA==",
            "sig_alg": "ecdsa-p256-sha256",
            "qualifying_data": vq.quote_qualifying_data(rnd["nonce"]),
        },
        "pcrs": {"bank": "sha256", "values": pcrs, "pcr_digest": "44" * 32},
        "event_log_sha256": "55" * 32,
        "chain_hash": "66" * 32,
        "boot_measurement": "77" * 32,
        "software_binding": {"release_id": "gen16-boot-r1", "boot_deployment_fields_sha256": "88" * 32},
        "ek_chain": {"result": "verified", "ek_cert_sha256": "99" * 32},
        "local_verdict": {"ok": True, "production_ready": True, "failures": []},
        "policy": {
            "baseline_sha256": "aa" * 32,
            "enrollment_sha256": "bb" * 32,
            "quorum_policy_sha256": psha,
            "tier": "routine",
        },
    }
    return keys, policy, psha, rnd, request


def _sign_vote(keys, policy, rnd, request, wid: str, decision: str = "approve", *, issued_at=None, expires_at=None):
    w = next(x for x in policy["witnesses"] if x["witness_id"] == wid)
    vote = {
        "schema": "arda.quorum.vote.v1",
        "witness_id": wid,
        "witness_class": w["witness_class"],
        "key_id": w["key_id"],
        "sig_scheme": "ed25519",
        "round_id": rnd["round_id"],
        "nonce": rnd["nonce"],
        "request_digest": vq.request_digest(request),
        "quorum_policy_sha256": vq.policy_sha256(policy),
        "tier": "routine",
        "decision": decision,
        "checks": [{"name": "quote_signature", "result": "pass" if decision != "reject" else "fail"}],
        "issued_at": vq.fmt_time(issued_at or (FIXED_NOW + timedelta(seconds=15))),
        "expires_at": vq.fmt_time(expires_at or (FIXED_NOW + timedelta(seconds=615))),
        "seq": 1,
        "signature": "",
    }
    sig = keys[wid].sign(vq.vote_signing_bytes(vote))
    vote["signature"] = base64.b64encode(sig).decode("ascii")
    return vote


def _base_grade_report() -> Dict[str, Any]:
    return {
        "ok": True,
        "hardware_rooted_os_grade": True,
        "failures": [],
        "active_generation": 16,
        "active_manifest_id": "measured-6524e9b6e6264525a57af8a4636cdda9",
    }


def _write_json(path: Path, obj: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _make_config(policy: Dict[str, Any], psha: str, **overrides: Any) -> Dict[str, Any]:
    cfg = {
        "schema": qe.SCHEMA_ENFORCEMENT_CONFIG,
        "mode": "mandatory",
        "fail_closed": True,
        "enforce_on_grade": True,
        "enforce_on_foedus_refresh": True,
        "required_tier": "routine",
        "pinned_policy_id": policy["policy_id"],
        "pinned_policy_sha256": psha,
        "max_vote_age_s": 900,
        "require_boot_id_match": True,
        "min_approvals": 2,
        "min_distinct_domains": 2,
    }
    cfg.update(overrides)
    return cfg


def run_all_scenarios() -> Dict[str, Any]:
    eval_now = FIXED_NOW + timedelta(seconds=60)
    scenarios: List[Dict[str, Any]] = []

    def run_case(
        sid: str,
        title: str,
        setup_fn,
        *,
        expect_grade_ok: bool,
        expect_altered: bool,
        expect_foedus_allow: bool,
        expect_reason: str,
        expect_enforced: bool = True,
        eval_time: Optional[datetime] = None,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix=f"arda-proof-{sid}-") as td:
            root = Path(td)
            pdir = root / "policy"
            sdir = root / "state"
            bpath = root / "boot_id"
            pdir.mkdir(parents=True)
            sdir.mkdir(parents=True)
            bpath.write_text(LIVE_BOOT_ID + "\n", encoding="utf-8")
            setup_fn(pdir, sdir, bpath)

            report = _base_grade_report()
            shadow = qs.attach_quorum_shadow(
                report,
                policy_dir=pdir,
                state_dir=sdir,
                boot_id_path=bpath,
                now=eval_time or eval_now,
            )
            gate = qe.evaluate_foedus_refresh_gate(
                config_path=pdir / "enforcement.json",
                policy_dir=pdir,
                state_dir=sdir,
                boot_id_path=bpath,
                now=eval_time or eval_now,
            )

            checks = {
                "grade_ok_matches": report["ok"] is expect_grade_ok,
                "hw_grade_matches": report["hardware_rooted_os_grade"] is expect_grade_ok,
                "altered_verdict_matches": shadow.get("altered_verdict") is expect_altered,
                "enforced_matches": shadow.get("enforced") is expect_enforced,
                "never_alters_verdict_matches": shadow.get("never_alters_verdict") is (not expect_enforced),
                "foedus_decision_matches": gate.get("allowed") is expect_foedus_allow,
                "reason_matches": shadow.get("enforcement_reason") == expect_reason or (
                    not expect_enforced and gate.get("reason") == expect_reason
                ),
            }
            if not expect_grade_ok:
                checks["failure_tag_present"] = f"quorum:{expect_reason}" in (report.get("failures") or [])
            else:
                checks["no_failures"] = len(report.get("failures") or []) == 0

            passed = all(checks.values())
            scenarios.append({
                "id": sid,
                "title": title,
                "passed": passed,
                "checks": checks,
                "grade": {
                    "ok": report["ok"],
                    "hardware_rooted_os_grade": report["hardware_rooted_os_grade"],
                    "failures": report["failures"],
                    "enforced": shadow.get("enforced"),
                    "enforcement_mode": shadow.get("enforcement_mode"),
                    "never_alters_verdict": shadow.get("never_alters_verdict"),
                    "altered_verdict": shadow.get("altered_verdict"),
                    "enforcement_reason": shadow.get("enforcement_reason"),
                    "outcome": shadow.get("outcome"),
                    "quorum_ok": shadow.get("quorum_ok"),
                },
                "foedus_gate": {
                    "decision": gate.get("decision"),
                    "allowed": gate.get("allowed"),
                    "enforced": gate.get("enforced"),
                    "reason": gate.get("reason"),
                },
            })

    def write_standard(pdir, sdir, policy, psha, req, votes, *, cfg_overrides=None, boot_id=LIVE_BOOT_ID):
        _write_json(pdir / "policy-routine.json", policy)
        (pdir / "policy-routine.sha256").write_text(psha + "\n", encoding="utf-8")
        _write_json(pdir / "enforcement.json", _make_config(policy, psha, **(cfg_overrides or {})))
        _write_json(sdir / "latest-request.json", req)
        _write_json(sdir / "latest-votes.json", {
            "boot_id": boot_id,
            "collected_at": vq.fmt_time(FIXED_NOW + timedelta(seconds=30)),
            "collector": "proof-harness",
            "votes": votes,
        })

    # S01: Green 2-of-3 across 2 domains
    def s01(pdir, sdir, _):
        keys, pol, psha, rnd, req = _make_fixture()
        votes = [
            _sign_vote(keys, pol, rnd, req, "acer:debian-1", "approve"),
            _sign_vote(keys, pol, rnd, req, "hf:Byron230686.arda-pq-policy-witness", "approve"),
        ]
        write_standard(pdir, sdir, pol, psha, req, votes)

    run_case(
        "S01_green_quorum",
        "Green 2-of-3 quorum across 2 failure domains allows grade PASS and FOEDUS refresh",
        s01,
        expect_grade_ok=True,
        expect_altered=False,
        expect_foedus_allow=True,
        expect_reason="green",
    )

    # S02: Signed reject veto (contested)
    def s02(pdir, sdir, _):
        keys, pol, psha, rnd, req = _make_fixture()
        votes = [
            _sign_vote(keys, pol, rnd, req, "acer:debian-1", "approve"),
            _sign_vote(keys, pol, rnd, req, "hf:Byron230686.arda-pq-policy-witness", "approve"),
            _sign_vote(keys, pol, rnd, req, "github:Byron2306.arda-pq-witnesses.routine", "reject"),
        ]
        write_standard(pdir, sdir, pol, psha, req, votes)

    run_case(
        "S02_signed_reject_veto",
        "Signed reject veto (contested) forces grade FAIL and refuses FOEDUS refresh",
        s02,
        expect_grade_ok=False,
        expect_altered=True,
        expect_foedus_allow=False,
        expect_reason="contested",
    )

    # S03: Missing quorum state
    def s03(pdir, sdir, _):
        _, pol, psha, _, _ = _make_fixture()
        _write_json(pdir / "policy-routine.json", pol)
        (pdir / "policy-routine.sha256").write_text(psha + "\n", encoding="utf-8")
        _write_json(pdir / "enforcement.json", _make_config(pol, psha))

    run_case(
        "S03_missing_quorum_state",
        "Missing latest-request/latest-votes forces grade FAIL and refuses FOEDUS refresh",
        s03,
        expect_grade_ok=False,
        expect_altered=True,
        expect_foedus_allow=False,
        expect_reason="missing",
    )

    # S04: Stale / expired votes
    def s04(pdir, sdir, _):
        keys, pol, psha, rnd, req = _make_fixture()
        votes = [
            _sign_vote(keys, pol, rnd, req, "acer:debian-1", "approve"),
            _sign_vote(keys, pol, rnd, req, "hf:Byron230686.arda-pq-policy-witness", "approve"),
        ]
        write_standard(pdir, sdir, pol, psha, req, votes)

    run_case(
        "S04_stale_expired_votes",
        "Expired/stale votes beyond TTL force grade FAIL and refuse FOEDUS refresh",
        s04,
        expect_grade_ok=False,
        expect_altered=True,
        expect_foedus_allow=False,
        expect_reason="stale",
        eval_time=FIXED_NOW + timedelta(seconds=1200),
    )

    # S05: Under-k approvals (1 of 3)
    def s05(pdir, sdir, _):
        keys, pol, psha, rnd, req = _make_fixture()
        votes = [_sign_vote(keys, pol, rnd, req, "acer:debian-1", "approve")]
        write_standard(pdir, sdir, pol, psha, req, votes)

    run_case(
        "S05_under_k_approvals",
        "Single approval (1 of 3, below k=2) forces grade FAIL and refuses FOEDUS refresh",
        s05,
        expect_grade_ok=False,
        expect_altered=True,
        expect_foedus_allow=False,
        expect_reason="insufficient",
    )

    # S06: Single failure domain (2 approvals in same domain)
    def s06(pdir, sdir, _):
        keys, pol, psha, rnd, req = _make_fixture(domains={
            "acer:debian-1": "lan-same",
            "hf:Byron230686.arda-pq-policy-witness": "lan-same",
            "github:Byron2306.arda-pq-witnesses.routine": "cloud-github",
        })
        votes = [
            _sign_vote(keys, pol, rnd, req, "acer:debian-1", "approve"),
            _sign_vote(keys, pol, rnd, req, "hf:Byron230686.arda-pq-policy-witness", "approve"),
        ]
        write_standard(pdir, sdir, pol, psha, req, votes)

    run_case(
        "S06_single_failure_domain",
        "Two approvals in one failure domain force grade FAIL and refuse FOEDUS refresh",
        s06,
        expect_grade_ok=False,
        expect_altered=True,
        expect_foedus_allow=False,
        expect_reason="insufficient",
    )

    # S07: Wrong boot_id (cross-boot replay)
    def s07(pdir, sdir, _):
        keys, pol, psha, rnd, req = _make_fixture()
        votes = [
            _sign_vote(keys, pol, rnd, req, "acer:debian-1", "approve"),
            _sign_vote(keys, pol, rnd, req, "hf:Byron230686.arda-pq-policy-witness", "approve"),
        ]
        write_standard(pdir, sdir, pol, psha, req, votes, boot_id=OTHER_BOOT_ID)

    run_case(
        "S07_wrong_boot_id",
        "Cross-boot quorum replay (boot_id mismatch) forces grade FAIL and refuses FOEDUS refresh",
        s07,
        expect_grade_ok=False,
        expect_altered=True,
        expect_foedus_allow=False,
        expect_reason="boot_id_mismatch",
    )

    # S08: Policy SHA-256 mismatch
    def s08(pdir, sdir, _):
        keys, pol, psha, rnd, req = _make_fixture()
        votes = [
            _sign_vote(keys, pol, rnd, req, "acer:debian-1", "approve"),
            _sign_vote(keys, pol, rnd, req, "hf:Byron230686.arda-pq-policy-witness", "approve"),
        ]
        write_standard(pdir, sdir, pol, psha, req, votes, cfg_overrides={"pinned_policy_sha256": "00" * 32})

    run_case(
        "S08_policy_sha256_mismatch",
        "Policy SHA-256 pin mismatch forces grade FAIL and refuses FOEDUS refresh",
        s08,
        expect_grade_ok=False,
        expect_altered=True,
        expect_foedus_allow=False,
        expect_reason="policy_mismatch",
    )

    # S09: Corrupt enforcement.json -> fail closed
    def s09(pdir, sdir, _):
        keys, pol, psha, rnd, req = _make_fixture()
        votes = [
            _sign_vote(keys, pol, rnd, req, "acer:debian-1", "approve"),
            _sign_vote(keys, pol, rnd, req, "hf:Byron230686.arda-pq-policy-witness", "approve"),
        ]
        write_standard(pdir, sdir, pol, psha, req, votes)
        (pdir / "enforcement.json").write_text("{not valid json!!!", encoding="utf-8")

    run_case(
        "S09_corrupt_enforcement_config",
        "Corrupt enforcement.json fails closed on both grade and FOEDUS refresh",
        s09,
        expect_grade_ok=False,
        expect_altered=True,
        expect_foedus_allow=False,
        expect_reason="config_corrupt",
    )

    # S10: Shadow mode preserves legacy non-altering behavior
    def s10(pdir, sdir, _):
        keys, pol, psha, rnd, req = _make_fixture()
        votes = [
            _sign_vote(keys, pol, rnd, req, "acer:debian-1", "approve"),
            _sign_vote(keys, pol, rnd, req, "github:Byron2306.arda-pq-witnesses.routine", "reject"),
        ]
        write_standard(pdir, sdir, pol, psha, req, votes, cfg_overrides={"mode": "shadow"})

    run_case(
        "S10_shadow_mode_legacy",
        "Shadow mode preserves legacy non-altering verdict and allows FOEDUS refresh",
        s10,
        expect_grade_ok=True,
        expect_altered=False,
        expect_foedus_allow=True,
        expect_reason="shadow_bypass",
        expect_enforced=False,
    )

    passed_count = sum(1 for s in scenarios if s["passed"])
    body = {
        "schema": SCHEMA_PROOF_REPORT,
        "evaluated_at": vq.fmt_time(eval_now),
        "spend": {"cloudflare_hss_leaves": 0, "rekor_entries": 0},
        "total_scenarios": len(scenarios),
        "passed_scenarios": passed_count,
        "all_pass": passed_count == len(scenarios),
        "scenarios": scenarios,
    }
    canonical_bytes = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    proof_sha256 = hashlib.sha256(canonical_bytes).hexdigest()
    body["proof_sha256"] = proof_sha256
    return body


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="ARDA gen17 mandatory quorum enforcement proof harness")
    ap.add_argument("--out", type=Path, default=None, help="Optional path to write full JSON proof report")
    ap.add_argument("--json", action="store_true", help="Print full JSON report to stdout")
    args = ap.parse_args(argv)

    report = run_all_scenarios()
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(f"=== ARDA GEN17 MANDATORY QUORUM ENFORCEMENT PROOF ({report['passed_scenarios']}/{report['total_scenarios']}) ===")
        for s in report["scenarios"]:
            mark = "PASS" if s["passed"] else "FAIL"
            print(
                f"  [{mark}] {s['id']}: grade_ok={s['grade']['ok']} "
                f"altered={s['grade']['altered_verdict']} foedus={s['foedus_gate']['decision']} "
                f"reason={s['grade']['enforcement_reason']}"
            )
        print(f"proof_sha256: {report['proof_sha256']}")
        print(f"all_pass: {report['all_pass']}")
    return 0 if report["all_pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
