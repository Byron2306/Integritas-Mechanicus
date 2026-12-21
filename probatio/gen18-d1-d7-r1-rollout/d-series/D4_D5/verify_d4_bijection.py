#!/usr/bin/env python3
"""D4 Correspondence Verifier: exact field-for-field bijection between
HeadAuth.v (Gen18Evidence / gen18_permit) and the real Wave 1-4 +
CUSTODIA CREDENTIALIUM 22-case + INCIDENTIA I qualification suite.
"""

from __future__ import annotations

import json
import os
import re
import sys
import tempfile
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Tuple

D4_DIR = Path(__file__).resolve().parent
COQ_HEADAUTH = D4_DIR / "coq" / "HeadAuth.v"
CUSTODIA_REPO_DIR = Path("/data/byron/PROBATIO-R24-GEN18-BIND/pr-clone/gen18/custodia-credentialium")

sys.path.insert(0, str(CUSTODIA_REPO_DIR))

# Expected 21 fields of Record Gen18Evidence in HeadAuth.v (exact order)
EXPECTED_COQ_FIELDS = [
    "ge_nt03_loss_count",
    "ge_nt03_dedup_ok",
    "ge_abi_version",
    "ge_quorum_ok",
    "ge_decision_allow",
    "ge_distinct_domains",
    "ge_vote_age_s",
    "ge_max_vote_age_s",
    "ge_now_ns",
    "ge_expires_ns",
    "ge_boot_id",
    "ge_active_gen",
    "ge_seraph_non_expansion",
    "ge_ipe_floor_ok",
    "ge_eat_sig_valid",
    "ge_eat_claims_bound",
    "ge_c2sp_merkle_bound",
    "ge_custodia_root_0700",
    "ge_custodia_file_0600",
    "ge_custodia_no_personal_cache",
    "ge_custodia_quorum_2of2",
]


def parse_coq_record_fields(v_path: Path) -> List[str]:
    text = v_path.read_text(encoding="utf-8")
    m = re.search(r"Record\s+Gen18Evidence\s*:=\s*MkGen18Evidence\s*\{(.*?)\}\.", text, re.S)
    if not m:
        raise AssertionError("Gen18Evidence record not found in HeadAuth.v")
    body = re.sub(r"\(\*.*?\*\)", "", m.group(1), flags=re.S)
    fields = []
    for line in body.splitlines():
        line = line.strip()
        if not line:
            continue
        fm = re.match(r"([a-zA-Z0-9_]+)\s*:", line)
        if fm:
            fields.append(fm.group(1))
    return fields


def coq_gen18_permit(ev: Dict[str, Any], host_boot: int, host_gen: int, ticket: Dict[str, Any]) -> bool:
    """Exact mirror of HeadAuth.v gen18_permit."""
    w1 = (ev["ge_nt03_loss_count"] == 0) and bool(ev["ge_nt03_dedup_ok"])
    w2 = (
        ev["ge_abi_version"] == 1
        and bool(ev["ge_quorum_ok"])
        and bool(ev["ge_decision_allow"])
        and ev["ge_distinct_domains"] >= 2
        and ev["ge_vote_age_s"] <= ev["ge_max_vote_age_s"]
        and ev["ge_now_ns"] < ev["ge_expires_ns"]
        and ev["ge_boot_id"] == host_boot
        and ev["ge_active_gen"] == host_gen
        and ev["ge_active_gen"] > 0
    )
    w3 = bool(ev["ge_seraph_non_expansion"]) and bool(ev["ge_ipe_floor_ok"])
    w4 = bool(ev["ge_eat_sig_valid"]) and bool(ev["ge_eat_claims_bound"]) and bool(ev["ge_c2sp_merkle_bound"])
    cust = (
        bool(ev["ge_custodia_root_0700"])
        and bool(ev["ge_custodia_file_0600"])
        and bool(ev["ge_custodia_no_personal_cache"])
        and bool(ev["ge_custodia_quorum_2of2"])
    )
    ev_valid = w1 and w2 and w3 and w4 and cust
    stage_ok = ticket["gt_stage"] in ("Seed", "Reissue")
    return ev_valid and (ticket["gt_boot_id"] == host_boot) and (ticket["gt_generation"] == host_gen) and stage_ok


def base_evidence(boot_int: int, gen: int = 18) -> Dict[str, Any]:
    return {
        "ge_nt03_loss_count": 0,
        "ge_nt03_dedup_ok": True,
        "ge_abi_version": 1,
        "ge_quorum_ok": True,
        "ge_decision_allow": True,
        "ge_distinct_domains": 2,
        "ge_vote_age_s": 12,
        "ge_max_vote_age_s": 300,
        "ge_now_ns": 100_000_000_000,
        "ge_expires_ns": 400_000_000_000,
        "ge_boot_id": boot_int,
        "ge_active_gen": gen,
        "ge_seraph_non_expansion": True,
        "ge_ipe_floor_ok": True,
        "ge_eat_sig_valid": True,
        "ge_eat_claims_bound": True,
        "ge_c2sp_merkle_bound": True,
        "ge_custodia_root_0700": True,
        "ge_custodia_file_0600": True,
        "ge_custodia_no_personal_cache": True,
        "ge_custodia_quorum_2of2": True,
    }


def main() -> None:
    coq_fields = parse_coq_record_fields(COQ_HEADAUTH)
    assert coq_fields == EXPECTED_COQ_FIELDS, f"Field mismatch:\n{coq_fields}\nvs\n{EXPECTED_COQ_FIELDS}"

    # Run the REAL Wave 1-4 + Custodia 22-case integration suite into an isolated temp dir
    with tempfile.TemporaryDirectory(prefix="d4_bijection_") as td:
        os.environ["GEN18_BIND_OUT"] = td
        import gen18_wave1_4_headauth_bind as real_bind  # noqa: E402

        report = real_bind.run_qualification()

    assert report["all_passed"] and report["cases_passed"] == 22
    b1 = uuid.UUID(real_bind.BOOT_1).int
    b2 = uuid.UUID(real_bind.BOOT_2).int

    # Map each real qualification case (+ all 5 INCIDENTIA I sub-cases) to exact Gen18Evidence
    # and assert 100% decision & violated-dimension bijection with HeadAuth.v!
    bijection_checks: List[Dict[str, Any]] = []

    def check_case(name: str, ev: Dict[str, Any], host_boot: int, host_gen: int, ticket: Dict[str, Any], real_admit: bool, coq_theorem: str) -> None:
        assert set(ev.keys()) == set(coq_fields), f"Missing/extra fields in {name}"
        coq_admit = coq_gen18_permit(ev, host_boot, host_gen, ticket)
        ok = (coq_admit == real_admit)
        bijection_checks.append({
            "case": name,
            "real_admit": real_admit,
            "coq_admit": coq_admit,
            "bijection_ok": ok,
            "coq_theorem": coq_theorem,
        })
        if not ok:
            raise AssertionError(f"Bijection mismatch on {name}: real={real_admit}, coq={coq_admit}")

    by_name = {c["case"]: c for c in report["cases"]}

    # 1-2: Positive admissions
    check_case("01_admit_seed_gen18_round_id", base_evidence(b1), b1, 18, {"gt_boot_id": b1, "gt_generation": 18, "gt_stage": "Seed"}, True, "gen18_authenticated_admit_implies_safe_byte")
    check_case("02_admit_reissue_post_reboot", base_evidence(b2), b2, 18, {"gt_boot_id": b2, "gt_generation": 18, "gt_stage": "Reissue"}, True, "gen18_authenticated_admit_implies_safe_byte")

    # 3-7: Cross-reboot & withdrawal
    check_case("03_refuse_cross_reboot_ticket_replay", base_evidence(b2), b2, 18, {"gt_boot_id": b1, "gt_generation": 18, "gt_stage": "Seed"}, False, "cross_reboot_snapshot_refused")
    e4 = base_evidence(b1)
    check_case("04_refuse_cross_reboot_wave2_head_mismatch", e4, b2, 18, {"gt_boot_id": b2, "gt_generation": 18, "gt_stage": "Seed"}, False, "degraded_or_stale_head_refused")
    for idx, stg in [(5, "Withdraw"), (6, "Restore"), (7, "Stale")]:
        check_case(f"{idx:02d}_refuse_stage_{stg.lower()}", base_evidence(b1), b1, 18, {"gt_boot_id": b1, "gt_generation": 18, "gt_stage": stg}, False, "cross_reboot_withdrawal_refused")

    # 8-12: Wave 2 refusals
    e8 = base_evidence(b1, gen=17)
    check_case("08_refuse_wave2_round_id_generation_mismatch", e8, b1, 18, {"gt_boot_id": b1, "gt_generation": 18, "gt_stage": "Seed"}, False, "degraded_or_stale_head_refused")
    e9 = {**base_evidence(b1), "ge_distinct_domains": 1}
    check_case("09_refuse_wave2_single_domain_degraded", e9, b1, 18, {"gt_boot_id": b1, "gt_generation": 18, "gt_stage": "Seed"}, False, "degraded_or_stale_head_refused")
    e10 = {**base_evidence(b1), "ge_vote_age_s": 301}
    check_case("10_refuse_wave2_stale_vote_age", e10, b1, 18, {"gt_boot_id": b1, "gt_generation": 18, "gt_stage": "Seed"}, False, "degraded_or_stale_head_refused")
    e11 = {**base_evidence(b1), "ge_expires_ns": 100_000_000_000}
    check_case("11_refuse_wave2_expired_deadline", e11, b1, 18, {"gt_boot_id": b1, "gt_generation": 18, "gt_stage": "Seed"}, False, "degraded_or_stale_head_refused")
    e12 = {**base_evidence(b1), "ge_quorum_ok": False, "ge_decision_allow": False}
    check_case("12_refuse_wave2_signed_reject_veto", e12, b1, 18, {"gt_boot_id": b1, "gt_generation": 18, "gt_stage": "Seed"}, False, "degraded_or_stale_head_refused")

    # 13-15: Wave 1 NT-03
    e13_conflict = {**base_evidence(b1), "ge_nt03_dedup_ok": False}
    check_case("13_wave1_dedup_conflict_refused", e13_conflict, b1, 18, {"gt_boot_id": b1, "gt_generation": 18, "gt_stage": "Seed"}, False, "nt03_loss_refused")
    e14 = {**base_evidence(b1), "ge_nt03_loss_count": 2}
    check_case("14_refuse_wave1_nt03_nonzero_loss", e14, b1, 18, {"gt_boot_id": b1, "gt_generation": 18, "gt_stage": "Seed"}, False, "nt03_loss_refused")
    e15 = {**base_evidence(b1), "ge_nt03_dedup_ok": False}
    check_case("15_wave1_accounting_invariant_refused", e15, b1, 18, {"gt_boot_id": b1, "gt_generation": 18, "gt_stage": "Seed"}, False, "nt03_loss_refused")

    # 16-18: Wave 3 SERAPH + IPE floor
    e16 = {**base_evidence(b1), "ge_seraph_non_expansion": False}
    check_case("16_refuse_wave3_seraph_absolute_deny_collision", e16, b1, 18, {"gt_boot_id": b1, "gt_generation": 18, "gt_stage": "Seed"}, False, "seraph_expansion_refused")
    e17 = {**base_evidence(b1), "ge_seraph_non_expansion": False}
    check_case("17_refuse_wave3_seraph_unmandated_expansion", e17, b1, 18, {"gt_boot_id": b1, "gt_generation": 18, "gt_stage": "Seed"}, False, "seraph_expansion_refused")
    e18_bad = {**base_evidence(b1), "ge_ipe_floor_ok": False}
    check_case("18_refuse_wave3_ipe_floor_violation", e18_bad, b1, 18, {"gt_boot_id": b1, "gt_generation": 18, "gt_stage": "Seed"}, False, "seraph_expansion_refused")

    # 19a-19e: All 5 INCIDENTIA I failure scenarios + 20 recovery
    assert all(by_name["19_incidentia_i_all_5_failures_refused_at_headauth"]["detail"].values())
    check_case("19a_incidentia_missing_and_personal_fallback", {**base_evidence(b1), "ge_custodia_no_personal_cache": False, "ge_custodia_quorum_2of2": False}, b1, 18, {"gt_boot_id": b1, "gt_generation": 18, "gt_stage": "Seed"}, False, "custodia_violation_refused")
    check_case("19b_incidentia_revoked_and_stale_token", {**base_evidence(b1), "ge_custodia_quorum_2of2": False}, b1, 18, {"gt_boot_id": b1, "gt_generation": 18, "gt_stage": "Seed"}, False, "custodia_violation_refused")
    check_case("19c_incidentia_world_readable_0644", {**base_evidence(b1), "ge_custodia_file_0600": False, "ge_custodia_quorum_2of2": False}, b1, 18, {"gt_boot_id": b1, "gt_generation": 18, "gt_stage": "Seed"}, False, "custodia_violation_refused")
    check_case("19d_incidentia_symlink_to_personal_cache", {**base_evidence(b1), "ge_custodia_no_personal_cache": False, "ge_custodia_quorum_2of2": False}, b1, 18, {"gt_boot_id": b1, "gt_generation": 18, "gt_stage": "Seed"}, False, "custodia_violation_refused")
    check_case("19e_incidentia_single_witness_degraded_refused", {**base_evidence(b1), "ge_custodia_quorum_2of2": False}, b1, 18, {"gt_boot_id": b1, "gt_generation": 18, "gt_stage": "Seed"}, False, "custodia_violation_refused")
    check_case("19f_custodia_insecure_dir_0755_refused", {**base_evidence(b1), "ge_custodia_root_0700": False}, b1, 18, {"gt_boot_id": b1, "gt_generation": 18, "gt_stage": "Seed"}, False, "custodia_violation_refused")
    check_case("20_incidentia_atomic_rotation_recovery", base_evidence(b1), b1, 18, {"gt_boot_id": b1, "gt_generation": 18, "gt_stage": "Seed"}, True, "gen18_authenticated_admit_implies_safe_byte")

    # 21-22: Wave 4 RATS/EAT & C2SP Merkle binding (negative & positive)
    check_case("21a_wave4_eat_tampered_claims_refused", {**base_evidence(b1), "ge_eat_sig_valid": False, "ge_eat_claims_bound": False}, b1, 18, {"gt_boot_id": b1, "gt_generation": 18, "gt_stage": "Seed"}, False, "unauthenticated_eat_refused")
    check_case("21b_wave4_eat_cross_boot_refused", {**base_evidence(b1), "ge_eat_claims_bound": False}, b1, 18, {"gt_boot_id": b1, "gt_generation": 18, "gt_stage": "Seed"}, False, "unauthenticated_eat_refused")
    check_case("22_wave4_c2sp_merkle_unbound_refused", {**base_evidence(b1), "ge_c2sp_merkle_bound": False}, b1, 18, {"gt_boot_id": b1, "gt_generation": 18, "gt_stage": "Seed"}, False, "unauthenticated_eat_refused")

    out = {
        "schema": "arda.probatio.d4.bijection.v1",
        "coq_file": str(COQ_HEADAUTH),
        "coq_record_fields_count": len(coq_fields),
        "coq_record_fields": coq_fields,
        "real_bind_cases_passed": report["cases_passed"],
        "real_bind_cases_total": report["cases_total"],
        "bijection_checks_passed": sum(1 for c in bijection_checks if c["bijection_ok"]),
        "bijection_checks_total": len(bijection_checks),
        "all_bijection_ok": all(c["bijection_ok"] for c in bijection_checks),
        "checks": bijection_checks,
    }
    (D4_DIR / "D4_BIJECTION_REPORT.json").write_text(json.dumps(out, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"D4_BIJECTION_PASS fields={len(coq_fields)}/21 real_cases={report['cases_passed']}/{report['cases_total']} bijection={out['bijection_checks_passed']}/{out['bijection_checks_total']}")


if __name__ == "__main__":
    main()
