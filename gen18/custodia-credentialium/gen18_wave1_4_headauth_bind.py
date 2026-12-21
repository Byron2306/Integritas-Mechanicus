#!/usr/bin/env python3
"""PROBATIO-R24 × ARDA Gen18 Real Wave 1-4 + CUSTODIA CREDENTIALIUM Binding & Qualification.

Zero mocked or duplicated Wave 1-4 rules: imports and executes the actual
Integritas-Mechanicus Wave 1-4 modules from integritas-src/ alongside
custodia_credentialium.py, wired 1-to-1 into the HeadAuth.v gen18_permit gate.

Strictly offline: zero sudo, zero BPF loads, zero live /etc/arda or /var/lib/arda
access, zero live spend, ephemeral test tokens and ephemeral Ed25519 keys only.
"""

from __future__ import annotations

import copy
import ctypes
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parent


def _resolve_integritas_src() -> Path:
    """Use the enclosing Integritas-Mechanicus checkout when run in-repo, else a sibling integritas-src/."""
    repo_root = ROOT.parents[1] if len(ROOT.parents) > 1 else ROOT
    if (repo_root / "gen18" / "quorum-state" / "arda_quorum_state_writer.py").is_file():
        return repo_root
    return ROOT / "integritas-src"


SRC = _resolve_integritas_src()
OUT = Path(os.environ.get("GEN18_BIND_OUT", str(ROOT))).resolve()


def _rel(path: Path, base: Path) -> str:
    try:
        return path.resolve().relative_to(base.resolve()).as_posix() or "."
    except ValueError:
        return path.name

# Wire ACTUAL Integritas-Mechanicus Wave 1-4 module paths (zero mocks)
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(SRC / "gen16" / "foedus-sophia"))
sys.path.insert(0, str(SRC / "gen18" / "audit-ringbuf"))
sys.path.insert(0, str(SRC / "gen18" / "quorum-state"))
sys.path.insert(0, str(SRC / "tests" / "FOEDUS-PROJECTION-R1"))
sys.path.insert(0, str(SRC / "gen18" / "portable-proofs"))

import arda_rats_eat_export as wave4_eat  # noqa: E402
import arda_ringbuf_consumer as wave1_rb  # noqa: E402
import arda_tlog_tiles_export as wave4_tlog  # noqa: E402
import arda_quorum_state_writer as wave2_qs  # noqa: E402
import foedus_projection as wave3_proj  # noqa: E402
import verify_portable_proofs as wave4_verify  # noqa: E402
from custodia_credentialium import (  # noqa: E402
    CredentialCustodyError,
    CustodiaCredentialium,
)
from foedus_evidence_archive import EvidenceArchive  # noqa: E402

BOOT_1 = "82ca22e1-f55d-47fd-9453-5b3adf60b1c6"
BOOT_2 = "d41e9a04-77c1-4b88-9023-1a9f0c52e774"
GEN_18 = 18

# Strictly ephemeral offline dummy tokens
TOKEN_ALPHA = "tok_offline_ephemeral_bind_token_alpha_10001"
TOKEN_BRAVO = "tok_offline_ephemeral_bind_token_bravo_10002"
TOKEN_PERSONAL_DUMMY = "tok_offline_dummy_personal_cache_never_read_88"

VALID_STAGES = {"Seed", "Reissue"}
REFUSED_STAGES = {"Withdraw", "Restore", "Stale", "Missing"}


class CQuorumStateV1(ctypes.Structure):
    """Exact 56-byte C ABI cross-check against libarda_gen18_abi.so."""

    _fields_ = [
        ("updated_boottime_ns", ctypes.c_uint64),
        ("expires_boottime_ns", ctypes.c_uint64),
        ("active_generation", ctypes.c_uint64),
        ("boot_id_lo", ctypes.c_uint64),
        ("boot_id_hi", ctypes.c_uint64),
        ("abi_version", ctypes.c_uint32),
        ("quorum_ok", ctypes.c_uint32),
        ("approvals_count", ctypes.c_uint32),
        ("max_vote_age_s", ctypes.c_uint32),
    ]


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _base_quorum_gate(
    *,
    boot_id: str = BOOT_1,
    round_id: str = "r18-20261221T080000Z-0001",
    quorum_ok: bool = True,
    decision: str = "allow",
    distinct_domains: Optional[List[str]] = None,
    vote_age_s: int = 12,
) -> Dict[str, Any]:
    return {
        "quorum_ok": quorum_ok,
        "decision": decision,
        "distinct_domains": distinct_domains if distinct_domains is not None else ["local-acer", "cloud-hf"],
        "oldest_counted_vote_age_s": vote_age_s,
        "boot_id": boot_id,
        "round_id": round_id,
    }


def _base_projection_decision(
    *,
    generation: int = GEN_18,
    allow_effects: Optional[List[str]] = None,
    deny_effects: Optional[List[str]] = None,
    mandos_valid: bool = True,
    authority_valid: bool = True,
) -> Dict[str, Any]:
    return {
        "decision_id": "dec-r24-gen18-bind-0001",
        "principal_id": 1,
        "cgroup_id": 3260,
        "generation": generation,
        "covenant_sha256": wave3_proj.FOEDUS_SHA256,
        "policy_sha256": "1" * 64,
        "principal_exec_sha256": "2" * 64,
        "decision_nonce": "nonce-r24-bind-0001",
        "issued_at": "2026-12-21T06:00:00Z",
        "expires_at": "2026-12-21T06:30:00Z",
        "allow_effects": allow_effects if allow_effects is not None else [
            "READ_PUBLIC",
            "WRITE_OWN_MEMORY",
            "NET_EGRESS_MODEL",
        ],
        "deny_effects": deny_effects if deny_effects is not None else sorted(wave3_proj.ABSOLUTE_DENIES),
        "article_allow": [1, 2, 3],
        "article_deny": [11, 12],
        "mandos_valid": mandos_valid,
        "authority_valid": authority_valid,
    }


@dataclass
class HeadAuthPermitResult:
    admitted: bool
    reasons: List[str]
    wave2_result: Dict[str, Any]
    custodia_result: Dict[str, Any]
    wave3_ok: bool
    wave3_detail: str
    wave1_nt03_lost: int
    packed_state_hex: str


class Gen18HeadAuthBridge:
    """1-to-1 executable binding of HeadAuth.v gen18_permit over real Wave 1-3 + Custodia."""

    def __init__(self, custodia: CustodiaCredentialium) -> None:
        self.custodia = custodia
        self.witness_specs = [("local-acer", None), ("cloud-hf", "hf_bearer.token")]

    def evaluate_permit(
        self,
        *,
        host_boot_id: str,
        host_generation: int,
        ticket_boot_id: str,
        ticket_generation: int,
        ticket_stage: str,
        quorum_gate: Dict[str, Any],
        now_boottime_ns: int,
        updated_boottime_ns: int,
        expires_boottime_ns: int,
        projection_decision: Dict[str, Any],
        nt03_lost: int,
        revoked_token_hashes: Tuple[str, ...] = (),
        max_token_age_s: Optional[float] = None,
        attempted_personal_fallback: Optional[Path | str] = None,
    ) -> HeadAuthPermitResult:
        reasons: List[str] = []

        # 1. REAL Wave 2 quorum admission + 56-byte struct arda_quorum_state_v1 packing
        w2 = wave2_qs.evaluate_quorum_admission(
            quorum_gate,
            expected_boot_id=host_boot_id,
            expected_generation=host_generation,
            now_boottime_ns=now_boottime_ns,
            updated_boottime_ns=updated_boottime_ns,
            expires_boottime_ns=expires_boottime_ns,
        )
        packed_bytes = bytes.fromhex(w2["payload_hex"])
        assert len(packed_bytes) == wave2_qs.QUORUM_STATE_SIZE == 56
        unpacked = wave2_qs.unpack_quorum_state_v1(packed_bytes)
        assert unpacked["abi_version"] == 1
        if not w2["admitted"]:
            reasons.extend(f"wave2:{r}" for r in w2["reasons"])

        # 2. REAL CUSTODIA CREDENTIALIUM witness credential gate
        cust = self.custodia.evaluate_witness_quorum_credentials(
            self.witness_specs,
            min_distinct_domains=2,
            revoked_sha256s=revoked_token_hashes,
            max_age_s=max_token_age_s,
            attempted_personal_fallback=attempted_personal_fallback,
        )
        if not cust["custodia_ok"]:
            reasons.extend(f"custodia:{r}" for r in cust["reasons"])

        # 3. REAL Wave 3 SERAPH / FOEDUS projection & non-expansion check
        wave3_ok = False
        wave3_detail = ""
        try:
            proj = wave3_proj.compile_projection(projection_decision)
            abs_mask = wave3_proj.effect_mask(sorted(wave3_proj.ABSOLUTE_DENIES))
            allow_mask = int(proj["allow_mask"])
            if (allow_mask & abs_mask) != 0:
                reasons.append("wave3:absolute_deny_mask_collision")
                wave3_detail = "absolute_deny_mask_collision"
            elif (not proj.get("mandos_valid")) or (not proj.get("authority_valid")) or allow_mask == 0:
                reasons.append(
                    f"wave3:projection_denied_or_unmandated:mandos={proj.get('mandos_valid')}:authority={proj.get('authority_valid')}:allow_mask=0x{allow_mask:x}"
                )
                wave3_detail = f"denied:allow_mask=0x{allow_mask:x}"
            else:
                wave3_ok = True
                wave3_detail = f"compiled:allow_mask=0x{allow_mask:x}:sha256={proj['projection_sha256'][:12]}"
        except wave3_proj.ProjectionError as exc:
            reasons.append(f"wave3:{exc}")
            wave3_detail = str(exc)

        # 4. REAL Wave 1 NT-03 audit loss invariant (gh_nt03_lost == 0)
        if nt03_lost != 0:
            reasons.append(f"wave1:nt03_loss_nonzero:{nt03_lost}")

        # 5. HeadAuth.v ticket binding: boot_id, generation, and Admit.permit stage
        if str(uuid.UUID(ticket_boot_id)) != str(uuid.UUID(host_boot_id)):
            reasons.append(f"headauth:ticket_boot_id_mismatch:{ticket_boot_id}!={host_boot_id}")
        if ticket_generation != host_generation:
            reasons.append(f"headauth:ticket_generation_mismatch:{ticket_generation}!={host_generation}")
        if ticket_stage not in VALID_STAGES:
            reasons.append(f"headauth:stage_refused:{ticket_stage}")

        admitted = len(reasons) == 0
        return HeadAuthPermitResult(
            admitted=admitted,
            reasons=reasons,
            wave2_result=w2,
            custodia_result=cust,
            wave3_ok=wave3_ok,
            wave3_detail=wave3_detail,
            wave1_nt03_lost=nt03_lost,
            packed_state_hex=w2["payload_hex"],
        )


def run_qualification() -> Dict[str, Any]:
    work_dir = OUT / "work"
    artifacts_dir = OUT / "artifacts"
    if work_dir.exists():
        shutil.rmtree(work_dir)
    if artifacts_dir.exists():
        shutil.rmtree(artifacts_dir)
    work_dir.mkdir(parents=True)
    artifacts_dir.mkdir(parents=True)

    cred_root = work_dir / "etc_arda_credentials"
    cred_root.mkdir(mode=0o700)
    os.chmod(cred_root, 0o700)

    fake_home = work_dir / "home_byron"
    personal_hf = fake_home / ".cache" / "huggingface" / "token"
    personal_hf.parent.mkdir(parents=True)
    personal_hf.write_text(TOKEN_PERSONAL_DUMMY + "\n", encoding="utf-8")
    os.chmod(personal_hf, 0o600)

    custodia = CustodiaCredentialium(cred_root, expected_uid=os.getuid())
    bridge = Gen18HeadAuthBridge(custodia)

    # Install initial valid ephemeral credential for baseline tests
    init_rot = custodia.rotate_credential("hf_bearer.token", TOKEN_ALPHA)

    now_ns = 100_000_000_000
    upd_ns = 99_000_000_000
    exp_ns = 400_000_000_000

    cases: List[Dict[str, Any]] = []

    def record(name: str, passed: bool, expected: str, detail: Any) -> None:
        cases.append({
            "case": name,
            "passed": bool(passed),
            "expected": expected,
            "detail": detail,
        })
        if not passed:
            raise AssertionError(f"Case {name} FAILED: expected={expected}, detail={detail}")

    # --- Optional C ABI cross-check against libarda_gen18_abi.so ---
    abi_so = Path(os.environ.get("GEN18_ABI_SO", str(ROOT / "libarda_gen18_abi.so")))
    abi_crosscheck = {"available": abi_so.exists(), "sizeof_ok": False, "byte_exact": False}
    assert ctypes.sizeof(CQuorumStateV1) == wave2_qs.QUORUM_STATE_SIZE == 56
    abi_crosscheck["sizeof_ok"] = True
    sample_packed = wave2_qs.pack_quorum_state_v1(
        updated_boottime_ns=upd_ns,
        expires_boottime_ns=exp_ns,
        active_generation=GEN_18,
        boot_id=BOOT_1,
        quorum_ok=True,
        approvals_count=2,
        max_vote_age_s=300,
    )
    c_struct = CQuorumStateV1.from_buffer_copy(sample_packed)
    lo, hi = wave2_qs.boot_id_to_u64_pair(BOOT_1)
    assert (c_struct.boot_id_lo, c_struct.boot_id_hi) == (lo, hi)
    assert c_struct.active_generation == GEN_18 and c_struct.quorum_ok == 1 and c_struct.abi_version == 1
    abi_crosscheck["byte_exact"] = True
    if abi_so.exists():
        lib = ctypes.CDLL(str(abi_so))
        for sym in ("abi_quorum_state_size", "arda_quorum_state_sizeof", "quorum_state_sizeof"):
            fn = getattr(lib, sym, None)
            if fn is not None:
                fn.restype = ctypes.c_size_t
                sz = int(fn())
                assert sz == 56
                abi_crosscheck["so_symbol"] = sym
                abi_crosscheck["so_sizeof"] = sz
                break

    # === 1-2: POSITIVE ADMISSIONS ===
    r1 = bridge.evaluate_permit(
        host_boot_id=BOOT_1,
        host_generation=GEN_18,
        ticket_boot_id=BOOT_1,
        ticket_generation=GEN_18,
        ticket_stage="Seed",
        quorum_gate=_base_quorum_gate(boot_id=BOOT_1, round_id="r18-20261221T080000Z-0001"),
        now_boottime_ns=now_ns,
        updated_boottime_ns=upd_ns,
        expires_boottime_ns=exp_ns,
        projection_decision=_base_projection_decision(),
        nt03_lost=0,
    )
    record(
        "01_admit_seed_gen18_round_id",
        r1.admitted and r1.wave2_result["gate_generation"] == 18 and r1.wave2_result["gate_generation_source"] == "round_id",
        "ADMIT",
        {"gate_gen": r1.wave2_result["gate_generation"], "source": r1.wave2_result["gate_generation_source"], "wave3": r1.wave3_detail},
    )

    r2 = bridge.evaluate_permit(
        host_boot_id=BOOT_2,
        host_generation=GEN_18,
        ticket_boot_id=BOOT_2,
        ticket_generation=GEN_18,
        ticket_stage="Reissue",
        quorum_gate=_base_quorum_gate(boot_id=BOOT_2, round_id="r18-20261221T080500Z-0002"),
        now_boottime_ns=now_ns,
        updated_boottime_ns=upd_ns,
        expires_boottime_ns=exp_ns,
        projection_decision=_base_projection_decision(),
        nt03_lost=0,
    )
    record("02_admit_reissue_post_reboot", r2.admitted, "ADMIT", {"boot_id": BOOT_2, "stage": "Reissue"})

    # === 3-7: CROSS-REBOOT & WITHDRAWAL REFUSALS ===
    r3 = bridge.evaluate_permit(
        host_boot_id=BOOT_2,
        host_generation=GEN_18,
        ticket_boot_id=BOOT_1,
        ticket_generation=GEN_18,
        ticket_stage="Seed",
        quorum_gate=_base_quorum_gate(boot_id=BOOT_2),
        now_boottime_ns=now_ns,
        updated_boottime_ns=upd_ns,
        expires_boottime_ns=exp_ns,
        projection_decision=_base_projection_decision(),
        nt03_lost=0,
    )
    record(
        "03_refuse_cross_reboot_ticket_replay",
        (not r3.admitted) and any("ticket_boot_id_mismatch" in x for x in r3.reasons),
        "REFUSE",
        r3.reasons,
    )

    r4 = bridge.evaluate_permit(
        host_boot_id=BOOT_2,
        host_generation=GEN_18,
        ticket_boot_id=BOOT_2,
        ticket_generation=GEN_18,
        ticket_stage="Seed",
        quorum_gate=_base_quorum_gate(boot_id=BOOT_1),
        now_boottime_ns=now_ns,
        updated_boottime_ns=upd_ns,
        expires_boottime_ns=exp_ns,
        projection_decision=_base_projection_decision(),
        nt03_lost=0,
    )
    record(
        "04_refuse_cross_reboot_wave2_head_mismatch",
        (not r4.admitted) and any("wave2:boot_id_mismatch" in x for x in r4.reasons),
        "REFUSE",
        r4.reasons,
    )

    for idx, stg in [(5, "Withdraw"), (6, "Restore"), (7, "Stale")]:
        rs = bridge.evaluate_permit(
            host_boot_id=BOOT_1,
            host_generation=GEN_18,
            ticket_boot_id=BOOT_1,
            ticket_generation=GEN_18,
            ticket_stage=stg,
            quorum_gate=_base_quorum_gate(boot_id=BOOT_1),
            now_boottime_ns=now_ns,
            updated_boottime_ns=upd_ns,
            expires_boottime_ns=exp_ns,
            projection_decision=_base_projection_decision(),
            nt03_lost=0,
        )
        record(
            f"{idx:02d}_refuse_stage_{stg.lower()}",
            (not rs.admitted) and any(f"stage_refused:{stg}" in x for x in rs.reasons),
            "REFUSE",
            rs.reasons,
        )

    # Also verify Missing stage
    r_miss = bridge.evaluate_permit(
        host_boot_id=BOOT_1,
        host_generation=GEN_18,
        ticket_boot_id=BOOT_1,
        ticket_generation=GEN_18,
        ticket_stage="Missing",
        quorum_gate=_base_quorum_gate(boot_id=BOOT_1),
        now_boottime_ns=now_ns,
        updated_boottime_ns=upd_ns,
        expires_boottime_ns=exp_ns,
        projection_decision=_base_projection_decision(),
        nt03_lost=0,
    )
    assert not r_miss.admitted

    # === 8-12: REAL WAVE 2 QUORUM STATE REFUSALS ===
    r8 = bridge.evaluate_permit(
        host_boot_id=BOOT_1,
        host_generation=GEN_18,
        ticket_boot_id=BOOT_1,
        ticket_generation=GEN_18,
        ticket_stage="Seed",
        quorum_gate=_base_quorum_gate(boot_id=BOOT_1, round_id="r17-20261220T120000Z-0099"),
        now_boottime_ns=now_ns,
        updated_boottime_ns=upd_ns,
        expires_boottime_ns=exp_ns,
        projection_decision=_base_projection_decision(),
        nt03_lost=0,
    )
    record(
        "08_refuse_wave2_round_id_generation_mismatch",
        (not r8.admitted) and any("active_generation_mismatch:17!=18" in x for x in r8.reasons),
        "REFUSE",
        r8.reasons,
    )

    r9 = bridge.evaluate_permit(
        host_boot_id=BOOT_1,
        host_generation=GEN_18,
        ticket_boot_id=BOOT_1,
        ticket_generation=GEN_18,
        ticket_stage="Seed",
        quorum_gate=_base_quorum_gate(boot_id=BOOT_1, distinct_domains=["local-acer"]),
        now_boottime_ns=now_ns,
        updated_boottime_ns=upd_ns,
        expires_boottime_ns=exp_ns,
        projection_decision=_base_projection_decision(),
        nt03_lost=0,
    )
    record(
        "09_refuse_wave2_single_domain_degraded",
        (not r9.admitted) and any("insufficient_distinct_domains:1<2" in x for x in r9.reasons),
        "REFUSE",
        r9.reasons,
    )

    r10 = bridge.evaluate_permit(
        host_boot_id=BOOT_1,
        host_generation=GEN_18,
        ticket_boot_id=BOOT_1,
        ticket_generation=GEN_18,
        ticket_stage="Seed",
        quorum_gate=_base_quorum_gate(boot_id=BOOT_1, vote_age_s=301),
        now_boottime_ns=now_ns,
        updated_boottime_ns=upd_ns,
        expires_boottime_ns=exp_ns,
        projection_decision=_base_projection_decision(),
        nt03_lost=0,
    )
    record(
        "10_refuse_wave2_stale_vote_age",
        (not r10.admitted) and any("stale_vote_age:301>300" in x for x in r10.reasons),
        "REFUSE",
        r10.reasons,
    )

    r11 = bridge.evaluate_permit(
        host_boot_id=BOOT_1,
        host_generation=GEN_18,
        ticket_boot_id=BOOT_1,
        ticket_generation=GEN_18,
        ticket_stage="Seed",
        quorum_gate=_base_quorum_gate(boot_id=BOOT_1),
        now_boottime_ns=now_ns,
        updated_boottime_ns=upd_ns,
        expires_boottime_ns=now_ns,
        projection_decision=_base_projection_decision(),
        nt03_lost=0,
    )
    record(
        "11_refuse_wave2_expired_deadline",
        (not r11.admitted) and any("expired_quorum_deadline" in x for x in r11.reasons),
        "REFUSE",
        r11.reasons,
    )

    r12 = bridge.evaluate_permit(
        host_boot_id=BOOT_1,
        host_generation=GEN_18,
        ticket_boot_id=BOOT_1,
        ticket_generation=GEN_18,
        ticket_stage="Seed",
        quorum_gate=_base_quorum_gate(boot_id=BOOT_1, quorum_ok=False, decision="deny"),
        now_boottime_ns=now_ns,
        updated_boottime_ns=upd_ns,
        expires_boottime_ns=exp_ns,
        projection_decision=_base_projection_decision(),
        nt03_lost=0,
    )
    record(
        "12_refuse_wave2_signed_reject_veto",
        (not r12.admitted) and any("quorum_not_green" in x for x in r12.reasons),
        "REFUSE",
        r12.reasons,
    )

    # === 13-15: REAL WAVE 1 NT-03 AUDIT RINGBUF + EXACTLY-ONCE DEDUP ===
    archive_dir = work_dir / "aeternitas_archive"
    archive = EvidenceArchive(archive_dir, max_entries=64, max_bytes=1024 * 1024, mode=0o600)
    consumer = wave1_rb.AuditRingbufConsumer(archive, boot_id=BOOT_1, deduplicate=True)

    raw_batch_1 = [
        wave1_rb.encode_audit_event(
            ts_boottime_ns=now_ns + i * 1000,
            seq=i + 1,
            cgroup_id=3260,
            generation=GEN_18,
            inode=1000 + i,
            dev=2049,
            cpu=0,
            pid=4000 + i,
            tgid=4000 + i,
            uid=1000,
            hook_source=1,
            enforcement_mode=1,
            deny_reason=1,
            comm="probatio",
        )
        for i in range(4)
    ]
    assert all(len(rec) == wave1_rb.AUDIT_EVENT_SIZE == 96 for rec in raw_batch_1)

    ing1 = consumer.ingest_batch(raw_batch_1, seq_total=4, loss_total=0)
    # Replay exact same 4 records -> must deduplicate cleanly with 0 new persists
    ing_dup = consumer.ingest_batch(raw_batch_1, seq_total=8, loss_total=0)
    # Now craft a conflicting duplicate (same boot_id + seq=1, different pid)
    conflict_rec = wave1_rb.encode_audit_event(
        ts_boottime_ns=now_ns,
        seq=1,
        cgroup_id=3260,
        generation=GEN_18,
        inode=1000,
        dev=2049,
        cpu=0,
        pid=9999,
        tgid=9999,
        uid=1000,
        hook_source=1,
        enforcement_mode=1,
        deny_reason=1,
        comm="tampered",
    )
    conflict_raised = False
    try:
        consumer.ingest_batch([conflict_rec], seq_total=9, loss_total=0)
    except wave1_rb.DuplicateConflictError:
        conflict_raised = True

    record(
        "13_wave1_exactly_once_dedup_and_conflict",
        ing1["appended_count"] == 4
        and ing_dup["appended_count"] == 0
        and ing_dup["duplicates_skipped"] == 4
        and conflict_raised,
        "DEDUP_AND_CONFLICT_REFUSED",
        {
            "first_persisted": ing1["appended_count"],
            "replay_skipped": ing_dup["duplicates_skipped"],
            "conflict_raised": conflict_raised,
        },
    )

    # NT-03 non-zero loss batch -> emits real loss receipt & forces HeadAuth refusal
    raw_batch_loss = [
        wave1_rb.encode_audit_event(
            ts_boottime_ns=now_ns + 50_000,
            seq=12,
            cgroup_id=3260,
            generation=GEN_18,
            inode=2001,
            dev=2049,
            cpu=1,
            pid=4100,
            tgid=4100,
            uid=1000,
            hook_source=3,
            enforcement_mode=1,
            deny_reason=2,
            comm="probatio",
        )
    ]
    # prev_seq=8, delivered=1, loss_delta=2 -> seq_total=11
    ing_loss = consumer.ingest_batch(raw_batch_loss, seq_total=11, loss_total=2)
    r14 = bridge.evaluate_permit(
        host_boot_id=BOOT_1,
        host_generation=GEN_18,
        ticket_boot_id=BOOT_1,
        ticket_generation=GEN_18,
        ticket_stage="Seed",
        quorum_gate=_base_quorum_gate(boot_id=BOOT_1),
        now_boottime_ns=now_ns,
        updated_boottime_ns=upd_ns,
        expires_boottime_ns=exp_ns,
        projection_decision=_base_projection_decision(),
        nt03_lost=int(ing_loss["accounting"]["lost"]),
    )
    record(
        "14_refuse_wave1_nt03_nonzero_loss",
        ing_loss["accounting"]["lost"] == 2 and (not r14.admitted) and any("nt03_loss_nonzero:2" in x for x in r14.reasons),
        "REFUSE",
        {"loss_delta": ing_loss["accounting"]["lost"], "reasons": r14.reasons},
    )

    bad_acct = wave1_rb.reconcile_audit_accounting(produced=4, persisted=5, lost=1)
    acct_err_raised = False
    try:
        # seq_total=11 equals prev_seq=11 while delivering 1 record -> negative pending -> AccountingInvariantError
        consumer.ingest_batch([raw_batch_1[0]], seq_total=11, loss_total=2, strict=True)
    except wave1_rb.AccountingInvariantError:
        acct_err_raised = True
    record(
        "15_wave1_accounting_invariant_mismatch",
        (not bad_acct["invariant_ok"]) and acct_err_raised,
        "RAISE_ACCOUNTING_ERROR",
        {"bad_acct_ok": bad_acct["invariant_ok"], "bad_acct_reasons": bad_acct["reasons"], "raised": acct_err_raised},
    )

    # === 16-18: REAL WAVE 3 SERAPH PROJECTION & IPE FLOOR ===
    r16 = bridge.evaluate_permit(
        host_boot_id=BOOT_1,
        host_generation=GEN_18,
        ticket_boot_id=BOOT_1,
        ticket_generation=GEN_18,
        ticket_stage="Seed",
        quorum_gate=_base_quorum_gate(boot_id=BOOT_1),
        now_boottime_ns=now_ns,
        updated_boottime_ns=upd_ns,
        expires_boottime_ns=exp_ns,
        projection_decision=_base_projection_decision(allow_effects=["READ_PUBLIC", "LOAD_BPF"]),
        nt03_lost=0,
    )
    record(
        "16_refuse_wave3_seraph_absolute_deny_collision",
        (not r16.admitted) and (not r16.wave3_ok) and any(x.startswith("wave3:") for x in r16.reasons),
        "REFUSE",
        {"wave3_detail": r16.wave3_detail, "reasons": r16.reasons},
    )

    r17 = bridge.evaluate_permit(
        host_boot_id=BOOT_1,
        host_generation=GEN_18,
        ticket_boot_id=BOOT_1,
        ticket_generation=GEN_18,
        ticket_stage="Seed",
        quorum_gate=_base_quorum_gate(boot_id=BOOT_1),
        now_boottime_ns=now_ns,
        updated_boottime_ns=upd_ns,
        expires_boottime_ns=exp_ns,
        projection_decision=_base_projection_decision(mandos_valid=False),
        nt03_lost=0,
    )
    record(
        "17_refuse_wave3_seraph_unmandated_expansion",
        (not r17.admitted) and (not r17.wave3_ok) and any(x.startswith("wave3:") for x in r17.reasons),
        "REFUSE",
        {"wave3_detail": r17.wave3_detail, "reasons": r17.reasons},
    )

    ipe_proc = subprocess.run(
        ["bash", str(SRC / "gen18" / "ipe-floor" / "build_ipe_policy.sh"), str(SRC / "gen18" / "ipe-floor" / "arda-ipe-policy.txt")],
        capture_output=True,
        text=True,
        check=False,
    )
    bpf_src = (SRC / "bpf" / "arda_physical_lsm.foedus-gen18.c").read_text(encoding="utf-8")
    mmap_fn = bpf_src.split("foedus_mmap_file_guard", 1)[1].split("foedus_bpf_map_guard", 1)[0]
    jit_fastpath_ok = mmap_fn.index("if (!file)") < mmap_fn.index("foedus_enrolment")
    audit_default_ok = "if (enforce && *enforce == 1U)" in mmap_fn
    bit18_ok = (wave3_proj.EFFECT_BITS["NET_EGRESS_MODEL"] == 18) and (
        ((1 << 18) & wave3_proj.effect_mask(sorted(wave3_proj.ABSOLUTE_DENIES))) == 0
    )
    record(
        "18_wave3_ipe_floor_and_mmap_jit_invariant",
        ipe_proc.returncode == 0 and "IPE_POLICY_CHECK=PASS" in ipe_proc.stdout and jit_fastpath_ok and audit_default_ok and bit18_ok,
        "PASS",
        {"ipe_rc": ipe_proc.returncode, "jit_fastpath_ok": jit_fastpath_ok, "audit_default_ok": audit_default_ok, "bit18_ok": bit18_ok},
    )

    # === 19-20: REAL CUSTODIA CREDENTIALIUM INCIDENTIA I 5-FAILURE REPLAY + ATOMIC RECOVERY ===
    inc_results: Dict[str, Any] = {}
    token_path = cred_root / "hf_bearer.token"

    # (a) Missing token + attempted personal-cache fallback
    token_path.unlink()
    ra = bridge.evaluate_permit(
        host_boot_id=BOOT_1, host_generation=GEN_18, ticket_boot_id=BOOT_1, ticket_generation=GEN_18,
        ticket_stage="Seed", quorum_gate=_base_quorum_gate(boot_id=BOOT_1),
        now_boottime_ns=now_ns, updated_boottime_ns=upd_ns, expires_boottime_ns=exp_ns,
        projection_decision=_base_projection_decision(), nt03_lost=0,
        attempted_personal_fallback=personal_hf,
    )
    inc_results["1_missing_and_personal_fallback"] = (not ra.admitted) and any("personal_cache_forbidden" in x for x in ra.reasons)

    # (b) Revoked + stale token
    custodia.rotate_credential("hf_bearer.token", TOKEN_ALPHA)
    rev_hash = hashlib.sha256(TOKEN_ALPHA.encode("utf-8")).hexdigest()
    rb_rev = bridge.evaluate_permit(
        host_boot_id=BOOT_1, host_generation=GEN_18, ticket_boot_id=BOOT_1, ticket_generation=GEN_18,
        ticket_stage="Seed", quorum_gate=_base_quorum_gate(boot_id=BOOT_1),
        now_boottime_ns=now_ns, updated_boottime_ns=upd_ns, expires_boottime_ns=exp_ns,
        projection_decision=_base_projection_decision(), nt03_lost=0,
        revoked_token_hashes=(rev_hash,),
    )
    old_t = time.time() - 7200.0
    os.utime(token_path, (old_t, old_t))
    rb_stale = bridge.evaluate_permit(
        host_boot_id=BOOT_1, host_generation=GEN_18, ticket_boot_id=BOOT_1, ticket_generation=GEN_18,
        ticket_stage="Seed", quorum_gate=_base_quorum_gate(boot_id=BOOT_1),
        now_boottime_ns=now_ns, updated_boottime_ns=upd_ns, expires_boottime_ns=exp_ns,
        projection_decision=_base_projection_decision(), nt03_lost=0,
        max_token_age_s=3600.0,
    )
    inc_results["2_revoked_and_stale"] = (not rb_rev.admitted) and (not rb_stale.admitted)

    # (c) World-readable 0644 token
    os.chmod(token_path, 0o644)
    rc = bridge.evaluate_permit(
        host_boot_id=BOOT_1, host_generation=GEN_18, ticket_boot_id=BOOT_1, ticket_generation=GEN_18,
        ticket_stage="Seed", quorum_gate=_base_quorum_gate(boot_id=BOOT_1),
        now_boottime_ns=now_ns, updated_boottime_ns=upd_ns, expires_boottime_ns=exp_ns,
        projection_decision=_base_projection_decision(), nt03_lost=0,
    )
    inc_results["3_world_readable_0644"] = (not rc.admitted) and any("insecure_file_mode" in x for x in rc.reasons)

    # (d) Symlink to personal cache
    token_path.unlink()
    os.symlink(personal_hf, token_path)
    rd = bridge.evaluate_permit(
        host_boot_id=BOOT_1, host_generation=GEN_18, ticket_boot_id=BOOT_1, ticket_generation=GEN_18,
        ticket_stage="Seed", quorum_gate=_base_quorum_gate(boot_id=BOOT_1),
        now_boottime_ns=now_ns, updated_boottime_ns=upd_ns, expires_boottime_ns=exp_ns,
        projection_decision=_base_projection_decision(), nt03_lost=0,
    )
    inc_results["4_symlink_to_personal_cache"] = (not rd.admitted) and any("symlink_to_personal_cache_refused" in x for x in rd.reasons)

    # (e) Single-witness degraded fallback refused (2-of-2 never downgrades to 1-of-2)
    token_path.unlink()
    re_deg = bridge.evaluate_permit(
        host_boot_id=BOOT_1, host_generation=GEN_18, ticket_boot_id=BOOT_1, ticket_generation=GEN_18,
        ticket_stage="Seed", quorum_gate=_base_quorum_gate(boot_id=BOOT_1),
        now_boottime_ns=now_ns, updated_boottime_ns=upd_ns, expires_boottime_ns=exp_ns,
        projection_decision=_base_projection_decision(), nt03_lost=0,
    )
    inc_results["5_single_witness_degraded_refused"] = (
        (not re_deg.admitted)
        and re_deg.custodia_result["degraded_single_witness_refused"]
        and any("single_witness_degraded_refused:1<2" in x for x in re_deg.reasons)
    )

    record(
        "19_incidentia_i_all_5_failures_refused_at_headauth",
        all(inc_results.values()),
        "ALL_5_REFUSED",
        inc_results,
    )

    # Recovery via atomic rotation + real EvidenceArchive audit event
    rec_rot = custodia.rotate_credential("hf_bearer.token", TOKEN_BRAVO)
    archive.append(rec_rot.to_audit_event())
    r20 = bridge.evaluate_permit(
        host_boot_id=BOOT_1, host_generation=GEN_18, ticket_boot_id=BOOT_1, ticket_generation=GEN_18,
        ticket_stage="Seed", quorum_gate=_base_quorum_gate(boot_id=BOOT_1),
        now_boottime_ns=now_ns, updated_boottime_ns=upd_ns, expires_boottime_ns=exp_ns,
        projection_decision=_base_projection_decision(), nt03_lost=0,
    )
    record(
        "20_incidentia_i_atomic_rotation_recovery_and_archive_audit",
        r20.admitted and r20.custodia_result["green_domains"] == ["cloud-hf", "local-acer"],
        "RECOVERED_GREEN",
        {"new_sha256_prefix": rec_rot.new_sha256_prefix, "green_domains": r20.custodia_result["green_domains"]},
    )

    # === 21-22: REAL WAVE 4 RATS/EAT + C2SP TLOG-TILES + ZERO-ARDA CLEAN-ROOM VERIFY ===
    # Seal segment 1 of the real Wave 1 EvidenceArchive
    seg1_seal = archive.seal()
    old_leaves = wave4_tlog.load_sealed_archive_entries(archive_dir)
    old_size = len(old_leaves)
    assert old_size >= 6

    # Generate ephemeral offline Ed25519 keypair for Wave 4 EAT signing
    keys_dir = work_dir / "ephemeral_keys"
    keys_dir.mkdir(mode=0o700)
    priv_pem = keys_dir / "ephemeral_eat_ed25519.pem"
    pub_pem = keys_dir / "ephemeral_eat_ed25519.pub.pem"
    subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(priv_pem)], check=True, capture_output=True)
    os.chmod(priv_pem, 0o600)
    subprocess.run(["openssl", "pkey", "-in", str(priv_pem), "-pubout", "-out", str(pub_pem)], check=True, capture_output=True)

    iat_epoch = 1_798_000_000
    snapshot = {
        "boot_id": BOOT_1,
        "active_generation": GEN_18,
        "overall_pass": True,
        "tpm_pcr11": {"pcr11_sha256": "a" * 64, "kernel_release": "6.12.111-valinor"},
        "quorum_state": {
            "quorum_ok": r20.wave2_result["admitted"],
            "distinct_domains": r20.wave2_result["distinct_domains"],
            "boot_id": BOOT_1,
            "active_generation": GEN_18,
            "max_vote_age_s": 300,
            "oldest_counted_vote_age_s": 12,
        },
        "aeternitas_archive": {
            "segments": 1,
            "sealed_segments": 1,
            "total_entries": old_size,
            "last_entry_sha256": seg1_seal["last_entry_sha256"],
        },
        "bpf_lsm_topology": {"hooks": 6, "maps": 21, "protected_inodes_resident": 14, "protected_inodes_max": 256},
    }
    eat_bundle = wave4_eat.build_rats_eat_claims(snapshot, iat=iat_epoch, ttl_seconds=3600)
    signed_eat = wave4_eat.sign_eat_bundle_ed25519_openssl(eat_bundle, priv_pem, key_id="r24-gen18-offline-ephemeral-1")
    eat_out = artifacts_dir / "arda_rats_eat_r24_bound.json"
    eat_out.write_text(json.dumps(signed_eat, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    eat_ok = wave4_verify.verify_eat_bundle(
        signed_eat,
        now_epoch=iat_epoch + 60,
        expected_boot_id=BOOT_1,
        expected_generation=GEN_18,
        max_vote_age_s=300,
    )
    tampered_eat = copy.deepcopy(signed_eat)
    tampered_eat["claims"]["active_generation"] = 99
    eat_tamper_fail = wave4_verify.verify_eat_bundle(
        tampered_eat,
        now_epoch=iat_epoch + 60,
        expected_boot_id=BOOT_1,
        expected_generation=GEN_18,
        max_vote_age_s=300,
    )
    eat_boot_fail = wave4_verify.verify_eat_bundle(
        signed_eat,
        now_epoch=iat_epoch + 60,
        expected_boot_id=BOOT_2,
        expected_generation=GEN_18,
        max_vote_age_s=300,
    )
    record(
        "21_wave4_rats_eat_export_sign_and_cleanroom_verify",
        eat_ok["ok"] and (not eat_tamper_fail["ok"]) and (not eat_boot_fail["ok"]) and ("signature" in signed_eat),
        "SIGN_VERIFY_AND_TAMPER_REFUSE",
        {
            "claims_sha256": signed_eat["claims_sha256"],
            "verify_ok": eat_ok["ok"],
            "tamper_rejected": not eat_tamper_fail["ok"],
            "cross_boot_rejected": not eat_boot_fail["ok"],
        },
    )

    # Wave 4 C2SP tlog-tiles export + inclusion + consistency across 2 sealed segments
    tiles_dir_1 = artifacts_dir / "tlog_tiles_seg1"
    exp1 = wave4_tlog.export_tlog_tiles(old_leaves, tiles_dir_1, origin="arda.valinor.offline/probatio-r24-gen18")
    ver1 = wave4_verify.verify_tlog_tiles_dir(tiles_dir_1)
    old_root = bytes.fromhex(exp1["root_hash_hex"])
    incl_ok = all(
        wave4_verify.verify_inclusion_proof(
            old_leaves[i], i, old_size, wave4_tlog.generate_inclusion_proof(old_leaves, i), old_root
        )
        for i in range(old_size)
    )

    # Append 2 more events, seal segment 2, export again, verify RFC 6962 consistency proof
    archive.append({"schema": "arda.probatio.r24.gen18.checkpoint.v1", "event": "post_recovery_verify", "boot_id": BOOT_1})
    archive.append({"schema": "arda.probatio.r24.gen18.checkpoint.v1", "event": "wave4_consistency_leaf", "boot_id": BOOT_1})
    archive.seal()
    new_leaves = wave4_tlog.load_sealed_archive_entries(archive_dir)
    new_size = len(new_leaves)
    assert new_size == old_size + 2

    tiles_dir_2 = artifacts_dir / "tlog_tiles_seg2"
    exp2 = wave4_tlog.export_tlog_tiles(new_leaves, tiles_dir_2, origin="arda.valinor.offline/probatio-r24-gen18")
    ver2 = wave4_verify.verify_tlog_tiles_dir(tiles_dir_2)
    new_root = bytes.fromhex(exp2["root_hash_hex"])
    cons_proof = wave4_tlog.generate_consistency_proof(new_leaves, old_size, new_size)
    cons_ok = wave4_verify.verify_consistency_proof(old_size, new_size, old_root, new_root, cons_proof)

    record(
        "22_wave4_tlog_tiles_export_inclusion_and_consistency_verify",
        ver1["ok"] and ver2["ok"] and incl_ok and cons_ok,
        "TLOG_INCLUSION_AND_CONSISTENCY_PASS",
        {
            "old_size": old_size,
            "new_size": new_size,
            "old_root_hex": exp1["root_hash_hex"],
            "new_root_hex": exp2["root_hash_hex"],
            "all_inclusion_ok": incl_ok,
            "consistency_ok": cons_ok,
        },
    )

    integritas_head = subprocess.check_output(
        ["git", "-C", str(SRC), "rev-parse", "HEAD"], text=True
    ).strip()

    report = {
        "schema": "arda.probatio.r24.gen18.bind-report.v1",
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "workspace": _rel(ROOT, SRC),
        "integritas_src_layout": "in_repo" if SRC != ROOT / "integritas-src" else "sibling_checkout",
        "integritas_mechanicus_ref": "foedus-gen16-sophia-enrolment",
        "integritas_mechanicus_commit": integritas_head,
        "zero_mocked_rules": True,
        "bound_modules": {
            "wave1_ringbuf_consumer": "gen18/audit-ringbuf/arda_ringbuf_consumer.py",
            "wave1_evidence_archive": "gen16/foedus-sophia/foedus_evidence_archive.py",
            "wave2_quorum_state_writer": "gen18/quorum-state/arda_quorum_state_writer.py",
            "wave3_foedus_projection": "tests/FOEDUS-PROJECTION-R1/foedus_projection.py",
            "wave3_ipe_policy": "gen18/ipe-floor/arda-ipe-policy.txt",
            "wave4_rats_eat_export": "gen18/portable-proofs/arda_rats_eat_export.py",
            "wave4_tlog_tiles_export": "gen18/portable-proofs/arda_tlog_tiles_export.py",
            "wave4_cleanroom_verifier": "gen18/portable-proofs/verify_portable_proofs.py",
            "custodia_credentialium": _rel(ROOT / "custodia_credentialium.py", SRC),
        },
        "abi_crosscheck": abi_crosscheck,
        "cases_total": len(cases),
        "cases_passed": sum(1 for c in cases if c["passed"]),
        "all_passed": all(c["passed"] for c in cases),
        "cases": cases,
        "scope_flags": {
            "execution_authority": "NONE",
            "production_changes": False,
            "hardware_attestation": False,
            "bpf_enforcement": "UNKNOWN",
            "soak_disturbance": False,
        },
    }

    report_path = OUT / "GEN18_BIND_REPORT.json"
    report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    # Remove ephemeral private key from work_dir before sealing deliverables
    shutil.rmtree(keys_dir)

    # Seal all durable deliverables into SHA256SUMS + master seal
    seal_targets = [
        ROOT / "custodia_credentialium.py",
        ROOT / "test_custodia_credentialium.py",
        ROOT / "gen18_wave1_4_headauth_bind.py",
        OUT / "GEN18_BIND_REPORT.json",
        artifacts_dir / "arda_rats_eat_r24_bound.json",
        artifacts_dir / "tlog_tiles_seg1" / "checkpoint",
        artifacts_dir / "tlog_tiles_seg2" / "checkpoint",
    ]
    lines = []
    for p in seal_targets:
        rel = os.path.relpath(p, ROOT)
        rel = rel.replace(os.sep, "/")
        lines.append(f"{_sha256_file(p)}  {rel}")
    sha_path = OUT / "SHA256SUMS"
    sha_text = "\n".join(lines) + "\n"
    sha_path.write_text(sha_text, encoding="utf-8")
    master_seal = hashlib.sha256(sha_text.encode("utf-8")).hexdigest()

    print(f"GEN18_WAVE1_4_HEADAUDIT_BIND_PASS cases={report['cases_passed']}/{report['cases_total']}")
    print(f"INTEGRITAS_COMMIT {integritas_head}")
    print(f"MASTER_SEAL {master_seal}")
    return report


if __name__ == "__main__":
    run_qualification()
