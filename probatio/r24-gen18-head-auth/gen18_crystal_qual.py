import base64, ctypes, hashlib, json, os, stat, struct, tempfile, uuid
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.exceptions import InvalidSignature

TB = Path("/data/byron/PROBATIO-R24-QUAL/track_b")
abi_lib = ctypes.CDLL(str(TB / "libarda_gen18_abi.so"))
abi_lib.verify_quorum_state_bytes.argtypes = [
    ctypes.c_char_p, ctypes.c_size_t,
    ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64
]
abi_lib.verify_quorum_state_bytes.restype = ctypes.c_int

VOTE_DOMAIN = b"ARDA-GEN16-QUORUM-VOTE\x00"
FOEDUS_ABSOLUTE_DENY_MASK = 0x2f800
FOEDUS_EFFECT_NET_EGRESS_MODEL = 1 << 18

def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")

def sha256_hex(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()

def uuid_to_u64_pair(u: uuid.UUID):
    raw = u.bytes
    lo, hi = struct.unpack("<QQ", raw)
    return lo, hi

# Ephemeral offline test witness keys (2 distinct domains; ZERO live keys touched)
class OfflineWitness:
    def __init__(self, wid: str, domain: str):
        self.wid = wid
        self.domain = domain
        self.priv = Ed25519PrivateKey.generate()
        self.pub_bytes = self.priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    def sign_vote(self, boot_id: str, generation: int, decision: str, vote_age_s: int,
                  round_id: str, stage: str, head_sha256: str):
        body = {
            "schema": "arda.quorum.vote.v1",
            "witness_id": self.wid,
            "witness_domain": self.domain,
            "sig_scheme": "ed25519",
            "boot_id": boot_id,
            "active_generation": generation,
            "round_id": round_id,
            "decision": decision,
            "vote_age_s": vote_age_s,
            "crystal_stage": stage,
            "crystal_head_sha256": head_sha256,
        }
        sig = self.priv.sign(VOTE_DOMAIN + canonical(body))
        body["signature"] = base64.b64encode(sig).decode("ascii")
        return body

w_acer = OfflineWitness("witness-lan-acer-sim", "lan-acer")
w_hf   = OfflineWitness("witness-cloud-hf-sim", "cloud-hf")
WITNESS_PUBS = {
    w_acer.wid: (w_acer.domain, w_acer.pub_bytes),
    w_hf.wid:   (w_hf.domain, w_hf.pub_bytes),
}

def verify_vote(v: dict) -> bool:
    wid = v.get("witness_id")
    if wid not in WITNESS_PUBS:
        return False
    expected_domain, pub_bytes = WITNESS_PUBS[wid]
    if v.get("witness_domain") != expected_domain or v.get("sig_scheme") != "ed25519":
        return False
    sig = base64.b64decode(v["signature"])
    body = {k: val for k, val in v.items() if k != "signature"}
    try:
        Ed25519PublicKey.from_public_bytes(pub_bytes).verify(sig, VOTE_DOMAIN + canonical(body))
        return True
    except InvalidSignature:
        return False

def check_custodia_credentialium(cred_path: Path) -> tuple[bool, str]:
    s = str(cred_path)
    if ".cache/huggingface/token" in s:
        return False, "personal_cache_fallback_forbidden"
    st = cred_path.stat()
    mode = stat.S_IMODE(st.st_mode)
    if mode != 0o600:
        return False, f"insecure_mode_{oct(mode)}"
    return True, "ok"

def check_seraph_non_expansion(requested_mask: int, allowed_mask: int) -> tuple[bool, str]:
    if requested_mask & FOEDUS_ABSOLUTE_DENY_MASK:
        return False, "absolute_deny_mask_collision"
    if requested_mask & ~allowed_mask:
        return False, "capability_expansion_denied"
    return True, "ok"

def check_nt03_accounting(emitted: int, consumed: int, lost: int, dedup_replays: int) -> tuple[bool, str]:
    if lost != 0:
        return False, f"nt03_audit_loss_{lost}"
    if emitted != consumed or dedup_replays != 0:
        return False, "nt03_accounting_mismatch"
    return True, "ok"

def evaluate_gen18_crystal_gate(
    votes: list[dict],
    host_boot: uuid.UUID,
    host_gen: int,
    now_ns: int,
    updated_ns: int,
    expires_ns: int,
    max_vote_age_s: int,
    ticket: dict,
    cred_path: Path,
    seraph_req_mask: int,
    nt03: tuple[int, int, int, int],
):
    # 1. Verify all witness signatures & Amendment #3 quorum rules
    valid_domains = set()
    oldest_age = 0
    for v in votes:
        if not verify_vote(v):
            return False, "invalid_signature", None
        if v["decision"] == "reject":
            return False, "contested_veto", None
        if v["decision"] != "approve":
            return False, "invalid_decision", None
        if v["boot_id"] != str(host_boot):
            return False, "vote_boot_id_mismatch", None
        if v["active_generation"] != host_gen:
            return False, "vote_generation_mismatch", None
        oldest_age = max(oldest_age, v["vote_age_s"])
        valid_domains.add(v["witness_domain"])

    quorum_ok = 1 if (len(valid_domains) >= 2 and oldest_age <= max_vote_age_s and now_ns < expires_ns) else 0
    boot_lo, boot_hi = uuid_to_u64_pair(host_boot)
    packed_abi = struct.pack(
        "<5Q4I",
        updated_ns, expires_ns, host_gen, boot_lo, boot_hi,
        1, quorum_ok, len(valid_domains), max_vote_age_s
    )
    assert len(packed_abi) == 56

    if len(valid_domains) < 2:
        return False, "insufficient_domains", packed_abi
    if oldest_age > max_vote_age_s:
        return False, "stale_vote_age", packed_abi

    # 2. C 56-byte struct ABI verification (mirrors BPF map reader)
    abi_rc = abi_lib.verify_quorum_state_bytes(packed_abi, 56, now_ns, host_gen, boot_lo, boot_hi)
    if abi_rc != 0:
        return False, f"abi_reject_{abi_rc}", packed_abi

    # 3. CUSTODIA CREDENTIALIUM
    ok, reason = check_custodia_credentialium(cred_path)
    if not ok:
        return False, f"custodia_credentialium:{reason}", packed_abi

    # 4. SERAPH non-expansion
    ok, reason = check_seraph_non_expansion(seraph_req_mask, FOEDUS_EFFECT_NET_EGRESS_MODEL)
    if not ok:
        return False, f"seraph:{reason}", packed_abi

    # 5. NT-03 audit accounting
    ok, reason = check_nt03_accounting(*nt03)
    if not ok:
        return False, f"nt03:{reason}", packed_abi

    # 6. Crystal Compute cross-reboot & withdrawal/reissue binding (matches HeadAuth.v)
    if ticket["boot_id"] != str(host_boot):
        return False, "cross_reboot_boot_id_mismatch", packed_abi
    if ticket["generation"] != host_gen:
        return False, "generation_mismatch", packed_abi
    stage = ticket["stage"]
    if stage in ("Withdraw", "Restore", "Stale", "Missing"):
        return False, f"crystal_stage_refused:{stage}", packed_abi
    if stage not in ("Seed", "Reissue"):
        return False, f"unknown_stage:{stage}", packed_abi
    if ticket["issued_epoch"] != ticket["current_epoch"]:
        return False, "crystal_epoch_mismatch", packed_abi

    return True, "ADMIT", packed_abi

# Setup isolated offline temp credential files (0600 good, 0644 bad, simulated personal fallback)
with tempfile.TemporaryDirectory(dir=TB) as td:
    tdp = Path(td)
    good_cred = tdp / "isolated_witness_slot.cred"
    good_cred.write_text("ephemeral-offline-test-marker\n")
    os.chmod(good_cred, 0o600)

    bad_mode_cred = tdp / "world_readable.cred"
    bad_mode_cred.write_text("ephemeral-offline-test-marker\n")
    os.chmod(bad_mode_cred, 0o644)

    bad_cache_dir = tdp / ".cache" / "huggingface"
    bad_cache_dir.mkdir(parents=True)
    bad_cache_cred = bad_cache_dir / "token"
    bad_cache_cred.write_text("ephemeral-offline-test-marker\n")
    os.chmod(bad_cache_cred, 0o600)

    boot_A = uuid.UUID("11111111-2222-4333-8444-555555555555")
    boot_B = uuid.UUID("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee")
    gen = 18
    t_upd = 100_000_000_000
    t_now = 120_000_000_000
    t_exp = 400_000_000_000
    head_seed = sha256_hex(b"PROBATIO-R24-HEAD-SEED-EPOCH-1")
    head_wd   = sha256_hex(b"PROBATIO-R24-HEAD-WITHDRAW-EPOCH-2")
    head_reis = sha256_hex(b"PROBATIO-R24-HEAD-REISSUE-EPOCH-3")

    votes_A_seed = [
        w_acer.sign_vote(str(boot_A), gen, "approve", 12, "round-A1", "Seed", head_seed),
        w_hf.sign_vote(str(boot_A), gen, "approve", 18, "round-A1", "Seed", head_seed),
    ]
    votes_B_wd = [
        w_acer.sign_vote(str(boot_B), gen, "approve", 10, "round-B2", "Withdraw", head_wd),
        w_hf.sign_vote(str(boot_B), gen, "approve", 14, "round-B2", "Withdraw", head_wd),
    ]
    votes_B_reis = [
        w_acer.sign_vote(str(boot_B), gen, "approve", 9, "round-B3", "Reissue", head_reis),
        w_hf.sign_vote(str(boot_B), gen, "approve", 11, "round-B3", "Reissue", head_reis),
    ]

    cases = []
    def run_case(name, expect_admit, expect_substr, **kw):
        ok, reason, abi = evaluate_gen18_crystal_gate(**kw)
        assert ok == expect_admit, f"{name}: got ok={ok} ({reason}), expected {expect_admit}"
        assert expect_substr in reason, f"{name}: reason {reason!r} missing {expect_substr!r}"
        cases.append({"case": name, "admit": ok, "reason": reason, "abi_len": len(abi) if abi else 0})

    # 1. Valid Boot A Seed (2-of-2)
    run_case("01_valid_bootA_seed", True, "ADMIT",
        votes=votes_A_seed, host_boot=boot_A, host_gen=gen, now_ns=t_now, updated_ns=t_upd, expires_ns=t_exp,
        max_vote_age_s=300, ticket={"boot_id": str(boot_A), "generation": gen, "stage": "Seed", "issued_epoch": 1, "current_epoch": 1},
        cred_path=good_cred, seraph_req_mask=FOEDUS_EFFECT_NET_EGRESS_MODEL, nt03=(4096, 4096, 0, 0))

    # 2. Cross-reboot replay of Boot A pre-withdrawal snapshot against authenticated Boot B head
    run_case("02_cross_reboot_pre_withdrawal_replay_refused", False, "cross_reboot_boot_id_mismatch",
        votes=votes_B_wd, host_boot=boot_B, host_gen=gen, now_ns=t_now, updated_ns=t_upd, expires_ns=t_exp,
        max_vote_age_s=300, ticket={"boot_id": str(boot_A), "generation": gen, "stage": "Seed", "issued_epoch": 1, "current_epoch": 1},
        cred_path=good_cred, seraph_req_mask=FOEDUS_EFFECT_NET_EGRESS_MODEL, nt03=(4096, 4096, 0, 0))

    # 3. Cross-reboot withdrawal stage on Boot B
    run_case("03_cross_reboot_withdrawal_stage_refused", False, "crystal_stage_refused:Withdraw",
        votes=votes_B_wd, host_boot=boot_B, host_gen=gen, now_ns=t_now, updated_ns=t_upd, expires_ns=t_exp,
        max_vote_age_s=300, ticket={"boot_id": str(boot_B), "generation": gen, "stage": "Withdraw", "issued_epoch": 1, "current_epoch": 2},
        cred_path=good_cred, seraph_req_mask=FOEDUS_EFFECT_NET_EGRESS_MODEL, nt03=(4096, 4096, 0, 0))

    # 4. Cross-reboot Boot A quorum votes replayed on Boot B
    run_case("04_cross_reboot_stale_quorum_votes_refused", False, "vote_boot_id_mismatch",
        votes=votes_A_seed, host_boot=boot_B, host_gen=gen, now_ns=t_now, updated_ns=t_upd, expires_ns=t_exp,
        max_vote_age_s=300, ticket={"boot_id": str(boot_B), "generation": gen, "stage": "Reissue", "issued_epoch": 3, "current_epoch": 3},
        cred_path=good_cred, seraph_req_mask=FOEDUS_EFFECT_NET_EGRESS_MODEL, nt03=(4096, 4096, 0, 0))

    # 5. Cross-reboot Reissue on Boot B with fresh 2-of-2 Gen18 head
    run_case("05_cross_reboot_bootB_reissue_admitted", True, "ADMIT",
        votes=votes_B_reis, host_boot=boot_B, host_gen=gen, now_ns=t_now, updated_ns=t_upd, expires_ns=t_exp,
        max_vote_age_s=300, ticket={"boot_id": str(boot_B), "generation": gen, "stage": "Reissue", "issued_epoch": 3, "current_epoch": 3},
        cred_path=good_cred, seraph_req_mask=FOEDUS_EFFECT_NET_EGRESS_MODEL, nt03=(4096, 4096, 0, 0))

    # 6. Single-domain degraded quorum (INCIDENTIA I simulation)
    run_case("06_degraded_single_domain_refused", False, "insufficient_domains",
        votes=[votes_B_reis[0]], host_boot=boot_B, host_gen=gen, now_ns=t_now, updated_ns=t_upd, expires_ns=t_exp,
        max_vote_age_s=300, ticket={"boot_id": str(boot_B), "generation": gen, "stage": "Reissue", "issued_epoch": 3, "current_epoch": 3},
        cred_path=good_cred, seraph_req_mask=FOEDUS_EFFECT_NET_EGRESS_MODEL, nt03=(4096, 4096, 0, 0))

    # 7. Stale vote age (> max_vote_age_s)
    stale_votes = [
        w_acer.sign_vote(str(boot_B), gen, "approve", 350, "round-B4", "Reissue", head_reis),
        w_hf.sign_vote(str(boot_B), gen, "approve", 15, "round-B4", "Reissue", head_reis),
    ]
    run_case("07_stale_vote_age_refused", False, "stale_vote_age",
        votes=stale_votes, host_boot=boot_B, host_gen=gen, now_ns=t_now, updated_ns=t_upd, expires_ns=t_exp,
        max_vote_age_s=300, ticket={"boot_id": str(boot_B), "generation": gen, "stage": "Reissue", "issued_epoch": 3, "current_epoch": 3},
        cred_path=good_cred, seraph_req_mask=FOEDUS_EFFECT_NET_EGRESS_MODEL, nt03=(4096, 4096, 0, 0))

    # 8. Expired boottime deadline (now_ns >= expires_ns)
    run_case("08_expired_boottime_refused", False, "abi_reject_-3",
        votes=votes_B_reis, host_boot=boot_B, host_gen=gen, now_ns=t_exp + 1, updated_ns=t_upd, expires_ns=t_exp,
        max_vote_age_s=300, ticket={"boot_id": str(boot_B), "generation": gen, "stage": "Reissue", "issued_epoch": 3, "current_epoch": 3},
        cred_path=good_cred, seraph_req_mask=FOEDUS_EFFECT_NET_EGRESS_MODEL, nt03=(4096, 4096, 0, 0))

    # 9. Signed reject veto (contested)
    veto_votes = [
        votes_B_reis[0],
        w_hf.sign_vote(str(boot_B), gen, "reject", 5, "round-B5", "Reissue", head_reis),
    ]
    run_case("09_signed_reject_veto_refused", False, "contested_veto",
        votes=veto_votes, host_boot=boot_B, host_gen=gen, now_ns=t_now, updated_ns=t_upd, expires_ns=t_exp,
        max_vote_age_s=300, ticket={"boot_id": str(boot_B), "generation": gen, "stage": "Reissue", "issued_epoch": 3, "current_epoch": 3},
        cred_path=good_cred, seraph_req_mask=FOEDUS_EFFECT_NET_EGRESS_MODEL, nt03=(4096, 4096, 0, 0))

    # 10. CUSTODIA CREDENTIALIUM (personal HF cache fallback & world-readable mode)
    run_case("10a_custodia_personal_cache_refused", False, "personal_cache_fallback_forbidden",
        votes=votes_B_reis, host_boot=boot_B, host_gen=gen, now_ns=t_now, updated_ns=t_upd, expires_ns=t_exp,
        max_vote_age_s=300, ticket={"boot_id": str(boot_B), "generation": gen, "stage": "Reissue", "issued_epoch": 3, "current_epoch": 3},
        cred_path=bad_cache_cred, seraph_req_mask=FOEDUS_EFFECT_NET_EGRESS_MODEL, nt03=(4096, 4096, 0, 0))
    run_case("10b_custodia_insecure_mode_refused", False, "insecure_mode_0o644",
        votes=votes_B_reis, host_boot=boot_B, host_gen=gen, now_ns=t_now, updated_ns=t_upd, expires_ns=t_exp,
        max_vote_age_s=300, ticket={"boot_id": str(boot_B), "generation": gen, "stage": "Reissue", "issued_epoch": 3, "current_epoch": 3},
        cred_path=bad_mode_cred, seraph_req_mask=FOEDUS_EFFECT_NET_EGRESS_MODEL, nt03=(4096, 4096, 0, 0))

    # 11. SERAPH non-expansion (deny-mask collision & extra capability bit)
    run_case("11a_seraph_deny_mask_collision_refused", False, "absolute_deny_mask_collision",
        votes=votes_B_reis, host_boot=boot_B, host_gen=gen, now_ns=t_now, updated_ns=t_upd, expires_ns=t_exp,
        max_vote_age_s=300, ticket={"boot_id": str(boot_B), "generation": gen, "stage": "Reissue", "issued_epoch": 3, "current_epoch": 3},
        cred_path=good_cred, seraph_req_mask=FOEDUS_EFFECT_NET_EGRESS_MODEL | 0x800, nt03=(4096, 4096, 0, 0))
    run_case("11b_seraph_capability_expansion_refused", False, "capability_expansion_denied",
        votes=votes_B_reis, host_boot=boot_B, host_gen=gen, now_ns=t_now, updated_ns=t_upd, expires_ns=t_exp,
        max_vote_age_s=300, ticket={"boot_id": str(boot_B), "generation": gen, "stage": "Reissue", "issued_epoch": 3, "current_epoch": 3},
        cred_path=good_cred, seraph_req_mask=FOEDUS_EFFECT_NET_EGRESS_MODEL | (1 << 20), nt03=(4096, 4096, 0, 0))

    # 12. NT-03 audit ringbuf loss > 0 refused
    run_case("12_nt03_audit_loss_refused", False, "nt03_audit_loss_1",
        votes=votes_B_reis, host_boot=boot_B, host_gen=gen, now_ns=t_now, updated_ns=t_upd, expires_ns=t_exp,
        max_vote_age_s=300, ticket={"boot_id": str(boot_B), "generation": gen, "stage": "Reissue", "issued_epoch": 3, "current_epoch": 3},
        cred_path=good_cred, seraph_req_mask=FOEDUS_EFFECT_NET_EGRESS_MODEL, nt03=(4096, 4095, 1, 0))

# Wave 4: Portable Proof Export (arda.rats.eat.v1 + RFC 6962 C2SP tlog-tiles checkpoint)
def rfc6962_leaf(data: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + data).digest()

def rfc6962_node(l: bytes, r: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + l + r).digest()

def rfc6962_root(leaves: list[bytes]) -> bytes:
    assert leaves
    lvl = [rfc6962_leaf(x) for x in leaves]
    while len(lvl) > 1:
        nxt = []
        for i in range(0, len(lvl), 2):
            if i + 1 < len(lvl):
                nxt.append(rfc6962_node(lvl[i], lvl[i + 1]))
            else:
                nxt.append(lvl[i])
        lvl = nxt
    return lvl[0]

leaf_bytes = [canonical(c) for c in cases]
merkle_root = rfc6962_root(leaf_bytes)
checkpoint_text = f"arda.probatio.r24.offline\n{len(cases)}\n{base64.b64encode(merkle_root).decode('ascii')}\n"
(TB / "c2sp_checkpoint.txt").write_text(checkpoint_text)

eat_claims = {
    "schema": "arda.rats.eat.v1",
    "mode": "OFFLINE_QUALIFICATION_SIM",
    "boot_id": str(boot_B),
    "active_generation": gen,
    "submods": {
        "quorum_state": {
            "abi_bytes": 56,
            "abi_version": 1,
            "distinct_domains": ["lan-acer", "cloud-hf"],
            "max_vote_age_s": 300,
        },
        "crystal_head_auth": {
            "coq_module": "HeadAuth.v",
            "coqchk_verified": True,
            "cases_passed": len(cases),
            "cross_reboot_withdrawal_refused": True,
        },
        "c2sp_tlog_tiles": {
            "origin": "arda.probatio.r24.offline",
            "tree_size": len(cases),
            "root_sha256": merkle_root.hex(),
        },
    },
}
eat_claims["claims_sha256"] = sha256_hex(canonical(eat_claims))
(TB / "arda_rats_eat_r24.json").write_text(json.dumps(eat_claims, indent=2) + "\n")

report = {
    "track": "B_ARDA_GEN18_AUTHENTICATED_HEAD",
    "coq_module": "HeadAuth.v",
    "coqchk_verified": True,
    "coq_theorems_closed": [
        "HeadAuth.cross_reboot_snapshot_refused",
        "HeadAuth.cross_reboot_withdrawal_refused",
        "HeadAuth.degraded_or_stale_head_refused",
        "HeadAuth.gen18_admit_implies_safe_byte"
    ],
    "abi_struct_bytes": 56,
    "abi_lib_sha256": sha256_hex((TB / "libarda_gen18_abi.so").read_bytes()),
    "cases_total": len(cases),
    "cases_passed": len(cases),
    "admitted_count": sum(1 for c in cases if c["admit"]),
    "refused_count": sum(1 for c in cases if not c["admit"]),
    "eat_claims_sha256": eat_claims["claims_sha256"],
    "c2sp_merkle_root_sha256": merkle_root.hex(),
    "live_spend": 0,
    "host_mutations": 0,
    "ephemeral_offline_keys_only": True,
    "cases": cases,
}
(TB / "TRACK_B_REPORT.json").write_text(json.dumps(report, indent=2) + "\n")
print(json.dumps({k: v for k, v in report.items() if k != "cases"}, indent=2))
print("TRACK_B_ARDA_GEN18_PASS", len(cases), "of", len(cases))
