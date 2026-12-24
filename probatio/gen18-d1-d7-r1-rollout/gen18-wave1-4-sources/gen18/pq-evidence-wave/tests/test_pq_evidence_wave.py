#!/usr/bin/env python3
"""Comprehensive unit tests for ARDA GEN18.x Post-Quantum Evidence & Trust-Chain Wave (#1-#6, #8).

Runs against real OpenSSL 3.5.7 (Ed25519, ML-DSA-65, SLH-DSA-SHA2-192s, ML-KEM-768, ECDSA-P256).
Uses tempfile.TemporaryDirectory exclusively so no throwaway keys persist on disk.
"""

from __future__ import annotations

import copy
import json
import os
import stat
import struct
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

import pytest

PQ_DIR = Path(__file__).resolve().parent.parent
GEN18_DIR = PQ_DIR.parent
REPO_ROOT = GEN18_DIR.parents[3]
PORTABLE_PROOFS_DIR = GEN18_DIR / "portable-proofs"

for p in (str(PQ_DIR), str(PORTABLE_PROOFS_DIR), str(REPO_ROOT / "arda_os")):
    if p not in sys.path:
        sys.path.insert(0, p)

import pq_hybrid_envelope as pqe
import gen18_pq_evidence_adapters as adapters
import ringbuf_pq_checkpoint as rbcp
import quorum_pq_votes as qpq
import pq_attestation_envelope as att
import slh_dsa_root_ceremony as slhroot
import crypto_inventory as cinv
import arda_rats_eat_export as rats_exp
import verify_portable_proofs as vpp
from quantum_security import PQUnavailableError, QuantumSecurityService


@pytest.fixture(scope="module")
def keyset():
    """Generate ephemeral Ed25519, ML-DSA-65, SLH-DSA-SHA2-192s, and ECDSA-P256 test keys in a temp dir."""
    with tempfile.TemporaryDirectory(prefix="arda-pq-test-") as td:
        d = Path(td)
        pqe.keygen("Ed25519", d / "ed1.priv", d / "ed1.pub")
        pqe.keygen("Ed25519", d / "ed2.priv", d / "ed2.pub")
        pqe.keygen("ML-DSA-65", d / "mldsa1.priv", d / "mldsa1.pub")
        pqe.keygen("ML-DSA-65", d / "mldsa2.priv", d / "mldsa2.pub")
        pqe.keygen("SLH-DSA-SHA2-192s", d / "slh1.priv", d / "slh1.pub")
        # ECDSA-P256 simulated TPM AK for attestation co-signing tests
        subprocess.run(
            ["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(d / "ak1.priv")],
            check=True,
            capture_output=True,
        )
        subprocess.run(
            ["openssl", "pkey", "-in", str(d / "ak1.priv"), "-pubout", "-out", str(d / "ak1.pub")],
            check=True,
            capture_output=True,
        )
        subprocess.run(
            ["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(d / "ak2.priv")],
            check=True,
            capture_output=True,
        )
        subprocess.run(
            ["openssl", "pkey", "-in", str(d / "ak2.priv"), "-pubout", "-out", str(d / "ak2.pub")],
            check=True,
            capture_output=True,
        )
        yield d


# ---------------- Shared Hybrid PQ Engine ----------------

def test_openssl_pq_probe():
    info = pqe.detect_openssl_pq_support()
    assert info["available"] is True, info
    assert info["algorithms"]["Ed25519"] is True
    assert info["algorithms"]["ML-DSA-65"] is True
    assert info["algorithms"]["SLH-DSA-SHA2-192s"] is True
    assert info["algorithms"]["ML-KEM-768"] is True


def test_hybrid_envelope_mldsa65_roundtrip_and_negative_cases(keyset: Path):
    payload = b"arda-gen18-hybrid-payload"
    env = pqe.sign_hybrid_bytes(
        payload,
        classical_priv=keyset / "ed1.priv",
        classical_key_id="ed-1",
        pq_priv=keyset / "mldsa1.priv",
        pq_key_id="mldsa-1",
        pq_alg="ML-DSA-65",
        domain="arda.test.v1",
    )
    ok_res = pqe.verify_hybrid_bytes(
        env,
        payload,
        classical_pub=keyset / "ed1.pub",
        pq_pub=keyset / "mldsa1.pub",
        expected_domain="arda.test.v1",
    )
    assert ok_res["ok"] is True
    assert ok_res["classical_ok"] is True
    assert ok_res["pq_ok"] is True

    # Tampered payload fails
    assert pqe.verify_hybrid_bytes(
        env, b"tampered-payload", classical_pub=keyset / "ed1.pub", pq_pub=keyset / "mldsa1.pub", expected_domain="arda.test.v1"
    )["ok"] is False

    # Missing classical sig fails
    no_c = copy.deepcopy(env)
    del no_c["classical"]
    assert pqe.verify_hybrid_bytes(no_c, payload, classical_pub=keyset / "ed1.pub", pq_pub=keyset / "mldsa1.pub")["ok"] is False

    # Missing PQ sig fails
    no_pq = copy.deepcopy(env)
    del no_pq["pq"]
    assert pqe.verify_hybrid_bytes(no_pq, payload, classical_pub=keyset / "ed1.pub", pq_pub=keyset / "mldsa1.pub")["ok"] is False

    # Tampered classical sig fails even when PQ is valid
    bad_c = copy.deepcopy(env)
    bad_c["classical"]["sig_b64"] = "A" * 88
    r_bad_c = pqe.verify_hybrid_bytes(bad_c, payload, classical_pub=keyset / "ed1.pub", pq_pub=keyset / "mldsa1.pub")
    assert r_bad_c["ok"] is False and r_bad_c["classical_ok"] is False and r_bad_c["pq_ok"] is True

    # Tampered PQ sig fails even when classical is valid
    bad_pq = copy.deepcopy(env)
    bad_pq["pq"]["sig_b64"] = "A" * 100
    r_bad_pq = pqe.verify_hybrid_bytes(bad_pq, payload, classical_pub=keyset / "ed1.pub", pq_pub=keyset / "mldsa1.pub")
    assert r_bad_pq["ok"] is False and r_bad_pq["classical_ok"] is True and r_bad_pq["pq_ok"] is False

    # Wrong keys fail
    assert pqe.verify_hybrid_bytes(env, payload, classical_pub=keyset / "ed2.pub", pq_pub=keyset / "mldsa1.pub")["ok"] is False
    assert pqe.verify_hybrid_bytes(env, payload, classical_pub=keyset / "ed1.pub", pq_pub=keyset / "mldsa2.pub")["ok"] is False

    # Wrong domain fails
    assert pqe.verify_hybrid_bytes(
        env, payload, classical_pub=keyset / "ed1.pub", pq_pub=keyset / "mldsa1.pub", expected_domain="arda.other.v1"
    )["ok"] is False

    # Algorithm substitution rejected at signing
    with pytest.raises(pqe.PQHybridError):
        pqe.sign_hybrid_bytes(
            payload,
            classical_priv=keyset / "ed1.priv",
            classical_key_id="ed-1",
            pq_priv=keyset / "ed1.priv",
            pq_key_id="fake-pq",
            pq_alg="ML-DSA-65",
        )


def test_hybrid_envelope_slh_dsa_192s_roundtrip(keyset: Path):
    payload = {"event": "slh-dsa-check", "gen": 18}
    env = pqe.sign_hybrid_json(
        payload,
        classical_priv=keyset / "ed1.priv",
        classical_key_id="ed-1",
        pq_priv=keyset / "slh1.priv",
        pq_key_id="slh-1",
        pq_alg="SLH-DSA-SHA2-192s",
        domain="arda.test.slh.v1",
    )
    res = pqe.verify_hybrid_json(
        env,
        payload,
        classical_pub=keyset / "ed1.pub",
        pq_pub=keyset / "slh1.pub",
        expected_domain="arda.test.slh.v1",
    )
    assert res["ok"] is True
    assert res["pq_alg"] == "SLH-DSA-SHA2-192s"


# ---------------- #1 Gen 18 Evidence Adapters + Clean-Room Verifier ----------------

def test_gen18_evidence_adapters_and_cleanroom_eat(keyset: Path):
    snap = {
        "boot_id": "11111111-2222-3333-4444-555555555555",
        "active_generation": 18,
        "overall_pass": True,
        "quorum_state": {
            "quorum_ok": True,
            "distinct_domains": ["acer", "cloud-hf"],
            "boot_id": "11111111-2222-3333-4444-555555555555",
            "active_generation": 18,
            "max_vote_age_s": 300,
            "oldest_counted_vote_age_s": 12,
        },
        "aeternitas_archive": {"segments": 2, "sealed_segments": 1, "total_entries": 42, "last_entry_sha256": "aa" * 32},
        "bpf_lsm_topology": {"hooks": 6, "maps": 21, "protected_inodes_resident": 12, "protected_inodes_max": 256},
        "tpm_pcr11": {"pcr11_sha256": "bb" * 32, "kernel_release": "6.12.111-valinor"},
    }
    eat = rats_exp.build_rats_eat_claims(snap, iat=1766550000, ttl_seconds=3600)
    signed_eat = rats_exp.sign_eat_bundle_hybrid_openssl(
        eat,
        classical_private_key_pem=keyset / "ed1.priv",
        classical_key_id="eat-ed1",
        pq_private_key_pem=keyset / "mldsa1.priv",
        pq_key_id="eat-mldsa1",
    )
    # Verify via clean-room zero-ARDA-import verify_portable_proofs.py
    cr_res = vpp.verify_eat_hybrid_signature(
        signed_eat, classical_pub=keyset / "ed1.pub", pq_pub=keyset / "mldsa1.pub"
    )
    assert cr_res["ok"] is True

    # Verify via adapter
    ad_res = adapters.verify_rats_eat_hybrid(
        signed_eat, classical_pub=keyset / "ed1.pub", pq_pub=keyset / "mldsa1.pub"
    )
    assert ad_res["ok"] is True

    # Tampered EAT claim fails clean-room verify
    tampered_eat = copy.deepcopy(signed_eat)
    tampered_eat["claims"]["active_generation"] = 19
    assert vpp.verify_eat_hybrid_signature(
        tampered_eat, classical_pub=keyset / "ed1.pub", pq_pub=keyset / "mldsa1.pub"
    )["ok"] is False

    # CUSTODIA receipt, FOEDUS permit, portable proof
    cust = adapters.sign_custodia_receipt_hybrid(
        {"receipt_id": "cust-1", "credential": "cloud-hf", "status": "ok"},
        classical_priv=keyset / "ed1.priv", classical_key_id="c-ed",
        pq_priv=keyset / "mldsa1.priv", pq_key_id="c-pq",
    )
    assert adapters.verify_custodia_receipt_hybrid(cust, classical_pub=keyset / "ed1.pub", pq_pub=keyset / "mldsa1.pub")["ok"] is True
    # Cross-domain replay must fail!
    assert adapters.verify_foedus_permit_hybrid(cust, classical_pub=keyset / "ed1.pub", pq_pub=keyset / "mldsa1.pub")["ok"] is False

    permit = adapters.sign_foedus_permit_hybrid(
        {"permit_id": "fp-18", "cgroup": "/system.slice/arda.service", "gen": 18},
        classical_priv=keyset / "ed1.priv", classical_key_id="f-ed",
        pq_priv=keyset / "mldsa1.priv", pq_key_id="f-pq",
    )
    assert adapters.verify_foedus_permit_hybrid(permit, classical_pub=keyset / "ed1.pub", pq_pub=keyset / "mldsa1.pub")["ok"] is True

    proof = adapters.sign_portable_proof_hybrid(
        {"proof_id": "pp-1", "tiles_root": "cc" * 32},
        classical_priv=keyset / "ed1.priv", classical_key_id="p-ed",
        pq_priv=keyset / "mldsa1.priv", pq_key_id="p-pq",
    )
    assert adapters.verify_portable_proof_hybrid(proof, classical_pub=keyset / "ed1.pub", pq_pub=keyset / "mldsa1.pub")["ok"] is True


# ---------------- #2 Wave 1 RingBuf PQ Checkpoints ----------------

def test_ringbuf_pq_checkpoint_and_tamper_detection(keyset: Path):
    with tempfile.TemporaryDirectory() as td:
        adir = Path(td)
        (adir / "segment-0001.jsonl").write_text(
            json.dumps({"seq": 1, "entry_hash": "11" * 32}) + "\n"
            + json.dumps({"seq": 2, "entry_hash": "22" * 32}) + "\n",
            encoding="utf-8",
        )
        (adir / "segment-0002.jsonl").write_text(
            json.dumps({"seq": 3, "entry_hash": "33" * 32}) + "\n",
            encoding="utf-8",
        )
        cp = rbcp.create_ringbuf_pq_checkpoint(
            adir,
            boot_id="11111111-2222-3333-4444-555555555555",
            active_generation=18,
            classical_priv=keyset / "ed1.priv",
            classical_key_id="rb-ed",
            pq_priv=keyset / "mldsa1.priv",
            pq_key_id="rb-mldsa",
            rekor_anchor_ref="rekor://logIndex/12345",
        )
        ver = rbcp.verify_ringbuf_pq_checkpoint(
            cp,
            classical_pub=keyset / "ed1.pub",
            pq_pub=keyset / "mldsa1.pub",
            archive_dir=adir,
            expected_boot_id="11111111-2222-3333-4444-555555555555",
            expected_generation=18,
        )
        assert ver["ok"] is True

        # Wrong boot_id fails
        assert rbcp.verify_ringbuf_pq_checkpoint(
            cp, classical_pub=keyset / "ed1.pub", pq_pub=keyset / "mldsa1.pub", expected_boot_id="wrong-boot"
        )["ok"] is False

        # Tamper segment on disk -> archive verification fails
        (adir / "segment-0002.jsonl").write_text(
            json.dumps({"seq": 3, "entry_hash": "ff" * 32}) + "\n",
            encoding="utf-8",
        )
        ver_tampered = rbcp.verify_ringbuf_pq_checkpoint(
            cp, classical_pub=keyset / "ed1.pub", pq_pub=keyset / "mldsa1.pub", archive_dir=adir
        )
        assert ver_tampered["ok"] is False
        assert "archive_merkle_root_mismatch" in ver_tampered["errors"]

        # Torn segment tail fails closed
        (adir / "segment-0003.jsonl").write_bytes(b'{"seq":4}')
        with pytest.raises(ValueError, match="torn_segment_tail"):
            rbcp.scan_ringbuf_archive(adir)


# ---------------- #3 PQ Quorum Votes + 56-Byte quorum_state_v1.bin ----------------

def test_quorum_pq_votes_and_56byte_state_bin(keyset: Path):
    boot_id = "11111111-2222-3333-4444-555555555555"
    vote = {
        "witness_id": "acer-lan-1",
        "witness_domain": "acer",
        "boot_id": boot_id,
        "active_generation": 18,
        "decision": "APPROVE",
        "issued_at_epoch_s": 1766550100,
    }
    signed_vote = qpq.sign_witness_vote_hybrid(
        vote,
        classical_priv=keyset / "ed1.priv",
        classical_key_id="acer-ed",
        pq_priv=keyset / "mldsa1.priv",
        pq_key_id="acer-mldsa",
    )
    assert qpq.verify_witness_vote_hybrid(
        signed_vote,
        classical_pub=keyset / "ed1.pub",
        pq_pub=keyset / "mldsa1.pub",
        expected_boot_id=boot_id,
        expected_generation=18,
        expected_witness_domain="acer",
        now_epoch_s=1766550150,
        max_vote_age_s=300,
    )["ok"] is True

    # Stale vote fails
    stale_res = qpq.verify_witness_vote_hybrid(
        signed_vote,
        classical_pub=keyset / "ed1.pub",
        pq_pub=keyset / "mldsa1.pub",
        now_epoch_s=1766551000,
        max_vote_age_s=300,
    )
    assert stale_res["ok"] is False

    # 56-byte quorum_state_v1.bin
    bu = uuid.UUID(boot_id).int
    raw56 = struct.pack("<5Q4I", 1000, 301000, 18, bu >> 64, bu & ((1 << 64) - 1), 1, 1, 2, 0)
    assert len(raw56) == 56
    sig_doc = qpq.sign_quorum_state_v1_payload(
        raw56,
        classical_priv=keyset / "ed1.priv",
        classical_key_id="qs-ed",
        pq_priv=keyset / "mldsa1.priv",
        pq_key_id="qs-mldsa",
    )
    assert qpq.verify_quorum_state_v1_payload(
        sig_doc,
        raw56,
        classical_pub=keyset / "ed1.pub",
        pq_pub=keyset / "mldsa1.pub",
        expected_boot_id=boot_id,
        expected_generation=18,
    )["ok"] is True

    # Flip 1 bit in approvals_count -> fails
    flipped = bytearray(raw56)
    flipped[48] ^= 1
    assert qpq.verify_quorum_state_v1_payload(
        sig_doc, bytes(flipped), classical_pub=keyset / "ed1.pub", pq_pub=keyset / "mldsa1.pub"
    )["ok"] is False


# ---------------- #4 PQ Co-Signed TPM Attestation Envelope ----------------

def test_pq_tpm_attestation_cosign_envelope(keyset: Path):
    quote = b"TPM2_ATTEST_QUOTE_BYTES_GEN18"
    nonce = bytes.fromhex("deadbeef" * 8)
    pcr_digest = bytes.fromhex("aa" * 32)
    boot_id = "11111111-2222-3333-4444-555555555555"

    with tempfile.TemporaryDirectory() as td:
        qp = Path(td) / "quote.bin"
        sp = Path(td) / "quote.sig"
        qp.write_bytes(quote)
        subprocess.run(
            ["openssl", "dgst", "-sha256", "-sign", str(keyset / "ak1.priv"), "-out", str(sp), str(qp)],
            check=True,
            capture_output=True,
        )
        quote_sig = sp.read_bytes()

    env = att.create_pq_attestation_envelope(
        tpm_quote_bytes=quote,
        tpm_quote_sig_bytes=quote_sig,
        verifier_nonce=nonce,
        pcr_digest=pcr_digest,
        boot_id=boot_id,
        tpm_ak_pub_pem=keyset / "ak1.pub",
        mldsa_priv_pem=keyset / "mldsa1.priv",
        mldsa_pub_pem=keyset / "mldsa1.pub",
    )
    assert env["trust_boundary"] == "os_protected_software_key_bound_to_tpm_ak"
    assert env["hardware_pq_claimed"] is False

    res = att.verify_pq_attestation_envelope(
        env,
        tpm_ak_pub_pem=keyset / "ak1.pub",
        mldsa_pub_pem=keyset / "mldsa1.pub",
        expected_nonce=nonce,
        expected_pcr_digest=pcr_digest,
        expected_boot_id=boot_id,
    )
    assert res["ok"] is True
    assert res["tpm_ecdsa_ok"] is True
    assert res["pq_cosign_ok"] is True
    assert res["ak_binding_ok"] is True

    # Fails if TPM AK key is wrong (ECDSA fails + AK binding fails)
    r_bad_ak = att.verify_pq_attestation_envelope(env, tpm_ak_pub_pem=keyset / "ak2.pub", mldsa_pub_pem=keyset / "mldsa1.pub")
    assert r_bad_ak["ok"] is False and r_bad_ak["tpm_ecdsa_ok"] is False

    # Fails if ML-DSA-65 co-signature is tampered (even though TPM ECDSA is valid!)
    bad_pq = copy.deepcopy(env)
    bad_pq["pq_cosign"]["sig_b64"] = "A" * 100
    r_bad_pq = att.verify_pq_attestation_envelope(bad_pq, tpm_ak_pub_pem=keyset / "ak1.pub", mldsa_pub_pem=keyset / "mldsa1.pub")
    assert r_bad_pq["ok"] is False and r_bad_pq["tpm_ecdsa_ok"] is True and r_bad_pq["pq_cosign_ok"] is False

    # Fails if trust_boundary is altered
    bad_tb = copy.deepcopy(env)
    bad_tb["trust_boundary"] = "hardware_tpm_pq"
    assert att.verify_pq_attestation_envelope(bad_tb, tpm_ak_pub_pem=keyset / "ak1.pub", mldsa_pub_pem=keyset / "mldsa1.pub")["ok"] is False


# ---------------- #5 Offline SLH-DSA-SHA2-192s Root Ceremony ----------------

def test_slh_dsa_offline_root_ceremony(keyset: Path):
    with tempfile.TemporaryDirectory() as td:
        d = Path(td)
        r_priv = d / "root.priv"
        r_pub = d / "root.pub"
        info = slhroot.init_offline_root(r_priv, r_pub)
        assert info["algorithm"] == "SLH-DSA-SHA2-192s"
        assert stat.S_IMODE(os.stat(r_priv).st_mode) == 0o600

        # Refuses overwrite without force_overwrite_root=True
        with pytest.raises(FileExistsError):
            slhroot.init_offline_root(r_priv, r_pub)

        # Cross-certify operational Ed25519 and ML-DSA-65 keys
        cert_ed = slhroot.cross_certify_operational_key(
            root_priv=r_priv,
            root_pub=r_pub,
            root_key_id="root-slh-1",
            subject_pub=keyset / "ed1.pub",
            subject_key_id="op-ed-1",
            purpose="gen18-evidence-signing",
            valid_from_utc="2026-12-24T00:00:00Z",
            valid_until_utc="2027-12-24T00:00:00Z",
        )
        assert slhroot.verify_cross_cert(cert_ed, root_pub=r_pub, expected_subject_pub=keyset / "ed1.pub")["ok"] is True

        cert_mldsa = slhroot.cross_certify_operational_key(
            root_priv=r_priv,
            root_pub=r_pub,
            root_key_id="root-slh-1",
            subject_pub=keyset / "mldsa1.pub",
            subject_key_id="op-mldsa-1",
            purpose="gen18-evidence-signing",
            valid_from_utc="2026-12-24T00:00:00Z",
            valid_until_utc="2027-12-24T00:00:00Z",
        )
        assert slhroot.verify_cross_cert(cert_mldsa, root_pub=r_pub, expected_subject_pub=keyset / "mldsa1.pub")["ok"] is True

        # Tampered cert fails
        bad_cert = copy.deepcopy(cert_ed)
        bad_cert["cert"]["purpose"] = "escalated-root"
        assert slhroot.verify_cross_cert(bad_cert, root_pub=r_pub)["ok"] is False

        # Generation promotion record
        promo = slhroot.sign_generation_promotion(
            root_priv=r_priv,
            root_pub=r_pub,
            root_key_id="root-slh-1",
            from_generation=17,
            to_generation=18,
            boot_id="11111111-2222-3333-4444-555555555555",
            qualification_seal_sha256="ab" * 32,
            soak_hours=72.0,
            notes="Gen 18 Wave 1 + PQ Evidence promotion",
        )
        assert slhroot.verify_generation_promotion(promo, root_pub=r_pub, expected_to_generation=18)["ok"] is True
        bad_promo = copy.deepcopy(promo)
        bad_promo["promotion"]["to_generation"] = 99
        assert slhroot.verify_generation_promotion(bad_promo, root_pub=r_pub)["ok"] is False


# ---------------- #6 Transport Configs ----------------

def test_transport_configs_and_probe():
    tdir = PQ_DIR / "transport"
    ssh_c = (tdir / "ssh_pq_hybrid.conf").read_text(encoding="utf-8")
    sshd_c = (tdir / "sshd_pq_hybrid.conf").read_text(encoding="utf-8")
    ngx_c = (tdir / "nginx_tls13_pq_hybrid.conf").read_text(encoding="utf-8")
    probe_sh = tdir / "probe_pq_transport.sh"

    assert "mlkem768x25519-sha256" in ssh_c
    assert "Curve25519" in ssh_c
    assert "mlkem768x25519-sha256" in sshd_c
    assert "X25519MLKEM768" in ngx_c
    assert "Curve25519" in ngx_c
    subprocess.run(["bash", "-n", str(probe_sh)], check=True)
    run_res = subprocess.run(["bash", str(probe_sh)], capture_output=True, text=True, check=True)
    assert "TLS_GROUP_X25519MLKEM768=SUPPORTED" in run_res.stdout


# ---------------- #8 quantum_security.py + §16 Signed Crypto Inventory ----------------

def test_quantum_security_real_openssl_and_fail_closed():
    svc = QuantumSecurityService()
    st = svc.get_quantum_status()
    assert st["mode"] == "openssl-3.5"
    assert st["production_pq"] is True
    assert st["simulation_fallback_allowed"] is False

    # Real ML-DSA-65 sign/verify
    kp_sig = svc.generate_dilithium_keypair(key_id="mldsa-live-1", security_level=3)
    assert kp_sig.algorithm == "ML-DSA-65"
    sig = svc.dilithium_sign(kp_sig.key_id, b"real-mldsa65-payload")
    assert sig is not None
    assert svc.dilithium_verify(kp_sig.public_key, b"real-mldsa65-payload", sig.signature) is True
    assert svc.dilithium_verify(kp_sig.public_key, b"tampered", sig.signature) is False

    # Real ML-KEM-768 encap/decap + authenticated hybrid encryption
    kp_kem = svc.generate_kyber_keypair(key_id="mlkem-live-1", security_level=768)
    assert kp_kem.algorithm == "ML-KEM-768"
    ct, ss1 = svc.kyber_encapsulate(kp_kem.public_key)
    ss2 = svc.kyber_decapsulate(kp_kem.key_id, ct)
    assert ss1 == ss2

    enc = svc.hybrid_encrypt(b"sovereign-pq-secret-message", kp_kem.public_key)
    assert svc.hybrid_decrypt(kp_kem.key_id, enc) == b"sovereign-pq-secret-message"
    bad_enc = dict(enc)
    bad_enc["tag"] = "A" * 44
    assert svc.hybrid_decrypt(kp_kem.key_id, bad_enc) is None

    # Fail-closed: missing OpenSSL raises PQUnavailableError (NO silent simulation fallback!)
    bad_svc = QuantumSecurityService(openssl_bin="/nonexistent/openssl-pq")
    assert bad_svc.get_quantum_status()["production_pq"] is False
    with pytest.raises(PQUnavailableError):
        bad_svc.generate_dilithium_keypair(key_id="must-fail")
    with pytest.raises(PQUnavailableError):
        bad_svc.generate_kyber_keypair(key_id="must-fail-kem")


def test_signed_crypto_inventory_honesty(keyset: Path):
    inv = cinv.build_crypto_inventory()
    by_layer = {x["layer"]: x for x in inv["layers"]}
    # Verify honest classical ceilings are NEVER overclaimed as PQ
    for classical_layer in (
        "uefi_secure_boot",
        "shim_grub_mok",
        "tpm_ftpm_hardware",
        "kernel_6_12_pkcs7_modules_ipe",
        "rekor_transparency_log",
        "tailscale_wireguard_mesh",
    ):
        assert by_layer[classical_layer]["pq_protected"] is False, classical_layer

    signed = cinv.sign_crypto_inventory(
        inv,
        classical_priv=keyset / "ed1.priv",
        classical_key_id="inv-ed",
        pq_priv=keyset / "mldsa1.priv",
        pq_key_id="inv-mldsa",
    )
    assert cinv.verify_crypto_inventory(signed, classical_pub=keyset / "ed1.pub", pq_pub=keyset / "mldsa1.pub")["ok"] is True

    tampered = copy.deepcopy(signed)
    tampered["inventory"]["layers"][0]["pq_protected"] = True
    assert cinv.verify_crypto_inventory(tampered, classical_pub=keyset / "ed1.pub", pq_pub=keyset / "mldsa1.pub")["ok"] is False
