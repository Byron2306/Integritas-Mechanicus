#!/usr/bin/env python3
"""Unified clean-room ARDA cryptographic and attestation validator.

Zero ARDA imports. Independently validates:
  1. TPM 2.0 TPMS_ATTEST binary quote parsing, PCR digest recomputation, and RSASSA-SHA256 signature
  2. TPM EK X.509 certificate chain (cryptography + openssl verify) and SPKI SHA-256 pin
  3. Quorum policy canonical SHA-256 pins and witness public key bindings
  4. Live green 3-of-4 admission round (Ed25519 + FIPS 205 SLH-DSA-SHA2-192s) and certificate digest
  5. Live anti-replay reject-veto round (signed reject votes -> contested outcome)
  6. RFC 8554 / NIST SP 800-208 HSS/LMS post-quantum KAT vectors (L=1 & L=2) + live CF public key
  7. Sigstore Rekor v2 transparency receipts (RFC 6962 Merkle proof, C2SP Ed25519 checkpoint,
     Fulcio X.509 chain & OIDC identity, ECDSA-P256 signature, commitment binding)

Usage:
  python3 verify_all.py --bundle fixtures/
  python3 verify_all.py --live
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from cleanroom_hss_lms import parse_hss_public_key, verify_hss_signature
from cleanroom_quorum import openssl_version_tuple, parse_utc, verify_policy, verify_quorum_round
from cleanroom_rekor import verify_boot_transparency_receipt
from cleanroom_tpm import verify_admission_request_quote, verify_ek_certificate_chain


def _load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def run_bundle(bundle_dir: Path, allow_skip_old_openssl: bool = False) -> Dict[str, Any]:
    """Validate an offline public-safe fixture bundle."""
    qdir = bundle_dir / "quorum"
    ekdir = bundle_dir / "ek"
    rdir = bundle_dir / "rekor"

    results: Dict[str, Any] = {
        "mode": "bundle",
        "bundle_dir": str(bundle_dir),
        "openssl_version": openssl_version_tuple(),
        "checks": {},
    }

    # 1. Policies
    pol_adm = _load_json(qdir / "policy-admission.json")
    pol_adm_sha = (qdir / "policy-admission.sha256").read_text(encoding="utf-8").strip()
    results["checks"]["policy_admission"] = verify_policy(pol_adm, expected_sha256=pol_adm_sha)

    pol_rt = _load_json(qdir / "policy-routine.json")
    pol_rt_sha = (qdir / "policy-routine.sha256").read_text(encoding="utf-8").strip()
    results["checks"]["policy_routine"] = verify_policy(pol_rt, expected_sha256=pol_rt_sha)

    # 2. TPM 2.0 Quote
    ak_meta = _load_json(qdir / "quorum-ak.meta.json")
    req_green = _load_json(qdir / "green-round-request.json")
    results["checks"]["tpm_quote"] = verify_admission_request_quote(
        req_green, pinned_ak_pem_sha256=ak_meta["ak_pem_sha256"]
    )

    # 3. TPM EK X.509 Chain
    results["checks"]["tpm_ek_chain"] = verify_ek_certificate_chain(
        leaf_cert_bytes=(ekdir / "ek-leaf.der").read_bytes(),
        intermediate_certs_bytes=[
            (ekdir / "ek-device-ica.crt").read_bytes(),
            (ekdir / "ek-factory-ca.crt").read_bytes(),
            (ekdir / "ek-policy-ca.crt").read_bytes(),
        ],
        root_cert_bytes=(ekdir / "ek-root-ca.crt").read_bytes(),
        expected_spki_sha256=req_green["host"]["ek_pub_sha256"],
        check_time=True,
    )

    # 4. Live Green 3-of-4 Admission Round
    votes_green = _load_json(qdir / "green-round-votes.json")["votes"]
    cert_green = _load_json(qdir / "green-round-certificate.json")
    green_res = verify_quorum_round(
        req_green,
        votes_green,
        pol_adm,
        certificate=cert_green,
        now_utc=parse_utc(cert_green["graded_at"]),
        allow_skip_old_openssl=allow_skip_old_openssl,
    )
    if green_res["outcome"] != "green":
        raise AssertionError(f"expected green outcome, got {green_res['outcome']}")
    results["checks"]["quorum_green_round"] = green_res

    # 5. Live Anti-Replay Reject-Veto Round
    req_rej = _load_json(qdir / "replay-veto-request.json")
    votes_rej = _load_json(qdir / "replay-veto-votes.json")["votes"]
    cert_rej = _load_json(qdir / "replay-veto-certificate.json")
    rej_res = verify_quorum_round(
        req_rej,
        votes_rej,
        pol_adm,
        certificate=cert_rej,
        now_utc=parse_utc(cert_rej["graded_at"]),
        allow_skip_old_openssl=allow_skip_old_openssl,
    )
    if rej_res["outcome"] != "contested":
        raise AssertionError(f"expected contested outcome, got {rej_res['outcome']}")
    results["checks"]["quorum_replay_veto_round"] = rej_res

    # 6. RFC 8554 HSS/LMS KATs + Live Cloudflare Public Key
    cf_witness = [w for w in pol_adm["witnesses"] if "cloudflare" in w["witness_id"]][0]
    cf_pk_info = parse_hss_public_key(base64.b64decode(cf_witness["public_key_b64"]))
    kats_doc = _load_json(bundle_dir / "hss_lms_kats.json")
    kat_results = []
    for vec in kats_doc["vectors"]:
        vr = verify_hss_signature(
            bytes.fromhex(vec["public_key_hex"]),
            vec["message_ascii"].encode("ascii"),
            bytes.fromhex(vec["signature_hex"]),
        )
        vr["name"] = vec["name"]
        kat_results.append(vr)
    results["checks"]["hss_lms"] = {
        "ok": True,
        "cloudflare_live_pubkey": cf_pk_info,
        "kats_verified": len(kat_results),
        "kats": kat_results,
    }

    # 7. Sigstore Rekor v2 Transparency Receipts
    trust = _load_json(rdir / "sigstore-trust.json")
    rpol = _load_json(rdir / "rekor-policy.json")
    rekor_results = []
    for p in sorted(rdir.glob("boot-*.json")):
        rec = _load_json(p)
        rekor_results.append(verify_boot_transparency_receipt(rec, trust, rekor_policy=rpol))
    if not rekor_results:
        raise AssertionError("no Rekor receipts found in bundle")
    results["checks"]["rekor_transparency"] = {
        "ok": True,
        "receipts_verified": len(rekor_results),
        "receipts": rekor_results,
    }

    results["ok"] = True
    return results


def run_live(
    green_round_dir: Path,
    replay_veto_dir: Path,
    kats_path: Path,
    allow_skip_old_openssl: bool = False,
) -> Dict[str, Any]:
    """Validate live readable ARDA artifacts directly on Lenovo (read-only, zero sudo)."""
    results: Dict[str, Any] = {
        "mode": "live",
        "openssl_version": openssl_version_tuple(),
        "checks": {},
        "root_only_not_read": [],
    }

    # Record root-only artifacts without attempting sudo
    for ro_path in [
        "/var/lib/arda/deployment-staging/gen17-foedus-r1/gen17-deployment.signed.json",
        "/etc/arda/gen16-admission/enrollment.json",
    ]:
        if not os.access(ro_path, os.R_OK):
            results["root_only_not_read"].append(ro_path)

    # 1. Live Quorum Policies
    pol_adm = _load_json(Path("/etc/arda/quorum/policy-admission.json"))
    pol_adm_sha = Path("/etc/arda/quorum/policy-admission.sha256").read_text(encoding="utf-8").strip()
    results["checks"]["policy_admission"] = verify_policy(pol_adm, expected_sha256=pol_adm_sha)

    pol_rt = _load_json(Path("/etc/arda/quorum/policy-routine.json"))
    pol_rt_sha = Path("/etc/arda/quorum/policy-routine.sha256").read_text(encoding="utf-8").strip()
    results["checks"]["policy_routine"] = verify_policy(pol_rt, expected_sha256=pol_rt_sha)

    # 2. Live TPM Quote
    ak_meta = _load_json(Path("/etc/arda/quorum/quorum-ak.meta.json"))
    req_green = _load_json(green_round_dir / "admission-request.json")
    results["checks"]["tpm_quote"] = verify_admission_request_quote(
        req_green, pinned_ak_pem_sha256=ak_meta["ak_pem_sha256"]
    )

    # 3. Live TPM EK X.509 Chain
    results["checks"]["tpm_ek_chain"] = verify_ek_certificate_chain(
        leaf_cert_bytes=Path("/var/lib/arda/attestation/latest/03_ek_cert_0x01c00002.bin").read_bytes(),
        intermediate_certs_bytes=[
            Path("/var/lib/arda/attestation/latest/03_pluton_device_ekica.pem").read_bytes(),
            Path("/etc/arda/trust/microsoft-pluton/pluton-factory-device.pem").read_bytes(),
            Path("/etc/arda/trust/microsoft-pluton/microsoft-pluton-policy-ca-a.pem").read_bytes(),
        ],
        root_cert_bytes=Path("/etc/arda/trust/microsoft-pluton/microsoft-pluton-root-ca-2021.pem").read_bytes(),
        expected_spki_sha256=req_green["host"]["ek_pub_sha256"],
        check_time=True,
    )

    # 4. Live Green 3-of-4 Round
    votes_green = _load_json(green_round_dir / "admission-votes.json")["votes"]
    cert_green = _load_json(green_round_dir / "admission-certificate.json")
    green_res = verify_quorum_round(
        req_green,
        votes_green,
        pol_adm,
        certificate=cert_green,
        now_utc=parse_utc(cert_green["graded_at"]),
        allow_skip_old_openssl=allow_skip_old_openssl,
    )
    if green_res["outcome"] != "green":
        raise AssertionError(f"expected green outcome, got {green_res['outcome']}")
    results["checks"]["quorum_green_round"] = green_res

    # 5. Live Anti-Replay Reject-Veto Round
    req_rej = _load_json(replay_veto_dir / "admission-request.json")
    votes_rej = _load_json(replay_veto_dir / "admission-votes.json")["votes"]
    cert_rej = _load_json(replay_veto_dir / "admission-certificate.json")
    rej_res = verify_quorum_round(
        req_rej,
        votes_rej,
        pol_adm,
        certificate=cert_rej,
        now_utc=parse_utc(cert_rej["graded_at"]),
        allow_skip_old_openssl=allow_skip_old_openssl,
    )
    if rej_res["outcome"] != "contested":
        raise AssertionError(f"expected contested outcome, got {rej_res['outcome']}")
    results["checks"]["quorum_replay_veto_round"] = rej_res

    # 6. RFC 8554 HSS/LMS KATs + Live Cloudflare Public Key
    cf_witness = [w for w in pol_adm["witnesses"] if "cloudflare" in w["witness_id"]][0]
    cf_pk_info = parse_hss_public_key(base64.b64decode(cf_witness["public_key_b64"]))
    kats_doc = _load_json(kats_path)
    kat_results = []
    for vec in kats_doc["vectors"]:
        vr = verify_hss_signature(
            bytes.fromhex(vec["public_key_hex"]),
            vec["message_ascii"].encode("ascii"),
            bytes.fromhex(vec["signature_hex"]),
        )
        vr["name"] = vec["name"]
        kat_results.append(vr)
    results["checks"]["hss_lms"] = {
        "ok": True,
        "cloudflare_live_pubkey": cf_pk_info,
        "kats_verified": len(kat_results),
        "kats": kat_results,
    }

    # 7. All Live Rekor v2 Boot Transparency Receipts
    trust = _load_json(Path("/etc/arda/gen16-admission/sigstore-trust.json"))
    rpol = _load_json(Path("/etc/arda/gen16-admission/rekor-policy.json"))
    rekor_results = []
    for p in sorted(Path("/var/lib/arda/transparency").glob("boot-*.json")):
        rec = _load_json(p)
        rekor_results.append(verify_boot_transparency_receipt(rec, trust, rekor_policy=rpol))
    results["checks"]["rekor_transparency"] = {
        "ok": True,
        "receipts_verified": len(rekor_results),
        "receipts": rekor_results,
    }

    results["ok"] = True
    return results


def _print_summary(res: Dict[str, Any]) -> None:
    c = res["checks"]
    print(f"=== ARDA Clean-Room Cryptographic & Attestation Validation ({res['mode']}) ===")
    print(f"OpenSSL: {res['openssl_version']}")
    print(f"  [PASS] Policy Admission : {c['policy_admission']['policy_id']} ({c['policy_admission']['policy_sha256'][:16]}...)")
    print(f"  [PASS] Policy Routine   : {c['policy_routine']['policy_id']} ({c['policy_routine']['policy_sha256'][:16]}...)")
    tq = c["tpm_quote"]
    print(f"  [PASS] TPM 2.0 Quote    : magic={tq['magic']} type={tq['attest_type']} sig={tq['sig_alg']} pcrs={len(tq['selected_pcrs'])} ak={tq['ak_pem_sha256'][:16]}...")
    ek = c["tpm_ek_chain"]
    print(f"  [PASS] TPM EK X.509     : chain={ek['chain_length']} certs openssl_verify={ek['openssl_verify_ok']} spki={ek['ek_spki_sha256'][:16]}...")
    gr = c["quorum_green_round"]
    print(f"  [PASS] Quorum Green     : round={gr['round_id']} outcome={gr['outcome']} approvals={len(gr['approvals'])} votes={[v['sig_scheme']+':'+v['sig_status'] for v in gr['votes']]}")
    rv = c["quorum_replay_veto_round"]
    print(f"  [PASS] Quorum Veto      : round={rv['round_id']} outcome={rv['outcome']} rejects={len(rv['rejects'])} votes={[v['decision']+':'+v['sig_status'] for v in rv['votes']]}")
    hs = c["hss_lms"]
    cf = hs["cloudflare_live_pubkey"]
    print(f"  [PASS] RFC 8554 HSS/LMS : {hs['kats_verified']} KATs verified + live CF pubkey L={cf['levels']} {cf['lms_name']}/{cf['lmots_name']} ({cf['key_id_sha256'][:16]}...)")
    rk = c["rekor_transparency"]
    print(f"  [PASS] Rekor v2 Proofs  : {rk['receipts_verified']} receipts verified (indices={[r['log_index'] for r in rk['receipts']]})")
    if res.get("root_only_not_read"):
        print(f"  [INFO] Root-only (unread without sudo): {res['root_only_not_read']}")
    print("CLEANROOM_VALIDATION_PASS")


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="ARDA clean-room cryptographic & attestation validator")
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--bundle", type=Path, help="Path to public-safe fixture bundle directory")
    mode.add_argument("--live", action="store_true", help="Validate live readable Lenovo ARDA artifacts (no sudo)")
    ap.add_argument(
        "--green-round-dir",
        type=Path,
        default=Path("/home/byron/gen17-admission-quorum-20261220T093947"),
        help="Live green 3-of-4 admission round directory (for --live)",
    )
    ap.add_argument(
        "--replay-veto-dir",
        type=Path,
        default=Path("/home/byron/gen17-admission-quorum-20261220T093558"),
        help="Live anti-replay reject-veto round directory (for --live)",
    )
    ap.add_argument(
        "--allow-skip-old-openssl",
        action="store_true",
        help="Allow skipping FIPS 205 SLH-DSA-SHA2-192s CLI verify when OpenSSL < 3.5.0 (e.g. Ubuntu 24.04 CI)",
    )
    ap.add_argument("--json", action="store_true", help="Emit machine-readable JSON report")
    args = ap.parse_args(argv)

    if args.bundle is not None:
        res = run_bundle(args.bundle, allow_skip_old_openssl=args.allow_skip_old_openssl)
    else:
        res = run_live(
            args.green_round_dir,
            args.replay_veto_dir,
            HERE / "fixtures" / "hss_lms_kats.json",
            allow_skip_old_openssl=args.allow_skip_old_openssl,
        )

    if args.json:
        print(json.dumps(res, indent=2, sort_keys=True))
    else:
        _print_summary(res)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
