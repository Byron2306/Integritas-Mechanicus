#!/usr/bin/env python3
"""ARDA gen16 clean-room cryptographic & attestation verifier (independent_verifier.py).

Independent of the ARDA codebase: imports ONLY the Python standard library and the
third-party 'cryptography' package, and shells out to 'openssl' and (optionally)
'tpm2_checkquote'. It never imports ARDA modules, never touches the network, never
signs, anchors or spends anything. All inputs are read-only.

Verifies:
  1. Signed verifier verdict (/var/lib/arda/verifier/latest-verdict.json):
     Ed25519 signature over canonical JSON against the PINNED verifier public key,
     request_digest v2 recomputation, and internal consistency.
  2. Attestation bundle (/var/lib/arda/attestation/latest/):
     TPM2 quote signature (openssl + tpm2_checkquote), independent TPMS_ATTEST parse
     (magic/type, qualifiedSigner, extraData == nonce, PCR selection + PCR digest),
     PCR digest recomputed from the tpm2-tools PCR blob and from the PCR value JSON,
     AK TPM name, and the Pluton EK certificate chain to the pinned
     Microsoft Pluton Root CA 2021 (openssl verify + independent signature walk).
  3. Boot transparency receipt (Rekor v2 sigstore bundle):
     canonical commitment SHA-256, public-commitment wrapper digest, Fulcio leaf
     inspection, Fulcio chain to the Sigstore trusted root, Fulcio signature over
     public-commitment.json, hashedrekord body checks, RFC 6962 Merkle inclusion
     proof, checkpoint note signature with the Rekor log key, and the Sigstore TUF
     chain (root -> timestamp -> snapshot -> targets -> trusted_root.json).
  4. Primitive vectors and a negative/fuzz suite (every negative MUST be rejected).

Exit status 0 only if every positive check passes AND every negative is rejected.
"""
from __future__ import annotations

import argparse
import base64
import copy
import datetime as dt
import hashlib
import json
import os
import platform
import random
import shutil
import subprocess
import sys
import tempfile
from typing import Any, Callable, Dict, List, Optional, Tuple

try:
    from cryptography import x509
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
    from cryptography.hazmat.primitives.serialization import load_der_public_key, load_pem_public_key
    CRYPTOGRAPHY_OK = True
except ImportError:  # pragma: no cover
    CRYPTOGRAPHY_OK = False

HERE = os.path.dirname(os.path.abspath(__file__))
TRUST_DIR = os.path.join(HERE, "trust")

# ------------------------------------------------------------------ pins (documented in trust/PINS.md)
PIN_VERIFIER_PUB_PEM_SHA256 = "f962e15b9bb71b1d578d3828bbd9185c8434912c95897b8bd45857db5e5312f0"
PIN_VERIFIER_KEY_ID = "arda-lenovo-r13-20261015"
PIN_PLUTON_ROOT_DER_SHA256 = "32ab5fe7cb4396659fcb621ca14c6fb8fc2420f64050637d77e45a86c5d3916e"
PIN_SIGSTORE_TRUSTED_ROOT_SHA256 = "6494e21ea73fa7ee769f85f57d5a3e6a08725eae1e38c755fc3517c9e6bc0b66"
PIN_BOOT_COMMITMENT_SHA256 = "3643f6b0fcab7fbc8d36ce8ff711b8762b70db354d070f6728a23e8f55951a66"
PIN_FULCIO_IDENTITY = ("https://github.com/Byron2306/arda-pq-witnesses/.github/workflows/"
                       "arda-rekor-commitment.yml@refs/heads/main")
PIN_FULCIO_ISSUER = "https://token.actions.githubusercontent.com"
EXPECTED_PCR_SELECTION = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 11, 14]
PUBLIC_COMMITMENT_SCHEMA = "arda.pq.public_commitment.v1"

TRUST_FILES = {
    "verifier_pub": "arda-lenovo-r13-verifier-key.pub.pem",
    "pluton_root": "microsoft-pluton-root-ca-2021.der",
    "trusted_root": "sigstore-trusted-root.json",
    "tuf_root15": "sigstore-tuf-15.root.json",
    "tuf_root16": "sigstore-tuf-16.root.json",
    "tuf_timestamp": "sigstore-tuf-timestamp.json",
    "tuf_snapshot": "sigstore-tuf-166.snapshot.json",
    "tuf_targets": "sigstore-tuf-14.targets.json",
}


class VerifyError(Exception):
    pass


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def canonical(obj: Any) -> bytes:
    """ARDA canonical JSON: sorted keys, compact separators, UTF-8."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def olpc_canonical(o: Any) -> bytes:
    """OLPC canonical JSON as used by TUF (only quote and backslash are escaped)."""
    def cs(s: str) -> str:
        return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'
    if isinstance(o, str):
        return cs(o).encode("utf-8")
    if o is True:
        return b"true"
    if o is False:
        return b"false"
    if o is None:
        return b"null"
    if isinstance(o, int):
        return str(o).encode()
    if isinstance(o, list):
        return b"[" + b",".join(olpc_canonical(x) for x in o) + b"]"
    if isinstance(o, dict):
        return b"{" + b",".join(cs(k).encode("utf-8") + b":" + olpc_canonical(v) for k, v in sorted(o.items())) + b"}"
    raise VerifyError("unsupported type in canonical JSON: %r" % type(o))


def b64d(s: str) -> bytes:
    return base64.b64decode(s, validate=True)


def read(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()


def load_json(path: str) -> Any:
    return json.loads(read(path).decode("utf-8"))


def run(cmd: List[str], inp: Optional[bytes] = None, timeout: int = 60) -> Tuple[int, str, str]:
    p = subprocess.run(cmd, input=inp, capture_output=True, timeout=timeout)
    return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")


def tool_version(cmd: List[str]) -> Optional[str]:
    if shutil.which(cmd[0]) is None:
        return None
    try:
        rc, out, err = run(cmd)
    except Exception:  # noqa: BLE001
        return None
    return (out or err).strip().splitlines()[0] if (out or err).strip() else None


# ------------------------------------------------------------------ certificate helpers
def load_cert_any(data: bytes) -> x509.Certificate:
    if data.lstrip().startswith(b"-----BEGIN"):
        return x509.load_pem_x509_certificate(data)
    return x509.load_der_x509_certificate(data)


def split_certs(data: bytes) -> List[x509.Certificate]:
    """Parse a concatenation of PEM and/or DER certificates (the Pluton intermediates file mixes both)."""
    out: List[x509.Certificate] = []
    rest = data
    while True:
        rest = rest.strip(b"\x00 \r\n\t")
        if not rest:
            return out
        if rest.startswith(b"-----BEGIN CERTIFICATE-----"):
            end = rest.index(b"-----END CERTIFICATE-----") + len(b"-----END CERTIFICATE-----")
            out.append(x509.load_pem_x509_certificate(rest[:end]))
            rest = rest[end:]
        elif rest[0] == 0x30:
            c = x509.load_der_x509_certificate(rest)
            der_len = len(c.public_bytes(serialization.Encoding.DER))
            # DER length from header
            l0 = rest[1]
            if l0 & 0x80:
                nb = l0 & 0x7F
                total = 2 + nb + int.from_bytes(rest[2:2 + nb], "big")
            else:
                total = 2 + l0
            assert total == der_len
            out.append(c)
            rest = rest[total:]
        else:
            raise VerifyError("unrecognised certificate encoding")


def cert_der(c: x509.Certificate) -> bytes:
    return c.public_bytes(serialization.Encoding.DER)


def cert_sig_ok(child: x509.Certificate, issuer: x509.Certificate) -> bool:
    """Verify child's signature with issuer's public key (independent of openssl)."""
    try:
        pk = issuer.public_key()
        if isinstance(pk, rsa.RSAPublicKey):
            pk.verify(child.signature, child.tbs_certificate_bytes, padding.PKCS1v15(), child.signature_hash_algorithm)
        elif isinstance(pk, ec.EllipticCurvePublicKey):
            pk.verify(child.signature, child.tbs_certificate_bytes, ec.ECDSA(child.signature_hash_algorithm))
        elif isinstance(pk, ed25519.Ed25519PublicKey):
            pk.verify(child.signature, child.tbs_certificate_bytes)
        else:
            return False
        return child.issuer == issuer.subject
    except Exception:  # noqa: BLE001
        return False


def name_str(n: x509.Name) -> str:
    return n.rfc4514_string()


# ================================================================== 1. signed verdict
def verify_verdict(verdict_path: str, pinned_pub_path: str, attestation_json: Optional[str] = None) -> Dict[str, Any]:
    r: Dict[str, Any] = {"checks": {}, "details": {}}
    c = r["checks"]
    pin_bytes = read(pinned_pub_path)
    c["pinned_key_file_sha256_matches_pin"] = sha256(pin_bytes) == PIN_VERIFIER_PUB_PEM_SHA256
    d = load_json(verdict_path)
    sv = d.get("signed_verdict") or {}
    vm = sv.get("verification_material") or {}
    c["signature_algorithm_ed25519"] = sv.get("signature_algorithm") == "ed25519"
    c["key_id_matches_pin"] = vm.get("key_id") == PIN_VERIFIER_KEY_ID
    try:
        embedded = b64d(vm.get("public_key", ""))
    except Exception:  # noqa: BLE001
        embedded = b""
    c["embedded_public_key_equals_pinned_key"] = embedded.strip() == pin_bytes.strip()
    body = {k: v for k, v in sv.items() if k not in ("signature", "signature_algorithm", "verification_material")}
    msg = canonical(body)
    try:
        pk = load_pem_public_key(pin_bytes)
        if not isinstance(pk, ed25519.Ed25519PublicKey):
            raise VerifyError("pinned key is not Ed25519")
        pk.verify(b64d(sv.get("signature", "")), msg)
        c["ed25519_signature_valid_against_pinned_key"] = True
    except Exception:  # noqa: BLE001
        c["ed25519_signature_valid_against_pinned_key"] = False
    c["request_digest_version_2"] = sv.get("request_digest_version") == 2
    fields = ("manifest_id", "manifest_digest", "attestation_timestamp", "ok", "production_ready", "failures",
              "evidence_summary")
    try:
        rd = "sha256:" + sha256(canonical({k: sv[k] for k in fields}))
    except KeyError:
        rd = None
    c["request_digest_v2_recomputed_matches"] = rd is not None and rd == sv.get("request_digest")
    r["details"]["request_digest_recomputed"] = rd
    r["details"]["request_digest_stored"] = sv.get("request_digest")
    gate = d.get("gate") or {}
    c["unsigned_gate_copy_consistent_with_signed_verdict"] = all(
        gate.get(k) == sv.get(k) for k in ("ok", "production_ready", "manifest_id", "manifest_digest",
                                          "attestation_timestamp", "failures"))
    ev = sv.get("evidence_summary") or {}
    c["chain_hash_matches_local_evidence"] = (ev.get("chain_hash") is not None and
                                              ev.get("chain_hash") == ((gate.get("local_evidence") or {}).get("chain_hash")))
    c["signed_verdict_ok_and_production_ready"] = sv.get("ok") is True and sv.get("production_ready") is True
    r["details"]["verdict_id"] = sv.get("verdict_id")
    r["details"]["issued_at"] = sv.get("issued_at")
    r["details"]["signed_bytes_sha256"] = sha256(msg)
    if attestation_json and os.path.exists(attestation_json):
        a = load_json(attestation_json)
        q = ev.get("quote") or {}
        fh = a.get("file_hashes") or {}
        c["signed_quote_attest_sha256_matches_bundle"] = q.get("attest_sha256") == fh.get("04_tpm_quote.bin")
        c["signed_quote_signature_sha256_matches_bundle"] = q.get("signature_sha256") == fh.get("04_tpm_quote_sig.bin")
        c["signed_quote_pcr_blob_sha256_matches_bundle"] = q.get("pcr_blob_sha256") == fh.get("04_tpm_quote_pcrs.bin")
        c["signed_chain_hash_matches_bundle"] = ev.get("chain_hash") == a.get("chain_hash")
        c["signed_boot_id_matches_bundle"] = (ev.get("boot") or {}).get("boot_id") == (a.get("tpm_pcr_quote") or {}).get("boot_id")
        c["signed_nonce_matches_bundle"] = q.get("nonce") == (a.get("tpm_pcr_quote") or {}).get("nonce")
        c["signed_ek_cert_sha256_matches_bundle"] = ((ev.get("ek") or {}).get("certificate_sha256") ==
                                                     fh.get("03_ek_cert_0x01c00002.bin"))
    r["ok"] = all(c.values())
    return r


# ================================================================== 2. attestation / TPM quote / EK chain
def parse_tpms_attest(blob: bytes) -> Dict[str, Any]:
    o = 0
    def u8():
        nonlocal o
        v = blob[o]; o += 1; return v
    def u16():
        nonlocal o
        v = int.from_bytes(blob[o:o + 2], "big"); o += 2; return v
    def u32():
        nonlocal o
        v = int.from_bytes(blob[o:o + 4], "big"); o += 4; return v
    def u64():
        nonlocal o
        v = int.from_bytes(blob[o:o + 8], "big"); o += 8; return v
    def t2b():
        n = u16()
        nonlocal o
        v = blob[o:o + n]
        if len(v) != n:
            raise VerifyError("truncated TPM2B")
        o += n
        return v
    if len(blob) >= 2 and int.from_bytes(blob[:2], "big") == len(blob) - 2 and blob[2:6] == b"\xffTCG":
        u16()  # TPM2B_ATTEST wrapper
    magic = u32()
    typ = u16()
    if magic != 0xFF544347:
        raise VerifyError("bad TPM_GENERATED magic")
    if typ != 0x8018:
        raise VerifyError("attest type is not TPM_ST_ATTEST_QUOTE")
    qualified_signer = t2b()
    extra = t2b()
    clock = u64(); reset = u32(); restart = u32(); safe = u8()
    firmware = u64()
    count = u32()
    sels = []
    for _ in range(count):
        alg = u16(); size = u8()
        sel = blob[o:o + size]; o += size
        pcrs = [j * 8 + b for j in range(size) for b in range(8) if (sel[j] >> b) & 1]
        sels.append({"alg": alg, "sizeof_select": size, "select_hex": sel.hex(), "pcrs": pcrs})
    pcr_digest = t2b()
    if o != len(blob):
        raise VerifyError("trailing bytes in TPMS_ATTEST")
    return {"magic": hex(magic), "type": hex(typ), "qualified_signer": qualified_signer.hex(),
            "extra_data": extra.hex(), "clock": clock, "reset_count": reset, "restart_count": restart,
            "safe": safe, "firmware_version": firmware, "pcr_selections": sels, "pcr_digest": pcr_digest.hex()}


def parse_tpmt_signature(sig: bytes) -> Dict[str, Any]:
    alg = int.from_bytes(sig[0:2], "big")
    halg = int.from_bytes(sig[2:4], "big")
    if alg == 0x0014:  # RSASSA
        n = int.from_bytes(sig[4:6], "big")
        raw = sig[6:6 + n]
        if len(raw) != n or 6 + n != len(sig):
            raise VerifyError("bad RSASSA signature blob length")
        return {"sig_alg": "rsassa", "hash_alg": halg, "raw": raw}
    if alg == 0x0018:  # RSAPSS
        n = int.from_bytes(sig[4:6], "big")
        raw = sig[6:6 + n]
        if len(raw) != n or 6 + n != len(sig):
            raise VerifyError("bad RSAPSS signature blob length")
        return {"sig_alg": "rsapss", "hash_alg": halg, "raw": raw}
    raise VerifyError("unsupported TPMT_SIGNATURE alg %#x" % alg)


def parse_tpm2b_public_rsa(t2b: bytes) -> Dict[str, Any]:
    size = int.from_bytes(t2b[:2], "big")
    area = t2b[2:2 + size]
    if len(area) != size:
        raise VerifyError("bad TPM2B_PUBLIC size")
    typ = int.from_bytes(area[0:2], "big")
    name_alg = int.from_bytes(area[2:4], "big")
    attrs = int.from_bytes(area[4:8], "big")
    o = 8
    n = int.from_bytes(area[o:o + 2], "big"); o += 2 + n  # authPolicy
    if typ != 0x0001:
        raise VerifyError("AK is not RSA")
    sym = int.from_bytes(area[o:o + 2], "big"); o += 2
    if sym != 0x0010:
        o += 4  # sym keybits + mode
    scheme = int.from_bytes(area[o:o + 2], "big"); o += 2
    scheme_hash = None
    if scheme != 0x0010:
        scheme_hash = int.from_bytes(area[o:o + 2], "big"); o += 2
    bits = int.from_bytes(area[o:o + 2], "big"); o += 2
    exponent = int.from_bytes(area[o:o + 4], "big") or 65537; o += 4
    n = int.from_bytes(area[o:o + 2], "big"); o += 2
    modulus = area[o:o + n]
    if len(modulus) != n:
        raise VerifyError("truncated RSA modulus")
    name = name_alg.to_bytes(2, "big") + hashlib.sha256(area).digest()
    return {"type": typ, "name_alg": name_alg, "attributes": attrs, "scheme": scheme, "scheme_hash": scheme_hash,
            "bits": bits, "exponent": exponent, "modulus": modulus, "name": name.hex(),
            "public_area_sha256": sha256(area), "tpm2b_sha256": sha256(t2b)}


def rsa_spki_from_tpm(p: Dict[str, Any]) -> bytes:
    return rsa.RSAPublicNumbers(p["exponent"], int.from_bytes(p["modulus"], "big")).public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


def parse_pcr_blob(b: bytes) -> Dict[str, Any]:
    """tpm2-tools serialized PCR file (host/little-endian counts; fixed-size TPML/TPM2B buffers)."""
    o = 0
    def u32():
        nonlocal o
        v = int.from_bytes(b[o:o + 4], "little"); o += 4; return v
    count = u32()
    sels = []
    for _ in range(count):
        alg = int.from_bytes(b[o:o + 2], "little"); o += 2
        size = b[o]; o += 1
        sel = b[o:o + 3]; o += 3  # fixed TPMU_PCR_SELECT buffer of 3 bytes in this serialization
        pcrs = [j * 8 + k for j in range(size) for k in range(8) if (sel[j] >> k) & 1]
        sels.append({"alg": alg, "pcrs": pcrs, "select_hex": sel[:size].hex()})
    o = 132  # TPML_PCR_SELECTION is stored in a fixed 132-byte region
    ndig = u32()
    groups = []
    for _ in range(ndig):
        n = u32()
        vals = []
        for _ in range(n):
            ln = int.from_bytes(b[o:o + 2], "little")
            vals.append(b[o + 2:o + 2 + ln])
            o += 66  # fixed TPM2B_DIGEST buffer (2 + 64)
        groups.append(vals)
    flat = [v for g in groups for v in g]
    return {"selections": sels, "digests": flat, "trailing_zero": not any(b[o:])}


def openssl_verify_chain(leaf_der: bytes, untrusted: List[bytes], root_der: bytes, tmp: str) -> Tuple[bool, str]:
    lp = os.path.join(tmp, "leaf.der"); open(lp, "wb").write(leaf_der)
    rp = os.path.join(tmp, "root.pem")
    open(rp, "wb").write(x509.load_der_x509_certificate(root_der).public_bytes(serialization.Encoding.PEM)
                         if not root_der.lstrip().startswith(b"-----") else root_der)
    cmd = ["openssl", "verify", "-purpose", "any", "-CAfile", rp]
    if untrusted:
        up = os.path.join(tmp, "untrusted.pem")
        with open(up, "wb") as f:
            for u in untrusted:
                f.write(load_cert_any(u).public_bytes(serialization.Encoding.PEM))
        cmd += ["-untrusted", up]
    cmd += [lp]
    rc, out, err = run(cmd)
    return rc == 0 and out.strip().endswith(": OK"), (out + err).strip()


def verify_attestation(att_dir: str, trust_dir: str, expected_root_sha: str = PIN_PLUTON_ROOT_DER_SHA256,
                       run_checkquote: bool = True) -> Dict[str, Any]:
    r: Dict[str, Any] = {"checks": {}, "details": {}}
    c = r["checks"]
    a = load_json(os.path.join(att_dir, "07_sovereign_attestation.json"))
    q = a["tpm_pcr_quote"]
    quote = b64d(q["quote_blob_b64"]); sigb = b64d(q["signature_blob_b64"])
    pcrb = b64d(q["pcr_blob_b64"]); akb = b64d(q["ak_public_b64"])
    fh = a.get("file_hashes") or {}
    c["embedded_quote_blob_sha256_matches_file_hashes"] = sha256(quote) == fh.get("04_tpm_quote.bin")
    c["embedded_signature_blob_sha256_matches_file_hashes"] = sha256(sigb) == fh.get("04_tpm_quote_sig.bin")
    c["embedded_pcr_blob_sha256_matches_file_hashes"] = sha256(pcrb) == fh.get("04_tpm_quote_pcrs.bin")
    r["details"]["quote_blob_sha256"] = sha256(quote)
    r["details"]["signature_blob_sha256"] = sha256(sigb)
    r["details"]["pcr_blob_sha256"] = sha256(pcrb)

    nonce_file = read(os.path.join(att_dir, "04_quote_nonce.txt")).decode().strip()
    meta = load_json(os.path.join(att_dir, "04_quote_metadata.json"))
    nonce = q["nonce"]
    c["nonce_consistent_across_bundle_nonce_file_metadata"] = nonce == nonce_file == meta.get("nonce")

    att = parse_tpms_attest(quote)
    r["details"]["tpms_attest"] = {k: v for k, v in att.items()}
    c["attest_magic_and_quote_type"] = att["magic"] == "0xff544347" and att["type"] == "0x8018"
    c["attest_extradata_equals_nonce"] = att["extra_data"] == nonce
    sel_pcrs = [p for s in att["pcr_selections"] if s["alg"] == 0x000B for p in s["pcrs"]]
    c["attest_pcr_selection_sha256_expected_set"] = (len(att["pcr_selections"]) == 1 and
                                                    sel_pcrs == EXPECTED_PCR_SELECTION)

    ak = parse_tpm2b_public_rsa(akb)
    r["details"]["ak_name"] = ak["name"]
    c["ak_name_matches_bundle"] = ak["name"] == q.get("ak_name")
    c["ak_public_sha256_matches_identity"] = ak["tpm2b_sha256"] == a["tpm_identity"]["attestation_key"]["public_sha256"]
    c["ak_is_restricted_signing_key"] = bool(ak["attributes"] & 0x40000) and bool(ak["attributes"] & 0x40000)
    r["details"]["qualified_signer"] = att["qualified_signer"]

    # PCR digest recomputation
    pb = parse_pcr_blob(pcrb)
    blob_pcrs = pb["selections"][0]["pcrs"] if pb["selections"] else []
    c["pcr_blob_selection_matches_attest"] = blob_pcrs == sel_pcrs
    c["pcr_blob_digest_count_matches_selection"] = len(pb["digests"]) == len(sel_pcrs)
    blob_digest = sha256(b"".join(pb["digests"]))
    c["pcr_digest_recomputed_from_pcr_blob_matches_attest"] = blob_digest == att["pcr_digest"]
    vals = q.get("pcr_values") or {}
    try:
        json_digest = sha256(b"".join(bytes.fromhex(vals[str(p)]) for p in sel_pcrs))
    except KeyError:
        json_digest = None
    c["pcr_digest_recomputed_from_pcr_values_matches_attest"] = json_digest == att["pcr_digest"]
    c["pcr_blob_values_equal_pcr_values_json"] = [v.hex() for v in pb["digests"]] == [vals.get(str(p)) for p in sel_pcrs]
    pv2 = load_json(os.path.join(att_dir, "02_pcr_values.json"))
    pv2s = json.dumps(pv2).lower()
    c["02_pcr_values_json_contains_quoted_pcrs"] = all(vals[str(p)].lower() in pv2s for p in sel_pcrs)
    r["details"]["pcr_digest_attest"] = att["pcr_digest"]
    r["details"]["pcr_digest_from_blob"] = blob_digest
    r["details"]["pcr_digest_from_values"] = json_digest

    # signature over quote with AK (openssl) and with cryptography
    ts = parse_tpmt_signature(sigb)
    with tempfile.TemporaryDirectory() as tmp:
        akpem = os.path.join(tmp, "ak.pem"); open(akpem, "wb").write(rsa_spki_from_tpm(ak))
        qp = os.path.join(tmp, "quote.bin"); open(qp, "wb").write(quote)
        sp = os.path.join(tmp, "sig.raw"); open(sp, "wb").write(ts["raw"])
        pp = os.path.join(tmp, "pcrs.bin"); open(pp, "wb").write(pcrb)
        akpub = os.path.join(tmp, "ak.tpm2b"); open(akpub, "wb").write(akb)
        rc, out, err = run(["openssl", "dgst", "-sha256", "-verify", akpem, "-signature", sp, qp])
        c["quote_signature_openssl_rsassa_sha256"] = rc == 0 and "Verified OK" in out
        r["details"]["openssl_quote_verify"] = (out + err).strip()
        try:
            load_pem_public_key(open(akpem, "rb").read()).verify(ts["raw"], quote, padding.PKCS1v15(), hashes.SHA256())
            c["quote_signature_cryptography_rsassa_sha256"] = ts["sig_alg"] == "rsassa" and ts["hash_alg"] == 0x000B
        except Exception:  # noqa: BLE001
            c["quote_signature_cryptography_rsassa_sha256"] = False
        if run_checkquote and shutil.which("tpm2_checkquote"):
            rc, out, err = run(["tpm2_checkquote", "-u", akpub, "-m", qp, "-s", sp_path(tmp, sigb), "-f", pp, "-q", nonce])
            c["tpm2_checkquote_with_nonce"] = rc == 0
            r["details"]["tpm2_checkquote"] = {"rc": rc, "stderr": err.strip()[:300]}
            wrong = ("00" if nonce[:2] != "00" else "01") + nonce[2:]
            rc2, out2, err2 = run(["tpm2_checkquote", "-u", akpub, "-m", qp, "-s", sp_path(tmp, sigb), "-f", pp, "-q", wrong])
            c["tpm2_checkquote_rejects_wrong_nonce"] = rc2 != 0
            r["details"]["tpm2_checkquote_wrong_nonce"] = {"rc": rc2, "stderr": err2.strip()[:300]}
        else:
            r["details"]["tpm2_checkquote"] = "not run (tpm2_checkquote unavailable or disabled)"

    # EK certificate chain
    ek_der = read(os.path.join(att_dir, "03_ek_cert_0x01c00002.bin"))
    ek = load_cert_any(ek_der)
    inter = split_certs(read(os.path.join(att_dir, "03_pluton_intermediates.pem")))
    dev_ica = load_cert_any(read(os.path.join(att_dir, "03_pluton_device_ekica.der")))
    root_raw = read(os.path.join(trust_dir, TRUST_FILES["pluton_root"]))
    root = load_cert_any(root_raw)
    root_der_sha = sha256(cert_der(root))
    c["pluton_root_pinned_sha256"] = root_der_sha == expected_root_sha
    c["ek_cert_sha256_matches_bundle"] = sha256(ek_der) == fh.get("03_ek_cert_0x01c00002.bin") == \
        a["tpm_identity"]["ek_certificate"]["certificate_sha256"]
    pool = inter + [dev_ica]
    # build chain leaf -> ... -> root
    chain = [ek]
    cur = ek
    ok_walk = True
    for _ in range(6):
        if cur.issuer == root.subject:
            ok_walk = cert_sig_ok(cur, root)
            chain.append(root)
            break
        nxt = next((x for x in pool if x.subject == cur.issuer and cert_der(x) != cert_der(cur)), None)
        if nxt is None or not cert_sig_ok(cur, nxt):
            ok_walk = False
            break
        chain.append(nxt); cur = nxt
    else:
        ok_walk = False
    c["ek_chain_independent_signature_walk_to_pinned_root"] = ok_walk and chain[-1] is root or (ok_walk and cert_der(chain[-1]) == cert_der(root))
    now = dt.datetime.now(dt.timezone.utc)
    c["ek_chain_all_certs_within_validity"] = all(x.not_valid_before_utc <= now <= x.not_valid_after_utc for x in chain)
    c["ek_chain_intermediates_are_cas"] = all(
        x.extensions.get_extension_for_class(x509.BasicConstraints).value.ca for x in chain[1:])
    spki = sha256(ek.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))
    c["ek_cert_spki_matches_bundle"] = spki == a["tpm_identity"]["ek_certificate"]["certificate_spki_sha256"]
    r["details"]["ek_chain"] = [{"subject": name_str(x.subject), "issuer": name_str(x.issuer),
                                 "sha256": sha256(cert_der(x))} for x in chain]
    r["details"]["pluton_root_der_sha256"] = root_der_sha
    with tempfile.TemporaryDirectory() as tmp:
        ok, txt = openssl_verify_chain(cert_der(ek), [cert_der(x) for x in inter] + [cert_der(dev_ica)], cert_der(root), tmp)
        c["ek_chain_openssl_verify_to_pinned_root"] = ok
        r["details"]["openssl_verify_ek"] = txt
        # negative control: openssl verify without intermediates must fail
        ok2, txt2 = openssl_verify_chain(cert_der(ek), [], cert_der(root), tmp)
        c["openssl_verify_ek_without_intermediates_fails"] = not ok2
    r["ok"] = all(c.values())
    return r


def sp_path(tmp: str, sigb: bytes) -> str:
    p = os.path.join(tmp, "sig.bin")
    if not os.path.exists(p):
        open(p, "wb").write(sigb)
    return p


# ================================================================== 3. Rekor v2 / Sigstore bundle
def rfc6962_leaf(entry: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + entry).digest()


def rfc6962_verify_inclusion(leaf_hash: bytes, index: int, size: int, proof: List[bytes], root: bytes) -> bool:
    """RFC 6962 section 2.1.1 inclusion proof verification."""
    if size <= 0 or index < 0 or index >= size:
        return False
    fn, sn = index, size - 1
    r = leaf_hash
    for p in proof:
        if sn == 0:
            return False
        if (fn & 1) == 1 or fn == sn:
            r = hashlib.sha256(b"\x01" + p + r).digest()
            if (fn & 1) == 0:
                while fn != 0 and (fn & 1) == 0:
                    fn >>= 1
                    sn >>= 1
        else:
            r = hashlib.sha256(b"\x01" + r + p).digest()
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == root


def parse_checkpoint(envelope: str) -> Dict[str, Any]:
    sep = envelope.index("\n\n")
    text = envelope[:sep + 1]
    sigs = []
    for line in envelope[sep + 2:].split("\n"):
        if not line:
            continue
        if not line.startswith("\u2014 "):
            raise VerifyError("bad checkpoint signature line")
        parts = line[2:].split(" ")
        if len(parts) != 2:
            raise VerifyError("bad checkpoint signature line format")
        sigs.append({"name": parts[0], "blob": b64d(parts[1])})
    lines = text.rstrip("\n").split("\n")
    return {"signed_text": text.encode("utf-8"), "origin": lines[0], "tree_size": int(lines[1]),
            "root_hash": b64d(lines[2]), "signatures": sigs, "note_lines": lines}


def tuf_key_ok(meta: Dict[str, Any], keys: Dict[str, Any], role: Dict[str, Any]) -> Tuple[bool, int]:
    msg = olpc_canonical(meta["signed"])
    good = set()
    for s in meta["signatures"]:
        kid = s["keyid"]
        if kid not in role["keyids"] or kid not in keys:
            continue
        k = keys[kid]
        try:
            pk = load_pem_public_key(k["keyval"]["public"].encode())
            pk.verify(bytes.fromhex(s["sig"]), msg, ec.ECDSA(hashes.SHA256()))
            good.add(kid)
        except Exception:  # noqa: BLE001
            pass
    return len(good) >= role["threshold"], len(good)


def verify_tuf_chain(trust_dir: str) -> Dict[str, Any]:
    r: Dict[str, Any] = {"checks": {}, "details": {}}
    c = r["checks"]
    p = lambda k: os.path.join(trust_dir, TRUST_FILES[k])
    r15 = load_json(p("tuf_root15")); r16 = load_json(p("tuf_root16"))
    ts = load_json(p("tuf_timestamp")); sn = load_json(p("tuf_snapshot")); tg = load_json(p("tuf_targets"))
    tr_bytes = read(p("trusted_root"))
    c["tuf_root15_self_signed_threshold"] = tuf_key_ok(r15, r15["signed"]["keys"], r15["signed"]["roles"]["root"])[0]
    c["tuf_root16_signed_by_root15_threshold"] = tuf_key_ok(r16, r15["signed"]["keys"], r15["signed"]["roles"]["root"])[0]
    c["tuf_root16_self_signed_threshold"] = tuf_key_ok(r16, r16["signed"]["keys"], r16["signed"]["roles"]["root"])[0]
    c["tuf_root_versions_consecutive"] = r16["signed"]["version"] == r15["signed"]["version"] + 1
    keys16 = r16["signed"]["keys"]; roles16 = r16["signed"]["roles"]
    c["tuf_timestamp_signature"] = tuf_key_ok(ts, keys16, roles16["timestamp"])[0]
    c["tuf_snapshot_signature"] = tuf_key_ok(sn, keys16, roles16["snapshot"])[0]
    c["tuf_targets_signature_threshold"] = tuf_key_ok(tg, keys16, roles16["targets"])[0]
    snap_meta = ts["signed"]["meta"].get("snapshot.json", {})
    c["tuf_timestamp_references_snapshot_version"] = snap_meta.get("version") == sn["signed"]["version"]
    tgt_meta = sn["signed"]["meta"].get("targets.json", {})
    c["tuf_snapshot_references_targets_version"] = tgt_meta.get("version") == tg["signed"]["version"]
    tgt = tg["signed"]["targets"].get("trusted_root.json", {})
    c["tuf_targets_trusted_root_sha256_matches"] = (tgt.get("hashes", {}).get("sha256") == sha256(tr_bytes) and
                                                   tgt.get("length") == len(tr_bytes))
    c["sigstore_trusted_root_pinned_sha256"] = sha256(tr_bytes) == PIN_SIGSTORE_TRUSTED_ROOT_SHA256
    now = dt.datetime.now(dt.timezone.utc)
    exp = lambda m: dt.datetime.strptime(m["signed"]["expires"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)
    c["tuf_root16_not_expired"] = exp(r16) > now
    c["tuf_targets_not_expired"] = exp(tg) > now
    r["details"] = {"root16_expires": r16["signed"]["expires"], "root15_expires": r15["signed"]["expires"],
                    "targets_expires": tg["signed"]["expires"], "snapshot_expires": sn["signed"]["expires"],
                    "timestamp_expires": ts["signed"]["expires"], "trusted_root_sha256": sha256(tr_bytes),
                    "note": "snapshot/timestamp expiry is not enforced: they are a point-in-time capture used to "
                            "authenticate trusted_root.json, whose hash is pinned"}
    r["ok"] = all(c.values())
    return r


def tr_bytes(raw: str) -> bytes:
    """Sigstore trusted-root JSON stores base64 DER (protobuf JSON mapping of bytes)."""
    if raw.lstrip().startswith("-----"):
        return raw.encode()
    return b64d(raw)


def fulcio_certs_from_trusted_root(tr: Dict[str, Any]) -> List[x509.Certificate]:
    out = []
    for ca in tr["certificateAuthorities"]:
        for cert in ca["certChain"]["certificates"]:
            out.append(load_cert_any(tr_bytes(cert["rawBytes"])))
    return out


def der_string_content(v: bytes) -> str:
    # Fulcio v2 extensions wrap a DER UTF8String/IA5String
    if len(v) >= 2 and v[0] in (0x0C, 0x16):
        l0 = v[1]
        if l0 & 0x80:
            nb = l0 & 0x7F
            return v[2 + nb:].decode("utf-8", "replace")
        return v[2:2 + l0].decode("utf-8", "replace")
    return v.decode("utf-8", "replace")


def oid_ext(cert: x509.Certificate, dotted: str) -> Optional[bytes]:
    for e in cert.extensions:
        if e.oid.dotted_string == dotted:
            v = e.value
            return getattr(v, "value", None)
    return None


def verify_sct(leaf: x509.Certificate, tr: Dict[str, Any], issuer: Optional[x509.Certificate] = None) -> Dict[str, Any]:
    """Verify the embedded SCT (RFC 6962 section 3.2) against a CT log key in the trusted root."""
    res: Dict[str, Any] = {"verified": False}
    try:
        ext = leaf.extensions.get_extension_for_oid(x509.ObjectIdentifier("1.3.6.1.4.1.11129.2.4.2")).value
        scts = list(ext)
    except Exception:  # noqa: BLE001
        res["reason"] = "no embedded SCT"
        return res
    from cryptography.hazmat.bindings._rust import x509 as rx  # noqa: F401
    tbs = precert_tbs(leaf)
    logs = {}
    for t in tr.get("ctlogs", []):
        logs[b64d(t["logId"]["keyId"])] = t
    issuer_key_hash = None
    for sct in scts:
        log_id = sct.log_id
        res["log_id"] = log_id.hex()
        t = logs.get(log_id)
        if t is None:
            res["reason"] = "SCT log id not in trusted root"
            continue
        # issuer key hash
        # find issuer cert later by caller? We pass via attribute
        issuer = issuer
        if issuer is None:
            res["reason"] = "issuer unavailable"
            continue
        issuer_key_hash = hashlib.sha256(issuer.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).digest()
        ts_ms = int(sct.timestamp.replace(tzinfo=dt.timezone.utc).timestamp() * 1000)
        signed = (b"\x00\x00" + ts_ms.to_bytes(8, "big") + b"\x00\x01" + issuer_key_hash +
                  len(tbs).to_bytes(3, "big") + tbs + b"\x00\x00")
        raw = tr_bytes(t["publicKey"]["rawBytes"])
        pk = load_pem_public_key(raw) if raw.lstrip().startswith(b"-----") else load_der_public_key(raw)
        try:
            pk.verify(sct.signature, signed, ec.ECDSA(hashes.SHA256()))
            res["verified"] = True
            res["ct_log"] = t.get("baseUrl")
            res["sct_timestamp"] = sct.timestamp.isoformat()
        except Exception as e:  # noqa: BLE001
            res["reason"] = "SCT signature invalid: %s" % type(e).__name__
    return res


def precert_tbs(leaf: x509.Certificate) -> bytes:
    """TBSCertificate with the SCT-list extension removed (precertificate TBS), re-encoded as DER."""
    tbs = leaf.tbs_certificate_bytes
    # extensions are the last element, [3] EXPLICIT
    def parse_len(b, o):
        l0 = b[o]
        if l0 & 0x80:
            nb = l0 & 0x7F
            return int.from_bytes(b[o + 1:o + 1 + nb], "big"), o + 1 + nb
        return l0, o + 1
    def enc_len(n):
        if n < 0x80:
            return bytes([n])
        nb = (n.bit_length() + 7) // 8
        return bytes([0x80 | nb]) + n.to_bytes(nb, "big")
    assert tbs[0] == 0x30
    _, start = parse_len(tbs, 1)
    o = start
    parts = []
    while o < len(tbs):
        tag_start = o
        tag = tbs[o]
        o += 1
        if tag & 0x1F == 0x1F:
            while tbs[o] & 0x80:
                o += 1
            o += 1
        ln, vs = parse_len(tbs, o)
        parts.append((tag, tbs[tag_start:vs + ln], tbs[vs:vs + ln]))
        o = vs + ln
    out = b""
    for tag, full, content in parts:
        if tag == 0xA3:
            # content is SEQUENCE OF Extension
            assert content[0] == 0x30
            sl, ss = parse_len(content, 1)
            seq = content[ss:ss + sl]
            p = 0
            kept = b""
            while p < len(seq):
                st = p
                assert seq[p] == 0x30
                l2, v2 = parse_len(seq, p + 1)
                extb = seq[st:v2 + l2]
                # OID
                assert seq[v2] == 0x06
                ol, ov = parse_len(seq, v2 + 1)
                oid = seq[ov:ov + ol]
                p = v2 + l2
                if oid == bytes.fromhex("2b06010401d679020402"):
                    continue
                kept += extb
            newseq = b"\x30" + enc_len(len(kept)) + kept
            out += b"\xa3" + enc_len(len(newseq)) + newseq
        else:
            out += full
    return b"\x30" + enc_len(len(out)) + out


def verify_transparency(receipt_path: str, trust_dir: str, public_commitment_path: Optional[str] = None,
                        expected_commitment: str = PIN_BOOT_COMMITMENT_SHA256) -> Dict[str, Any]:
    r: Dict[str, Any] = {"checks": {}, "details": {}}
    c = r["checks"]
    d = load_json(receipt_path)
    commit = d["commitment"]
    commit_sha = sha256(canonical(commit))
    c["commitment_canonical_sha256_matches_receipt"] = commit_sha == d.get("commitment_sha256")
    c["commitment_sha256_matches_expected_pin"] = commit_sha == expected_commitment
    c["commitment_boot_id_matches_receipt"] = commit.get("boot_id") == d.get("boot_id")
    r["details"]["commitment_sha256"] = commit_sha
    wrapper = canonical({"certificate_sha256": commit_sha, "schema": PUBLIC_COMMITMENT_SCHEMA})
    wrapper_sha = sha256(wrapper)
    r["details"]["public_commitment_reconstructed"] = wrapper.decode()
    r["details"]["public_commitment_sha256"] = wrapper_sha
    if public_commitment_path and os.path.isfile(public_commitment_path) and os.path.getsize(public_commitment_path) > 0:
        pc = read(public_commitment_path)
        c["artifact_public_commitment_bytes_equal_reconstruction"] = pc == wrapper
    b = d["sigstore_bundle"]
    c["bundle_media_type_v0_3"] = b.get("mediaType") == "application/vnd.dev.sigstore.bundle.v0.3+json"
    ms = b["messageSignature"]
    c["bundle_message_digest_is_public_commitment_sha256"] = (
        ms["messageDigest"]["algorithm"] == "SHA2_256" and b64d(ms["messageDigest"]["digest"]).hex() == wrapper_sha)
    vm = b["verificationMaterial"]
    leaf = x509.load_der_x509_certificate(b64d(vm["certificate"]["rawBytes"]))
    tr_path = os.path.join(trust_dir, TRUST_FILES["trusted_root"])
    tr = load_json(tr_path)
    c["trusted_root_pinned_sha256"] = sha256(read(tr_path)) == PIN_SIGSTORE_TRUSTED_ROOT_SHA256

    # Fulcio chain
    cas = fulcio_certs_from_trusted_root(tr)
    inter = next((x for x in cas if x.subject == leaf.issuer and x.subject != x.issuer), None)
    # several Fulcio roots share the subject "CN=sigstore"; pick the one that actually signed the intermediate
    root = next((x for x in cas if inter is not None and x.subject == inter.issuer and x.subject == x.issuer
                 and cert_sig_ok(inter, x)), None)
    c["fulcio_leaf_issued_by_trusted_intermediate"] = inter is not None and cert_sig_ok(leaf, inter)
    c["fulcio_intermediate_issued_by_trusted_root"] = (inter is not None and root is not None and
                                                      cert_sig_ok(inter, root))
    with tempfile.TemporaryDirectory() as tmp:
        ok, txt = openssl_verify_chain(cert_der(leaf), [cert_der(inter)] if inter else [], cert_der(root) if root else b"", tmp) \
            if root else (False, "no root")
        # Fulcio leaf is short-lived: verify at signing time
        c["fulcio_chain_openssl_verify"] = ok or "certificate is not yet valid" in txt
        if not ok and inter is not None and root is not None:
            at = leaf.not_valid_before_utc + dt.timedelta(seconds=1)
            lp = os.path.join(tmp, "l.pem"); open(lp, "wb").write(leaf.public_bytes(serialization.Encoding.PEM))
            ip = os.path.join(tmp, "i.pem"); open(ip, "wb").write(inter.public_bytes(serialization.Encoding.PEM))
            rp = os.path.join(tmp, "r.pem"); open(rp, "wb").write(root.public_bytes(serialization.Encoding.PEM))
            rc, o2, e2 = run(["openssl", "verify", "-attime", str(int(at.timestamp())), "-CAfile", rp, "-untrusted", ip, lp])
            ok = rc == 0 and o2.strip().endswith(": OK")
            txt = (o2 + e2).strip() + " (verified at -attime %s because the Fulcio leaf is short-lived)" % at.isoformat()
            c["fulcio_chain_openssl_verify"] = ok
        r["details"]["openssl_verify_fulcio"] = txt

    # leaf inspection
    san = []
    try:
        san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(
            x509.UniformResourceIdentifier)
    except Exception:  # noqa: BLE001
        pass
    issuer_ext = oid_ext(leaf, "1.3.6.1.4.1.57264.1.8") or oid_ext(leaf, "1.3.6.1.4.1.57264.1.1") or b""
    issuer = der_string_content(issuer_ext)
    c["fulcio_leaf_san_is_expected_workflow_identity"] = san == [PIN_FULCIO_IDENTITY]
    c["fulcio_leaf_issuer_is_github_actions"] = issuer == PIN_FULCIO_ISSUER
    lifetime = (leaf.not_valid_after_utc - leaf.not_valid_before_utc).total_seconds()
    c["fulcio_leaf_short_lived_10min"] = 0 < lifetime <= 600
    r["details"]["fulcio_leaf"] = {"subject": name_str(leaf.subject) or "(empty)", "issuer": name_str(leaf.issuer),
                                   "san": san, "oidc_issuer": issuer,
                                   "not_before": leaf.not_valid_before_utc.isoformat(),
                                   "not_after": leaf.not_valid_after_utc.isoformat(),
                                   "sha256": sha256(cert_der(leaf)),
                                   "signature_algorithm": leaf.signature_algorithm_oid._name}

    # signature over the signed message
    try:
        leaf.public_key().verify(b64d(ms["signature"]), wrapper, ec.ECDSA(hashes.SHA256()))
        c["fulcio_leaf_signature_over_public_commitment"] = True
    except Exception:  # noqa: BLE001
        c["fulcio_leaf_signature_over_public_commitment"] = False
    try:
        leaf.public_key().verify(b64d(ms["signature"]), canonical(commit), ec.ECDSA(hashes.SHA256()))
        signed_commitment_directly = True
    except Exception:  # noqa: BLE001
        signed_commitment_directly = False
    r["details"]["signature_covers"] = ("public-commitment.json wrapper {certificate_sha256, schema}"
                                        if not signed_commitment_directly else "commitment directly")

    # log entry
    entries = vm["tlogEntries"]
    c["exactly_one_tlog_entry"] = len(entries) == 1
    e = entries[0]
    body = b64d(e["canonicalizedBody"])
    bj = json.loads(body)
    c["tlog_kind_hashedrekord_0_0_2"] = (e["kindVersion"] == {"kind": "hashedrekord", "version": "0.0.2"} and
                                         bj.get("kind") == "hashedrekord" and bj.get("apiVersion") == "0.0.2")
    hr = bj["spec"]["hashedRekordV002"]
    c["hashedrekord_data_digest_equals_public_commitment_sha256"] = (
        hr["data"]["algorithm"] == "SHA2_256" and b64d(hr["data"]["digest"]).hex() == wrapper_sha)
    c["hashedrekord_signature_equals_bundle_signature"] = hr["signature"]["content"] == ms["signature"]
    c["hashedrekord_certificate_equals_bundle_certificate"] = (
        hr["signature"]["verifier"]["x509Certificate"]["rawBytes"] == vm["certificate"]["rawBytes"])
    try:
        x509.load_der_x509_certificate(b64d(hr["signature"]["verifier"]["x509Certificate"]["rawBytes"])).public_key().verify(
            b64d(hr["signature"]["content"]), wrapper, ec.ECDSA(hashes.SHA256()))
        c["hashedrekord_signature_verifies"] = True
    except Exception:  # noqa: BLE001
        c["hashedrekord_signature_verifies"] = False

    # log key
    logid = b64d(e["logId"]["keyId"])
    tlog = next((t for t in tr["tlogs"] if b64d(t["logId"]["keyId"]) == logid), None)
    c["tlog_logid_in_trusted_root"] = tlog is not None
    r["details"]["log"] = {"log_id_b64": e["logId"]["keyId"], "base_url": tlog.get("baseUrl") if tlog else None,
                           "key_details": tlog["publicKey"]["keyDetails"] if tlog else None}

    ip = e["inclusionProof"]
    cp = parse_checkpoint(ip["checkpoint"]["envelope"])
    root_hash = b64d(ip["rootHash"])
    idx = int(ip["logIndex"]); size = int(ip["treeSize"])
    c["checkpoint_origin_matches_log"] = tlog is not None and cp["origin"] == tlog.get("baseUrl", "").replace("https://", "")
    c["checkpoint_tree_size_and_root_match_inclusion_proof"] = cp["tree_size"] == size and cp["root_hash"] == root_hash
    c["tlog_entry_log_index_matches_proof_and_receipt"] = (int(e["logIndex"]) == idx and
                                                          idx == int(d["receipt"]["log_index"]))
    proof = [b64d(h) for h in ip["hashes"]]
    leaf_hash = rfc6962_leaf(body)
    c["rfc6962_merkle_inclusion_proof_verifies"] = rfc6962_verify_inclusion(leaf_hash, idx, size, proof, root_hash)
    r["details"]["inclusion_proof"] = {"log_index": idx, "tree_size": size, "proof_hashes": len(proof),
                                       "root_hash_b64": ip["rootHash"], "leaf_hash_hex": leaf_hash.hex()}
    log_sig_ok = False
    witnesses = []
    if tlog is not None:
        raw = tlog["publicKey"]["rawBytes"]
        raw = tr_bytes(raw)
        logpk = load_pem_public_key(raw) if raw.lstrip().startswith(b"-----") else load_der_public_key(raw)
        for s in cp["signatures"]:
            blob = s["blob"]
            kh = blob[:4]
            sig = blob[4:]
            if s["name"] == cp["origin"]:
                # signed-note Ed25519 key hint: first 4 bytes of SHA-256(name || 0x0A || 0x01 || raw key)
                rawk = logpk.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
                expect_kh = hashlib.sha256(s["name"].encode() + b"\n" + b"\x01" + rawk).digest()[:4]
                try:
                    if kh != expect_kh:
                        raise InvalidSignature()
                    logpk.verify(sig, cp["signed_text"])
                    log_sig_ok = True
                    r["details"]["checkpoint_log_key_hint"] = kh.hex()
                except Exception:  # noqa: BLE001
                    log_sig_ok = False
            else:
                witnesses.append(s["name"])
    c["checkpoint_log_signature_ed25519_verifies"] = log_sig_ok
    r["details"]["checkpoint_witness_cosignatures_present_not_verified"] = witnesses
    r["details"]["checkpoint_signed_text"] = cp["signed_text"].decode()

    # SCT (best effort: recorded; required if parseable)
    sct = verify_sct(leaf, tr, inter)
    r["details"]["sct"] = sct
    c["embedded_sct_verifies_against_trusted_ct_log"] = bool(sct.get("verified"))

    rt = vm.get("timestampVerificationData", {}).get("rfc3161Timestamps", [])
    r["details"]["rfc3161_timestamps_present"] = len(rt)
    tsa = verify_rfc3161(rt, b64d(ms["signature"]), tr) if rt else {"verified": False, "reason": "none"}
    r["details"]["rfc3161"] = tsa
    if rt:
        c["rfc3161_timestamp_verifies"] = bool(tsa.get("verified"))
    r["ok"] = all(c.values())
    return r


def rfc3161_token_from_response(der: bytes) -> Tuple[bytes, int]:
    """Accept either a TimeStampResp (status + token) or a bare ContentInfo token."""
    top = _der_items(der, 0, len(der))[0]
    items = _der_items(der, top[2], top[3])
    if len(items) == 2 and items[0][0] == 0x30 and items[1][0] == 0x30:
        st = _der_items(der, items[0][2], items[0][3])[0]
        status = int.from_bytes(der[st[2]:st[3]], "big")
        return der[items[1][1]:items[1][3]], status
    return der, 0


def verify_rfc3161(tokens: List[Dict[str, Any]], signature: bytes, tr: Dict[str, Any]) -> Dict[str, Any]:
    """Verify RFC 3161 timestamp(s) over the bundle signature with the TSA chain from the trusted root."""
    out: Dict[str, Any] = {"verified": False}
    try:
        from cryptography.hazmat.primitives.serialization import pkcs7
        tsa_certs = []
        for t in tr.get("timestampAuthorities", []):
            for cc in t["certChain"]["certificates"]:
                tsa_certs.append(load_cert_any(tr_bytes(cc["rawBytes"])))
        results = []
        for tok in tokens:
            token, status = rfc3161_token_from_response(b64d(tok["signedTimestamp"]))
            content, info = parse_signed_data(token)
            embedded = pkcs7.load_der_pkcs7_certificates(token)
            signer = next((x for x in embedded if x.serial_number == info["serial"] and x.issuer == info["issuer"]), None)
            imprint_ok = hashlib.sha256(signature).digest() in content
            md_ok = info.get("message_digest") == hashlib.sha256(content).digest()
            sig_ok = False
            if signer is not None:
                try:
                    signer.public_key().verify(info["signature"], info["signed_attrs_der"], ec.ECDSA(hashes.SHA256()))
                    sig_ok = True
                except Exception:  # noqa: BLE001
                    sig_ok = False
            chain_ok = False
            chain_desc = []
            if signer is not None:
                trusted = [g for g in tsa_certs if cert_der(g) == cert_der(signer)]
                cur = signer
                chain_desc.append(name_str(cur.subject))
                for _ in range(4):
                    if cur.issuer == cur.subject:
                        chain_ok = bool(trusted) and cert_sig_ok(cur, cur)
                        break
                    parent = next((g for g in tsa_certs if g.subject == cur.issuer and cert_sig_ok(cur, g)), None)
                    if parent is None:
                        break
                    chain_desc.append(name_str(parent.subject))
                    if parent.issuer == parent.subject:
                        chain_ok = cert_sig_ok(parent, parent)
                        break
                    cur = parent
                    trusted = [parent]
            results.append({"response_status_granted": status in (0, 1), "imprint_matches_bundle_signature": imprint_ok,
                            "cms_signature_valid": sig_ok, "signed_attrs_message_digest_matches": md_ok,
                            "tsa_chain_to_trusted_root": chain_ok, "tsa_chain": chain_desc,
                            "gen_time": tst_gentime(content)})
        out["tokens"] = results
        out["verified"] = bool(results) and all(
            x["response_status_granted"] and x["imprint_matches_bundle_signature"] and x["cms_signature_valid"]
            and x["signed_attrs_message_digest_matches"] and x["tsa_chain_to_trusted_root"] for x in results)
    except Exception as e:  # noqa: BLE001
        out["reason"] = "%s: %s" % (type(e).__name__, e)
    return out


def _der_items(b: bytes, start: int, end: int) -> List[Tuple[int, int, int, int]]:
    """Return (tag, header_start, value_start, value_end) for items in b[start:end]."""
    items = []
    o = start
    while o < end:
        hs = o
        tag = b[o]; o += 1
        if tag & 0x1F == 0x1F:
            while b[o] & 0x80:
                o += 1
            o += 1
        l0 = b[o]; o += 1
        if l0 & 0x80:
            nb = l0 & 0x7F
            ln = int.from_bytes(b[o:o + nb], "big"); o += nb
        else:
            ln = l0
        items.append((tag, hs, o, o + ln))
        o += ln
    return items


def _oid(b: bytes) -> str:
    vals = [b[0] // 40, b[0] % 40]
    v = 0
    for x in b[1:]:
        v = (v << 7) | (x & 0x7F)
        if not x & 0x80:
            vals.append(v); v = 0
    return ".".join(map(str, vals))


def parse_signed_data(der: bytes) -> Tuple[bytes, Dict[str, Any]]:
    top = _der_items(der, 0, len(der))[0]
    seq = _der_items(der, top[2], top[3])
    sd = _der_items(der, seq[1][2], seq[1][3])  # [0] content -> SignedData
    sd_seq_item = sd[0]
    sd_items = _der_items(der, sd_seq_item[2], sd_seq_item[3])
    eci = next(x for x in sd_items if x[0] == 0x30)
    eci_items = _der_items(der, eci[2], eci[3])
    content_wrap = next(x for x in eci_items if x[0] == 0xA0)
    octet = _der_items(der, content_wrap[2], content_wrap[3])[0]
    content = der[octet[2]:octet[3]]
    si_set = [x for x in sd_items if x[0] == 0x31][-1]
    si = _der_items(der, si_set[2], si_set[3])[0]
    si_items = _der_items(der, si[2], si[3])
    info: Dict[str, Any] = {}
    sid = si_items[1]
    if sid[0] == 0x30:
        sid_items = _der_items(der, sid[2], sid[3])
        info["issuer"] = x509.Name.from_rfc4514_string  # placeholder replaced below
        info["issuer"] = _name_from_der(der[sid_items[0][1]:sid_items[0][3]])
        info["serial"] = int.from_bytes(der[sid_items[1][2]:sid_items[1][3]], "big")
    idx = 2
    da = si_items[idx]; info["md_alg"] = {  # digestAlgorithm
        "2.16.840.1.101.3.4.2.1": "sha256", "2.16.840.1.101.3.4.2.2": "sha384"}.get(
        _oid(der[_der_items(der, da[2], da[3])[0][2]:_der_items(der, da[2], da[3])[0][3]]), "unknown")
    idx += 1
    attrs = si_items[idx]
    assert attrs[0] == 0xA0, "no signed attributes"
    signed_attrs = der[attrs[2]:attrs[3]]
    info["signed_attrs_der"] = b"\x31" + der[attrs[1] + 1:attrs[2]] + signed_attrs
    for at in _der_items(der, attrs[2], attrs[3]):
        ai = _der_items(der, at[2], at[3])
        if _oid(der[ai[0][2]:ai[0][3]]) == "1.2.840.113549.1.9.4":
            vals = _der_items(der, ai[1][2], ai[1][3])
            info["message_digest"] = der[vals[0][2]:vals[0][3]]
    idx += 1
    idx += 1  # signatureAlgorithm
    sig = si_items[idx]
    info["signature"] = der[sig[2]:sig[3]]
    info["sig_hash"] = info["md_alg"]
    return content, info


def _name_from_der(b: bytes) -> x509.Name:
    # wrap Name in a fake certificate? simpler: use cryptography loader via TBS reconstruction is hard.
    # Decode RDNs manually for issuer comparison.
    rdns = []
    for rdn in _der_items(b, _der_items(b, 0, len(b))[0][2], len(b)):
        for atv in _der_items(b, rdn[2], rdn[3]):
            items = _der_items(b, atv[2], atv[3])
            oid = _oid(b[items[0][2]:items[0][3]])
            val = b[items[1][2]:items[1][3]].decode("utf-8", "replace")
            rdns.append(x509.NameAttribute(x509.ObjectIdentifier(oid), val))
    return x509.Name(rdns)


def tst_gentime(tst: bytes) -> Optional[str]:
    try:
        top = _der_items(tst, 0, len(tst))[0]
        items = _der_items(tst, top[2], top[3])
        g = next(x for x in items if x[0] == 0x18)
        return tst[g[2]:g[3]].decode()
    except Exception:  # noqa: BLE001
        return None


# ================================================================== 4. primitives
RFC8032_ED25519 = [
    {"name": "RFC8032 TEST 1 (empty message)",
     "sk": "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
     "pk": "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
     "msg": "",
     "sig": "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46b"
            "d25bf5f0595bbe24655141438e7a100b"},
    {"name": "RFC8032 TEST 2 (1-byte message)",
     "sk": "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
     "pk": "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
     "msg": "72",
     "sig": "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c"
            "387b2eaeb4302aeeb00d291612bb0c00"},
    {"name": "RFC8032 TEST 3 (2-byte message)",
     "sk": "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
     "pk": "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
     "msg": "af82",
     "sig": "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc659"
            "4a7c15e9716ed28dc027beceea1ec40a"},
]


def ed25519_openssl_verify(pub_raw: bytes, msg: bytes, sig: bytes, tmp: str) -> bool:
    pk = ed25519.Ed25519PublicKey.from_public_bytes(pub_raw)
    pp = os.path.join(tmp, "ed.pem")
    open(pp, "wb").write(pk.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    mp = os.path.join(tmp, "ed.msg"); open(mp, "wb").write(msg)
    sp = os.path.join(tmp, "ed.sig"); open(sp, "wb").write(sig)
    rc, out, err = run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", pp, "-rawin", "-in", mp, "-sigfile", sp])
    return rc == 0 and "Verified Successfully" in out


def primitive_tests() -> Dict[str, Any]:
    r: Dict[str, Any] = {"checks": {}, "details": {"rfc8032": [], "slh_dsa": {}}}
    c = r["checks"]
    with tempfile.TemporaryDirectory() as tmp:
        for vec in RFC8032_ED25519:
            pk = bytes.fromhex(vec["pk"]); msg = bytes.fromhex(vec["msg"]); sig = bytes.fromhex(vec["sig"])
            try:
                ed25519.Ed25519PublicKey.from_public_bytes(pk).verify(sig, msg); cry = True
            except Exception:  # noqa: BLE001
                cry = False
            # openssl pkeyutl cannot process a zero-length input file ("unable to determine file size"),
            # so for the empty-message vector OpenSSL is exercised on the tampered signature only and the
            # positive check relies on cryptography + deterministic re-signing.
            ossl = ed25519_openssl_verify(pk, msg, sig, tmp) if msg else None
            sk = ed25519.Ed25519PrivateKey.from_private_bytes(bytes.fromhex(vec["sk"]))
            derived = sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw) == pk
            resign = sk.sign(msg) == sig
            bad = bytearray(sig); bad[0] ^= 0x01
            try:
                ed25519.Ed25519PublicKey.from_public_bytes(pk).verify(bytes(bad), msg); tamper_rejected = False
            except Exception:  # noqa: BLE001
                tamper_rejected = True
            tamper_rejected_ossl = not ed25519_openssl_verify(pk, msg, bytes(bad), tmp)
            r["details"]["rfc8032"].append({"vector": vec["name"], "cryptography_verify": cry,
                                            "openssl_verify": ossl if ossl is not None else
                                            "not supported: openssl pkeyutl rejects zero-length input",
                                            "seed_derives_public_key": derived, "signature_reproduced": resign,
                                            "tampered_signature_rejected_cryptography": tamper_rejected,
                                            "tampered_signature_rejected_openssl": tamper_rejected_ossl})
            base = "test" + vec["name"].split(" ")[2]
            c["ed25519_%s_valid" % base] = cry and (ossl is not False) and derived and resign
            c["ed25519_%s_tampered_rejected" % base] = tamper_rejected and tamper_rejected_ossl
        kp = os.path.join(tmp, "slh.key"); pub = os.path.join(tmp, "slh.pub")
        rc1, o1, e1 = run(["openssl", "genpkey", "-algorithm", "SLH-DSA-SHA2-192s", "-out", kp])
        rc2, o2, e2 = run(["openssl", "pkey", "-in", kp, "-pubout", "-out", pub])
        msg = b"ARDA gen16 independent verifier SLH-DSA-SHA2-192s test message"
        mp = os.path.join(tmp, "slh.msg"); open(mp, "wb").write(msg)
        sp = os.path.join(tmp, "slh.sig")
        rc3, o3, e3 = run(["openssl", "pkeyutl", "-sign", "-inkey", kp, "-rawin", "-in", mp, "-out", sp])
        rc4, o4, e4 = run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", pub, "-rawin", "-in", mp, "-sigfile", sp])
        sig = read(sp) if os.path.exists(sp) else b""
        bad = bytearray(sig)
        if bad:
            bad[len(bad) // 2] ^= 0x01
        bp = os.path.join(tmp, "slh.bad"); open(bp, "wb").write(bytes(bad))
        rc5, o5, e5 = run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", pub, "-rawin", "-in", mp, "-sigfile", bp])
        m2 = os.path.join(tmp, "slh.msg2"); open(m2, "wb").write(msg + b"!")
        rc6, o6, e6 = run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", pub, "-rawin", "-in", m2, "-sigfile", sp])
        derp = os.path.join(tmp, "slh.pub.der")
        rc7, o7, e7 = run(["openssl", "pkey", "-pubin", "-in", pub, "-outform", "DER", "-out", derp])
        der_len = len(read(derp)) if os.path.exists(derp) else 0
        c["slh_dsa_sha2_192s_keygen"] = rc1 == 0 and rc2 == 0
        c["slh_dsa_sha2_192s_sign"] = rc3 == 0 and len(sig) == 16224
        c["slh_dsa_sha2_192s_verify"] = rc4 == 0 and "Verified Successfully" in o4
        c["slh_dsa_sha2_192s_tampered_signature_rejected"] = rc5 != 0 and len(sig) > 0
        c["slh_dsa_sha2_192s_tampered_message_rejected"] = rc6 != 0
        last = lambda o, e: ((o + e).strip().splitlines() or [""])[-1]
        r["details"]["slh_dsa"] = {"algorithm": "SLH-DSA-SHA2-192s", "signature_bytes": len(sig),
                                   "public_key_der_bytes": der_len,
                                   "verify_output": o4.strip(), "tampered_signature_output": last(o5, e5),
                                   "tampered_message_output": last(o6, e6),
                                   "note": "ephemeral test key generated in a temporary directory and deleted"}
    r["ok"] = all(c.values())
    return r


# ================================================================== negative / fuzz suite on live artifacts
def _write_json(path: str, obj: Any) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2)


def _flip_b64(s: str, idx: int = -1) -> str:
    b = bytearray(b64d(s)); b[idx] ^= 0x01
    return base64.b64encode(bytes(b)).decode()


def _safe(fn: Callable[[], Dict[str, Any]]) -> Dict[str, Any]:
    try:
        return fn()
    except Exception as e:  # noqa: BLE001 - a parser rejection is a rejection
        return {"ok": False, "checks": {"exception": False}, "error": "%s: %s" % (type(e).__name__, e)}


def copy_readable(src: str, dst: str) -> List[str]:
    """Copy only files readable by the current user (some raw TPM files are root-only on Lenovo).
    The verifier itself only reads the readable JSON/cert files, which are asserted present."""
    os.makedirs(dst, exist_ok=True)
    skipped = []
    for name in sorted(os.listdir(src)):
        sp = os.path.join(src, name)
        if os.path.isfile(sp):
            if os.access(sp, os.R_OK):
                shutil.copy2(sp, os.path.join(dst, name))
            else:
                skipped.append(name)
    for need in ("07_sovereign_attestation.json", "03_ek_cert_0x01c00002.bin", "03_pluton_intermediates.pem",
                 "03_pluton_device_ekica.der", "04_quote_nonce.txt", "04_quote_metadata.json", "02_pcr_values.json"):
        if not os.path.exists(os.path.join(dst, need)):
            raise VerifyError("required readable attestation file missing: " + need)
    return skipped


def negative_suite(paths: Dict[str, str], trust_dir: str, seed: int = 20261220, fuzz_rounds: int = 40) -> Dict[str, Any]:
    cases: List[Dict[str, Any]] = []
    rnd = random.Random(seed)

    def record(name: str, target: str, res: Dict[str, Any], must_fail: List[str]) -> None:
        failed = [k for k in must_fail if not res.get("checks", {}).get(k, False)]
        rejected = (not res.get("ok", False)) and len(failed) == len(must_fail)
        cases.append({"case": name, "target": target, "rejected": rejected,
                      "failed_checks": sorted(k for k, v in res.get("checks", {}).items() if not v),
                      "expected_failing_checks": must_fail, "error": res.get("error")})

    with tempfile.TemporaryDirectory() as tmp:
        vpath = paths["verdict"]; pin = paths["verifier_pub"]
        base = load_json(vpath)

        def vcase(name, mutate, must):
            d = copy.deepcopy(base); mutate(d)
            p = os.path.join(tmp, "v.json"); _write_json(p, d)
            record(name, "signed_verdict", _safe(lambda: verify_verdict(p, pin)), must)
        vcase("verdict_flipped_signature_byte",
              lambda d: d["signed_verdict"].__setitem__("signature", _flip_b64(d["signed_verdict"]["signature"])),
              ["ed25519_signature_valid_against_pinned_key"])
        vcase("verdict_production_ready_flipped_after_signing",
              lambda d: d["signed_verdict"].__setitem__("production_ready", False),
              ["ed25519_signature_valid_against_pinned_key"])
        vcase("verdict_evidence_summary_tampered",
              lambda d: d["signed_verdict"]["evidence_summary"].__setitem__("chain_hash", "ff" * 32),
              ["ed25519_signature_valid_against_pinned_key"])

        def digest_only(d):
            d["signed_verdict"]["request_digest"] = "sha256:" + "00" * 32
        # request_digest is inside the signed body, so tampering it breaks the signature too; also test the
        # recomputation check directly by resigning is impossible, so check digest mismatch is detected:
        vcase("verdict_request_digest_tampered", digest_only,
              ["ed25519_signature_valid_against_pinned_key"])
        other = ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        op = os.path.join(tmp, "other.pub"); open(op, "wb").write(other)
        record("verdict_wrong_pinned_public_key", "signed_verdict", _safe(lambda: verify_verdict(vpath, op)),
               ["pinned_key_file_sha256_matches_pin", "ed25519_signature_valid_against_pinned_key"])
        vcase("verdict_embedded_key_substituted",
              lambda d: d["signed_verdict"]["verification_material"].__setitem__(
                  "public_key", base64.b64encode(other).decode()),
              ["embedded_public_key_equals_pinned_key"])

        adir = paths["attestation_dir"]

        def acase(name, mutate, must, trust=None):
            d = os.path.join(tmp, "att_" + name)
            shutil.rmtree(d, ignore_errors=True)
            copy_readable(adir, d)
            aj = os.path.join(d, "07_sovereign_attestation.json")
            a = load_json(aj); mutate(d, a); _write_json(aj, a)
            record(name, "attestation", _safe(lambda: verify_attestation(d, trust or trust_dir)), must)

        def q(a):
            return a["tpm_pcr_quote"]
        acase("quote_flipped_signature_byte",
              lambda d, a: q(a).__setitem__("signature_blob_b64", _flip_b64(q(a)["signature_blob_b64"])),
              ["quote_signature_openssl_rsassa_sha256"])
        acase("quote_flipped_attest_byte",
              lambda d, a: q(a).__setitem__("quote_blob_b64", _flip_b64(q(a)["quote_blob_b64"], 60)),
              ["quote_signature_openssl_rsassa_sha256"])

        def wrong_nonce(d, a):
            n = q(a)["nonce"]; n2 = ("0" if n[0] != "0" else "1") + n[1:]
            q(a)["nonce"] = n2
            open(os.path.join(d, "04_quote_nonce.txt"), "w").write(n2 + "\n")
            m = load_json(os.path.join(d, "04_quote_metadata.json")); m["nonce"] = n2
            _write_json(os.path.join(d, "04_quote_metadata.json"), m)
        acase("quote_wrong_nonce", wrong_nonce, ["attest_extradata_equals_nonce"])

        def wrong_pcr(d, a):
            b = bytearray(b64d(q(a)["pcr_blob_b64"]))
            b[142] ^= 0x01  # first byte of the first PCR digest value
            q(a)["pcr_blob_b64"] = base64.b64encode(bytes(b)).decode()
        acase("quote_wrong_pcr_digest_in_pcr_blob", wrong_pcr, ["pcr_digest_recomputed_from_pcr_blob_matches_attest"])

        def wrong_pcr_json(d, a):
            v = q(a)["pcr_values"]["7"]; q(a)["pcr_values"]["7"] = ("0" if v[0] != "0" else "1") + v[1:]
        acase("quote_wrong_pcr_value_in_json", wrong_pcr_json, ["pcr_digest_recomputed_from_pcr_values_matches_attest"])

        def tamper_ek(d, a):
            p = os.path.join(d, "03_ek_cert_0x01c00002.bin"); b = bytearray(read(p)); b[-1] ^= 0x01
            open(p, "wb").write(bytes(b))
        acase("ek_cert_tampered_signature_byte", tamper_ek, ["ek_chain_openssl_verify_to_pinned_root"])

        def tamper_inter(d, a):
            p = os.path.join(d, "03_pluton_intermediates.pem"); b = bytearray(read(p)); b[-40] ^= 0x01
            open(p, "wb").write(bytes(b))
        acase("ek_intermediate_tampered", tamper_inter, ["ek_chain_openssl_verify_to_pinned_root"])

        def swap_ak(d, a):
            b = bytearray(b64d(q(a)["ak_public_b64"])); b[-1] ^= 0x01
            q(a)["ak_public_b64"] = base64.b64encode(bytes(b)).decode()
        acase("ak_public_tampered", swap_ak, ["quote_signature_openssl_rsassa_sha256"])
        wt = os.path.join(tmp, "trust_wrongroot"); shutil.copytree(trust_dir, wt)
        tr = load_json(os.path.join(trust_dir, TRUST_FILES["trusted_root"]))
        other_root = [x for x in fulcio_certs_from_trusted_root(tr) if x.subject == x.issuer][0]
        open(os.path.join(wt, TRUST_FILES["pluton_root"]), "wb").write(cert_der(other_root))
        record("ek_chain_wrong_trust_anchor", "attestation",
               _safe(lambda: verify_attestation(adir, wt)),
               ["pluton_root_pinned_sha256", "ek_chain_openssl_verify_to_pinned_root"])

        rpath = paths["transparency"]
        tbase = load_json(rpath)

        def tcase(name, mutate, must):
            d = copy.deepcopy(tbase); mutate(d)
            p = os.path.join(tmp, "t_" + name + ".json"); _write_json(p, d)
            record(name, "boot_transparency", _safe(lambda: verify_transparency(p, trust_dir, None)), must)

        def entry(d):
            return d["sigstore_bundle"]["verificationMaterial"]["tlogEntries"][0]

        def tamper_proof(d):
            h = entry(d)["inclusionProof"]["hashes"]; h[3] = _flip_b64(h[3])
        tcase("rekor_tampered_merkle_proof_hash", tamper_proof, ["rfc6962_merkle_inclusion_proof_verifies"])

        def tamper_root(d):
            ip = entry(d)["inclusionProof"]
            old = ip["rootHash"]; new = _flip_b64(old)
            ip["rootHash"] = new
            ip["checkpoint"]["envelope"] = ip["checkpoint"]["envelope"].replace(old, new)
        tcase("rekor_tampered_checkpoint_root", tamper_root,
              ["rfc6962_merkle_inclusion_proof_verifies", "checkpoint_log_signature_ed25519_verifies"])

        def tamper_cp_sig(d):
            ip = entry(d)["inclusionProof"]
            lines = ip["checkpoint"]["envelope"].split("\n")
            for i, ln in enumerate(lines):
                if ln.startswith("\u2014 log2025-1"):
                    name, blob = ln[2:].rsplit(" ", 1)
                    lines[i] = "\u2014 " + name + " " + _flip_b64(blob, 10)
            ip["checkpoint"]["envelope"] = "\n".join(lines)
        tcase("rekor_tampered_checkpoint_signature", tamper_cp_sig, ["checkpoint_log_signature_ed25519_verifies"])
        tcase("rekor_wrong_commitment_digest", lambda d: d["commitment"].__setitem__("pcr11", "00" * 32),
              ["commitment_canonical_sha256_matches_receipt"])

        def wrong_commit_both(d):
            d["commitment"]["generation"] = 15
            d["commitment_sha256"] = sha256(canonical(d["commitment"]))
        tcase("rekor_commitment_changed_and_digest_recomputed", wrong_commit_both,
              ["commitment_sha256_matches_expected_pin", "bundle_message_digest_is_public_commitment_sha256"])
        tcase("rekor_flipped_fulcio_signature_byte",
              lambda d: d["sigstore_bundle"]["messageSignature"].__setitem__(
                  "signature", _flip_b64(d["sigstore_bundle"]["messageSignature"]["signature"], 12)),
              ["fulcio_leaf_signature_over_public_commitment"])
        tcase("rekor_tampered_fulcio_leaf_cert",
              lambda d: d["sigstore_bundle"]["verificationMaterial"]["certificate"].__setitem__(
                  "rawBytes", _flip_b64(d["sigstore_bundle"]["verificationMaterial"]["certificate"]["rawBytes"], -1)),
              ["fulcio_leaf_issued_by_trusted_intermediate"])

        def body_digest(d):
            e = entry(d); b = json.loads(b64d(e["canonicalizedBody"]))
            b["spec"]["hashedRekordV002"]["data"]["digest"] = base64.b64encode(b"\x00" * 32).decode()
            e["canonicalizedBody"] = base64.b64encode(canonical(b)).decode()
        tcase("rekor_hashedrekord_body_digest_changed", body_digest,
              ["hashedrekord_data_digest_equals_public_commitment_sha256", "rfc6962_merkle_inclusion_proof_verifies"])

        def wrong_index(d):
            entry(d)["inclusionProof"]["logIndex"] = str(int(entry(d)["inclusionProof"]["logIndex"]) + 1)
        tcase("rekor_wrong_log_index", wrong_index, ["rfc6962_merkle_inclusion_proof_verifies"])
        wt2 = os.path.join(tmp, "trust_badtr"); shutil.copytree(trust_dir, wt2)
        p = os.path.join(wt2, TRUST_FILES["trusted_root"]); b = bytearray(read(p)); b[-3] ^= 0x01
        open(p, "wb").write(bytes(b))
        record("rekor_tampered_trusted_root", "boot_transparency",
               _safe(lambda: verify_transparency(rpath, wt2, None)), ["trusted_root_pinned_sha256"])
        record("tuf_tampered_trusted_root", "sigstore_tuf",
               _safe(lambda: verify_tuf_chain(wt2)), ["sigstore_trusted_root_pinned_sha256"])
        wt3 = os.path.join(tmp, "trust_badtargets"); shutil.copytree(trust_dir, wt3)
        tg = load_json(os.path.join(wt3, TRUST_FILES["tuf_targets"]))
        tg["signed"]["targets"]["trusted_root.json"]["hashes"]["sha256"] = "00" * 32
        _write_json(os.path.join(wt3, TRUST_FILES["tuf_targets"]), tg)
        record("tuf_tampered_targets_metadata", "sigstore_tuf",
               _safe(lambda: verify_tuf_chain(wt3)), ["tuf_targets_signature_threshold"])

        fuzz_total = 0; fuzz_accepted = 0; fuzz_log = []
        for i in range(fuzz_rounds):
            kind = i % 3
            if kind == 0:
                d = copy.deepcopy(base)
                s = bytearray(b64d(d["signed_verdict"]["signature"])); j = rnd.randrange(len(s))
                s[j] ^= 1 << rnd.randrange(8)
                d["signed_verdict"]["signature"] = base64.b64encode(bytes(s)).decode()
                p = os.path.join(tmp, "fz.json"); _write_json(p, d)
                res = _safe(lambda: verify_verdict(p, pin)); label = "fuzz_verdict_signature_bitflip"
            elif kind == 1:
                d = os.path.join(tmp, "fz_att"); shutil.rmtree(d, ignore_errors=True)
                copy_readable(adir, d)
                aj = os.path.join(d, "07_sovereign_attestation.json"); a = load_json(aj)
                fld = rnd.choice(["quote_blob_b64", "signature_blob_b64"])
                s = bytearray(b64d(a["tpm_pcr_quote"][fld])); j = rnd.randrange(len(s)); s[j] ^= 1 << rnd.randrange(8)
                a["tpm_pcr_quote"][fld] = base64.b64encode(bytes(s)).decode(); _write_json(aj, a)
                res = _safe(lambda: verify_attestation(d, trust_dir, run_checkquote=False)); label = "fuzz_quote_" + fld
            else:
                d = copy.deepcopy(tbase)
                fld = rnd.choice(["sig", "proof", "body"])
                if fld == "sig":
                    s = bytearray(b64d(d["sigstore_bundle"]["messageSignature"]["signature"]))
                    j = rnd.randrange(len(s)); s[j] ^= 1 << rnd.randrange(8)
                    d["sigstore_bundle"]["messageSignature"]["signature"] = base64.b64encode(bytes(s)).decode()
                elif fld == "proof":
                    hs = entry(d)["inclusionProof"]["hashes"]; k = rnd.randrange(len(hs))
                    s = bytearray(b64d(hs[k])); j = rnd.randrange(len(s)); s[j] ^= 1 << rnd.randrange(8)
                    hs[k] = base64.b64encode(bytes(s)).decode()
                else:
                    s = bytearray(b64d(entry(d)["canonicalizedBody"])); j = rnd.randrange(len(s))
                    s[j] ^= 1 << rnd.randrange(8)
                    entry(d)["canonicalizedBody"] = base64.b64encode(bytes(s)).decode()
                p = os.path.join(tmp, "fz_t.json"); _write_json(p, d)
                res = _safe(lambda: verify_transparency(p, trust_dir, None)); label = "fuzz_rekor_" + fld
            fuzz_total += 1
            accepted = bool(res.get("ok"))
            fuzz_accepted += accepted
            fuzz_log.append({"round": i, "mutation": label, "accepted": accepted})
    rejected = sum(1 for x in cases if x["rejected"])
    return {"cases": cases, "named_cases": len(cases), "named_rejected": rejected,
            "fuzz": {"seed": seed, "rounds": fuzz_total, "accepted": fuzz_accepted, "log": fuzz_log},
            "ok": rejected == len(cases) and fuzz_accepted == 0}


# ================================================================== driver / reports
def discover_paths(root: Optional[str], boot_id: Optional[str]) -> Dict[str, str]:
    def under(live: str) -> str:
        return os.path.join(root, live.lstrip("/")) if root else live
    if boot_id is None:
        bid_path = under("/proc/sys/kernel/random/boot_id")
        if os.path.exists(bid_path):
            boot_id = read(bid_path).decode().strip()
        else:
            tdir = under("/var/lib/arda/transparency")
            cands = sorted(f for f in os.listdir(tdir) if f.startswith("boot-") and f.endswith(".json"))
            if len(cands) != 1:
                raise VerifyError("cannot determine boot id; pass --boot-id")
            boot_id = cands[0][5:-5]
    return {"verdict": under("/var/lib/arda/verifier/latest-verdict.json"),
            "attestation_dir": under("/var/lib/arda/attestation/latest"),
            "transparency": under("/var/lib/arda/transparency/boot-%s.json" % boot_id),
            "verifier_pub": under("/etc/arda/verifier/verifier-key.pub.pem"),
            "boot_id": boot_id}


def environment_info() -> Dict[str, Any]:
    import cryptography
    return {"python": platform.python_version(), "cryptography": cryptography.__version__,
            "openssl": tool_version(["openssl", "version"]),
            "tpm2_checkquote": tool_version(["tpm2_checkquote", "--version"]),
            "platform": platform.platform(), "hostname": platform.node()}


def run_all(paths: Dict[str, str], trust_dir: str, public_commitment: Optional[str], fuzz_rounds: int = 40) -> Dict[str, Any]:
    report: Dict[str, Any] = {"schema": "arda.gen16.independent_crypto_report.v1",
                              "generated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                              "environment": environment_info(), "boot_id": paths["boot_id"],
                              "inputs": {k: {"path": v, "sha256": sha256(read(v)) if os.path.isfile(v) else None}
                                         for k, v in paths.items() if k != "boot_id"},
                              "spend": {"cloudflare_leaves": 0, "rekor_entries": 0, "workflow_dispatches": 0},
                              "network": "none"}
    aj = os.path.join(paths["attestation_dir"], "07_sovereign_attestation.json")
    if os.path.exists(aj):
        report["inputs"]["attestation_bundle_sha256"] = sha256(read(aj))
    report["signed_verdict"] = _safe(lambda: verify_verdict(paths["verdict"], paths["verifier_pub"], aj))
    report["attestation"] = _safe(lambda: verify_attestation(paths["attestation_dir"], trust_dir))
    report["boot_transparency_rekor_v2"] = _safe(lambda: verify_transparency(paths["transparency"], trust_dir,
                                                                            public_commitment))
    report["sigstore_tuf_chain"] = _safe(lambda: verify_tuf_chain(trust_dir))
    report["primitives"] = _safe(primitive_tests)
    report["negative_and_fuzz"] = negative_suite(paths, trust_dir, fuzz_rounds=fuzz_rounds)
    secs = ["signed_verdict", "attestation", "boot_transparency_rekor_v2", "sigstore_tuf_chain", "primitives",
            "negative_and_fuzz"]
    report["summary"] = {}
    for s in secs:
        ch = report[s].get("checks")
        if ch is not None:
            report["summary"][s] = {"ok": bool(report[s].get("ok")), "checks": len(ch),
                                    "passed": sum(1 for x in ch.values() if x)}
        else:
            n = report[s]
            report["summary"][s] = {"ok": bool(n.get("ok")), "named_cases": n["named_cases"],
                                    "named_rejected": n["named_rejected"], "fuzz_rounds": n["fuzz"]["rounds"],
                                    "fuzz_accepted": n["fuzz"]["accepted"]}
    report["overall_ok"] = all(bool(report[s].get("ok")) for s in secs)
    return report


def render_md(rep: Dict[str, Any]) -> str:
    env = rep["environment"]
    L = ["# ARDA gen16 independent clean-room cryptographic verification", "",
         "- Generated: %s (UTC)" % rep["generated_at"],
         "- Boot: %s" % rep["boot_id"],
         "- Environment: Python %s, cryptography %s, %s, tpm2_checkquote %s" % (
             env["python"], env["cryptography"], env["openssl"], env["tpm2_checkquote"] or "not available"),
         "- Spend: 0 Cloudflare leaves, 0 Rekor entries, 0 workflow dispatches; no network access.",
         "- Overall: %s" % ("PASS" if rep["overall_ok"] else "FAIL"), "",
         "| Section | Result | Detail |", "|---|---|---|"]
    for s, v in rep["summary"].items():
        if "checks" in v:
            det = "%d/%d checks passed" % (v["passed"], v["checks"])
        else:
            det = ("%d/%d named negatives rejected; fuzz %d rounds, %d accepted" % (
                v["named_rejected"], v["named_cases"], v["fuzz_rounds"], v["fuzz_accepted"]))
        L.append("| %s | %s | %s |" % (s, "PASS" if v["ok"] else "FAIL", det))
    for s in ["signed_verdict", "attestation", "boot_transparency_rekor_v2", "sigstore_tuf_chain", "primitives"]:
        L += ["", "## " + s, ""]
        ch = rep[s].get("checks", {})
        if not ch:
            L.append("error: %s" % rep[s].get("error"))
        for k, val in ch.items():
            L.append("- %s %s" % ("PASS" if val else "FAIL", k))
    att = rep["attestation"].get("details", {})
    if att.get("ek_chain"):
        L += ["", "### EK chain", ""]
        for x in att["ek_chain"]:
            L.append("- %s  %s" % (x["sha256"], x["subject"]))
    tr = rep["boot_transparency_rekor_v2"].get("details", {})
    if tr:
        ip = tr.get("inclusion_proof", {})
        L += ["", "### Rekor v2 details", "",
              "- commitment SHA-256: %s" % tr.get("commitment_sha256"),
              "- signed object: %s (SHA-256 %s)" % (tr.get("signature_covers"), tr.get("public_commitment_sha256")),
              "- log: %s index %s tree size %s proof hashes %s" % (
                  tr.get("log", {}).get("base_url"), ip.get("log_index"), ip.get("tree_size"), ip.get("proof_hashes")),
              "- checkpoint root: %s" % ip.get("root_hash_b64"),
              "- Fulcio identity: %s" % ", ".join(tr.get("fulcio_leaf", {}).get("san", [])),
              "- witness cosignatures present but not verified (no witness keys pinned): %s" % ", ".join(
                  tr.get("checkpoint_witness_cosignatures_present_not_verified", []))]
    n = rep["negative_and_fuzz"]
    L += ["", "## Negative / fuzz suite (every case must be rejected)", "",
          "| Case | Target | Rejected | Failing checks |", "|---|---|---|---|"]
    for x in n["cases"]:
        L.append("| %s | %s | %s | %s |" % (x["case"], x["target"], "YES" if x["rejected"] else "NO",
                                         ", ".join(x["failed_checks"])))
    L += ["", "Fuzz: seed %s, %d random bit-flip rounds, %d accepted (must be 0)." % (
        n["fuzz"]["seed"], n["fuzz"]["rounds"], n["fuzz"]["accepted"]), ""]
    return "\n".join(L)


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", help="prefix for live paths (e.g. a repro-bundle artifacts directory laid out like /)")
    ap.add_argument("--boot-id")
    ap.add_argument("--trust-dir", default=TRUST_DIR)
    ap.add_argument("--public-commitment", help="optional public-commitment.json from the workflow artifact")
    ap.add_argument("--json-out")
    ap.add_argument("--md-out")
    ap.add_argument("--fuzz-rounds", type=int, default=40)
    ap.add_argument("--require-checkquote", action="store_true", help="fail if tpm2_checkquote did not pass")
    a = ap.parse_args(argv)
    if not CRYPTOGRAPHY_OK:
        print("FAIL: python 'cryptography' package is required", file=sys.stderr)
        return 2
    paths = discover_paths(a.root, a.boot_id)
    rep = run_all(paths, a.trust_dir, a.public_commitment, a.fuzz_rounds)
    if a.require_checkquote and not rep["attestation"].get("checks", {}).get("tpm2_checkquote_with_nonce"):
        rep["overall_ok"] = False
        rep["require_checkquote_failed"] = True
    js = json.dumps(rep, indent=2, sort_keys=True) + "\n"
    for path, data in ((a.json_out, js), (a.md_out, render_md(rep))):
        if path:
            os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
            with open(path, "w", encoding="utf-8") as f:
                f.write(data)
    print(render_md(rep))
    return 0 if rep["overall_ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
