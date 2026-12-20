"""Clean-room Sigstore Rekor v2 transparency receipt verifier.

Zero ARDA imports. Implements verification strictly from:
  - RFC 6962 Section 2.1 (Merkle Hash Tree leaf/interior domain separation & inclusion proof)
  - C2SP Signed Note specification (checkpoint envelope + Ed25519 / ECDSA-P256 verification)
  - RFC 5280 + Sigstore Fulcio X.509 OIDC extensions (SAN URI + OID 1.3.6.1.4.1.57264.1.1 / .1.8)
  - FIPS 186-4 ECDSA-P256 message signature verification over arda.pq.public_commitment.v1
"""
from __future__ import annotations

import base64
import hashlib
import json
from typing import Any, Dict, List, Optional

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.x509.oid import ObjectIdentifier

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"

FULCIO_OID_ISSUER_V1 = ObjectIdentifier("1.3.6.1.4.1.57264.1.1")
FULCIO_OID_ISSUER_V2 = ObjectIdentifier("1.3.6.1.4.1.57264.1.8")


class RekorValidationError(ValueError):
    """Raised when Rekor transparency proof, checkpoint, Fulcio cert, or commitment binding fails."""


def _canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def rfc6962_leaf_hash(entry_bytes: bytes) -> bytes:
    """RFC 6962 Section 2.1: MTH({d(0)}) = SHA-256(0x00 || d(0))."""
    return hashlib.sha256(LEAF_PREFIX + entry_bytes).digest()


def rfc6962_node_hash(left: bytes, right: bytes) -> bytes:
    """RFC 6962 Section 2.1: interior node = SHA-256(0x01 || left || right)."""
    return hashlib.sha256(NODE_PREFIX + left + right).digest()


def verify_rfc6962_inclusion_proof(
    leaf_bytes: bytes,
    log_index: int,
    tree_size: int,
    proof_hashes: List[bytes],
    expected_root: bytes,
) -> bytes:
    """Verify an RFC 6962 Merkle inclusion proof and return the computed root hash."""
    if log_index < 0 or tree_size <= 0 or log_index >= tree_size:
        raise RekorValidationError(f"invalid log_index={log_index} for tree_size={tree_size}")

    fn = log_index
    sn = tree_size - 1
    r = rfc6962_leaf_hash(leaf_bytes)

    for sibling in proof_hashes:
        if len(sibling) != 32:
            raise RekorValidationError(f"proof sibling length {len(sibling)} != 32")
        if sn == 0:
            raise RekorValidationError("inclusion proof has extra trailing hashes")
        if (fn & 1) or (fn == sn):
            r = rfc6962_node_hash(sibling, r)
            while fn != 0 and (fn & 1) == 0:
                fn >>= 1
                sn >>= 1
        else:
            r = rfc6962_node_hash(r, sibling)
        fn >>= 1
        sn >>= 1

    if sn != 0:
        raise RekorValidationError("inclusion proof incomplete (sn != 0 after consuming all hashes)")
    if r != expected_root:
        raise RekorValidationError(
            f"RFC 6962 Merkle root mismatch: computed {r.hex()} != expected {expected_root.hex()}"
        )
    return r


def parse_c2sp_checkpoint(envelope: str) -> Dict[str, Any]:
    """Parse a C2SP signed note checkpoint envelope."""
    sep = "\n\n"
    if sep not in envelope:
        raise RekorValidationError("checkpoint envelope missing blank-line separator")
    body, sig_block = envelope.split(sep, 1)
    note_bytes = (body + "\n").encode("utf-8")
    lines = body.split("\n")
    if len(lines) < 3:
        raise RekorValidationError(f"checkpoint note body too short ({len(lines)} lines)")
    origin = lines[0]
    tree_size = int(lines[1])
    root_hash = base64.b64decode(lines[2])

    signatures: List[Dict[str, Any]] = []
    for raw_line in sig_block.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        # C2SP em-dash prefix: U+2014 "—"
        if not line.startswith("\u2014 "):
            raise RekorValidationError(f"malformed checkpoint signature line: {line[:40]}")
        rest = line[2:]
        parts = rest.split(" ", 1)
        if len(parts) != 2:
            raise RekorValidationError(f"malformed checkpoint signature parts: {line[:40]}")
        signer_name, sig_b64 = parts
        sig_raw = base64.b64decode(sig_b64)
        if len(sig_raw) < 5:
            raise RekorValidationError("checkpoint signature too short")
        signatures.append(
            {
                "signer": signer_name,
                "key_hint": sig_raw[:4],
                "signature": sig_raw[4:],
            }
        )
    return {
        "origin": origin,
        "tree_size": tree_size,
        "root_hash": root_hash,
        "note_bytes": note_bytes,
        "signatures": signatures,
    }


def _find_tlog_entry(trust_config: Dict[str, Any], log_id_b64: str) -> Dict[str, Any]:
    tlogs = trust_config.get("trustedRoot", {}).get("tlogs", [])
    for t in tlogs:
        if t.get("logId", {}).get("keyId") == log_id_b64:
            return t
    raise RekorValidationError(f"logId {log_id_b64} not found in trustedRoot.tlogs")


def verify_checkpoint_signature(
    checkpoint: Dict[str, Any],
    tlog_entry: Dict[str, Any],
) -> Dict[str, Any]:
    """Verify the Rekor log's C2SP checkpoint signature against trustedRoot.tlogs public key."""
    log_id_bytes = base64.b64decode(tlog_entry["logId"]["keyId"])
    key_hint = log_id_bytes[:4]
    pk_der = base64.b64decode(tlog_entry["publicKey"]["rawBytes"])
    pk_details = tlog_entry["publicKey"].get("keyDetails", "")
    pub = serialization.load_der_public_key(pk_der)

    # Verify logId matches tlog public key:
    # - Rekor v1 (ECDSA): SHA-256(SubjectPublicKeyInfo DER)
    # - Rekor v2 / C2SP signed note (Ed25519): SHA-256(origin + "\n\x01" + raw_ed25519_32B)
    if isinstance(pub, Ed25519PublicKey):
        origin = tlog_entry.get("baseUrl", "").replace("https://", "").rstrip("/")
        raw_ed = pub.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        expected_lid = hashlib.sha256(origin.encode("utf-8") + b"\n\x01" + raw_ed).digest()
        if expected_lid != log_id_bytes and hashlib.sha256(pk_der).digest() != log_id_bytes:
            raise RekorValidationError("tlog Ed25519 public key does not match C2SP/SPKI logId")
    else:
        if hashlib.sha256(pk_der).digest() != log_id_bytes:
            raise RekorValidationError("tlog public key SPKI SHA-256 does not match logId")

    matching = [s for s in checkpoint["signatures"] if s["key_hint"] == key_hint]
    if not matching:
        raise RekorValidationError(f"no checkpoint signature matching log key hint {key_hint.hex()}")

    sig_bytes = matching[0]["signature"]
    note_bytes = checkpoint["note_bytes"]
    try:
        if isinstance(pub, Ed25519PublicKey):
            pub.verify(sig_bytes, note_bytes)
        elif isinstance(pub, ec.EllipticCurvePublicKey):
            pub.verify(sig_bytes, note_bytes, ec.ECDSA(hashes.SHA256()))
        else:
            raise RekorValidationError(f"unsupported Rekor log key type: {type(pub).__name__}")
    except RekorValidationError:
        raise
    except Exception as exc:
        raise RekorValidationError(f"checkpoint signature verification failed: {exc}") from exc

    return {
        "origin": checkpoint["origin"],
        "signer": matching[0]["signer"],
        "key_details": pk_details,
        "key_hint": key_hint.hex(),
    }


def _verify_x509_sig(child: x509.Certificate, issuer: x509.Certificate) -> None:
    pub = issuer.public_key()
    if isinstance(pub, ec.EllipticCurvePublicKey):
        pub.verify(child.signature, child.tbs_certificate_bytes, ec.ECDSA(child.signature_hash_algorithm))
    elif isinstance(pub, rsa.RSAPublicKey):
        pub.verify(child.signature, child.tbs_certificate_bytes, padding.PKCS1v15(), child.signature_hash_algorithm)
    else:
        raise RekorValidationError(f"unsupported Fulcio CA key type: {type(pub).__name__}")


def _extract_fulcio_issuer(cert: x509.Certificate) -> Optional[str]:
    for oid in (FULCIO_OID_ISSUER_V2, FULCIO_OID_ISSUER_V1):
        try:
            raw = cert.extensions.get_extension_for_oid(oid).value.value
            if oid == FULCIO_OID_ISSUER_V2 and len(raw) >= 2 and raw[0] == 0x0C:
                # ASN.1 UTF8String tag 0x0C + length
                length = raw[1]
                return raw[2 : 2 + length].decode("utf-8")
            return raw.decode("utf-8")
        except x509.ExtensionNotFound:
            continue
    return None


def verify_fulcio_certificate(
    leaf_der: bytes,
    trust_config: Dict[str, Any],
    expected_identity: Optional[str] = None,
    expected_oidc_issuer: Optional[str] = None,
) -> Dict[str, Any]:
    """Verify Fulcio ephemeral leaf X.509 cert chains to trustedRoot CA and matches OIDC policy."""
    leaf = x509.load_der_x509_certificate(leaf_der)
    ca_blocks = trust_config.get("trustedRoot", {}).get("certificateAuthorities", [])
    by_subject: Dict[x509.Name, x509.Certificate] = {}
    roots = set()
    for block in ca_blocks:
        certs_raw = block.get("certChain", {}).get("certificates", [])
        for c_obj in certs_raw:
            c = x509.load_der_x509_certificate(base64.b64decode(c_obj["rawBytes"]))
            by_subject[c.subject] = c
            if c.issuer == c.subject:
                roots.add(c.fingerprint(hashes.SHA256()))

    chain = [leaf]
    cur = leaf
    seen = {leaf.fingerprint(hashes.SHA256())}
    while cur.issuer != cur.subject:
        issuer = by_subject.get(cur.issuer)
        if issuer is None:
            raise RekorValidationError(f"Fulcio chain broken: missing issuer {cur.issuer.rfc4514_string()}")
        fp = issuer.fingerprint(hashes.SHA256())
        if fp in seen:
            raise RekorValidationError("cycle in Fulcio cert chain")
        seen.add(fp)
        _verify_x509_sig(cur, issuer)
        chain.append(issuer)
        cur = issuer

    if cur.fingerprint(hashes.SHA256()) not in roots:
        raise RekorValidationError("Fulcio chain did not terminate at a trusted root CA")
    _verify_x509_sig(cur, cur)

    san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    uris = san.get_values_for_type(x509.UniformResourceIdentifier)
    oidc_issuer = _extract_fulcio_issuer(leaf)

    if expected_identity and expected_identity not in uris:
        raise RekorValidationError(
            f"Fulcio SAN URI {uris} does not match expected identity {expected_identity}"
        )
    if expected_oidc_issuer and oidc_issuer != expected_oidc_issuer:
        raise RekorValidationError(
            f"Fulcio OIDC issuer {oidc_issuer!r} != expected {expected_oidc_issuer!r}"
        )

    return {
        "chain_length": len(chain),
        "san_uris": uris,
        "oidc_issuer": oidc_issuer,
        "leaf_fp_sha256": leaf.fingerprint(hashes.SHA256()).hex(),
    }


def verify_boot_transparency_receipt(
    receipt: Dict[str, Any],
    trust_config: Dict[str, Any],
    rekor_policy: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Full clean-room verification of an ARDA boot transparency receipt (Sigstore Rekor v2 bundle)."""
    # 1. Commitment canonical hash & public commitment reconstruction
    commitment = receipt["commitment"]
    computed_csha = hashlib.sha256(_canonical_json(commitment)).hexdigest()
    if computed_csha != receipt["commitment_sha256"]:
        raise RekorValidationError(
            f"commitment_sha256 mismatch: computed {computed_csha} != {receipt['commitment_sha256']}"
        )
    public_commitment_bytes = _canonical_json(
        {"schema": "arda.pq.public_commitment.v1", "certificate_sha256": computed_csha}
    )
    expected_msg_digest = hashlib.sha256(public_commitment_bytes).digest()

    bundle = receipt["sigstore_bundle"]
    msg_sig = bundle["messageSignature"]
    bundle_digest = base64.b64decode(msg_sig["messageDigest"]["digest"])
    if bundle_digest != expected_msg_digest:
        raise RekorValidationError(
            f"bundle messageDigest {bundle_digest.hex()} != SHA256(public_commitment) {expected_msg_digest.hex()}"
        )
    bundle_sig_bytes = base64.b64decode(msg_sig["signature"])

    # 2. Fulcio X.509 certificate chain + OIDC identity + ECDSA-P256 message signature
    vm = bundle["verificationMaterial"]
    leaf_der = base64.b64decode(vm["certificate"]["rawBytes"])
    expected_id = rekor_policy.get("certificate_identity") if rekor_policy else None
    expected_iss = rekor_policy.get("oidc_issuer") if rekor_policy else None
    fulcio_info = verify_fulcio_certificate(
        leaf_der,
        trust_config,
        expected_identity=expected_id,
        expected_oidc_issuer=expected_iss,
    )
    leaf_cert = x509.load_der_x509_certificate(leaf_der)
    leaf_pub = leaf_cert.public_key()
    try:
        if not isinstance(leaf_pub, ec.EllipticCurvePublicKey):
            raise RekorValidationError(f"expected ECDSA Fulcio leaf key, got {type(leaf_pub).__name__}")
        leaf_pub.verify(bundle_sig_bytes, public_commitment_bytes, ec.ECDSA(hashes.SHA256()))
    except RekorValidationError:
        raise
    except Exception as exc:
        raise RekorValidationError(f"Fulcio messageSignature verification failed: {exc}") from exc

    # 3. Tlog entry hashedrekord cross-check + RFC 6962 Merkle inclusion proof + C2SP checkpoint
    tlog_entries = vm.get("tlogEntries") or []
    if not tlog_entries:
        raise RekorValidationError("Sigstore bundle has no tlogEntries")
    entry = tlog_entries[0]
    body_bytes = base64.b64decode(entry["canonicalizedBody"])
    body_json = json.loads(body_bytes.decode("utf-8"))

    hr = body_json.get("spec", {}).get("hashedRekordV002") or body_json.get("spec", {})
    entry_digest = base64.b64decode(hr["data"]["digest"])
    if entry_digest != expected_msg_digest:
        raise RekorValidationError("hashedrekord data.digest does not match public_commitment digest")
    entry_sig = base64.b64decode(hr["signature"]["content"])
    if entry_sig != bundle_sig_bytes:
        raise RekorValidationError("hashedrekord signature.content does not match bundle messageSignature")

    ip = entry["inclusionProof"]
    log_index = int(ip["logIndex"])
    tree_size = int(ip["treeSize"])
    expected_root = base64.b64decode(ip["rootHash"])
    proof_hashes = [base64.b64decode(h) for h in ip["hashes"]]

    computed_root = verify_rfc6962_inclusion_proof(
        leaf_bytes=body_bytes,
        log_index=log_index,
        tree_size=tree_size,
        proof_hashes=proof_hashes,
        expected_root=expected_root,
    )

    checkpoint = parse_c2sp_checkpoint(ip["checkpoint"]["envelope"])
    if checkpoint["tree_size"] != tree_size:
        raise RekorValidationError(
            f"checkpoint tree_size {checkpoint['tree_size']} != inclusionProof treeSize {tree_size}"
        )
    if checkpoint["root_hash"] != computed_root:
        raise RekorValidationError("checkpoint root_hash != computed RFC 6962 Merkle root")

    tlog_entry = _find_tlog_entry(trust_config, entry["logId"]["keyId"])
    cp_info = verify_checkpoint_signature(checkpoint, tlog_entry)

    return {
        "ok": True,
        "boot_id": receipt["boot_id"],
        "log_index": log_index,
        "tree_size": tree_size,
        "merkle_proof_hashes": len(proof_hashes),
        "merkle_root_sha256": computed_root.hex(),
        "commitment_sha256": computed_csha,
        "public_commitment_sha256": expected_msg_digest.hex(),
        "checkpoint": cp_info,
        "fulcio": fulcio_info,
    }
