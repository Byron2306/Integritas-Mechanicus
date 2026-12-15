"""gen16: verifier-side TPM2 quote verification in Python (no tpm2-tools, no attester-supplied verdict).

The Acer must not trust the attester's own tpm2_checkquote result (gen15: phase4_attestation_gate.py:320-325
'embedded_evidence'). This module lets the verifier check the quote itself:

  * parse TPMS_ATTEST (04_tpm_quote.bin) and TPMT_SIGNATURE (04_tpm_quote_sig.bin, tpm2-tools 'tss' format);
  * verify the signature with the AK public key (PEM / DER SPKI / TPM2B_PUBLIC);
  * check magic + type, extraData == the nonce THE VERIFIER issued, the PCR selection == the verifier's policy
    selection, and pcrDigest == sha256(claimed PCR values in selection order);
  * compute the AK name (nameAlg || sha256(TPMT_PUBLIC)) and the qualified name expected for an AK created under
    the EK primary (QN(EK) = H(TPM_RH_ENDORSEMENT || name(EK)); QN(AK) = H(QN(EK) || name(AK))), and report whether
    the quote's qualifiedSigner matches it;
  * expose clockInfo (resetCount / restartCount), the TPM-signed boot counter used in the signed evidence summary.

tpm2_checkquote may still be run as a second opinion where it exists, but the verdict here does not depend on it.
"""
from __future__ import annotations

import hashlib
import struct
from typing import Any, Dict, Iterable, List, Optional, Tuple

TPM_GENERATED_VALUE = 0xFF544347
TPM_ST_ATTEST_QUOTE = 0x8018
TPM_ALG_SHA256 = 0x000B
TPM_ALG_SHA1 = 0x0004
TPM_ALG_SHA384 = 0x000C
TPM_ALG_RSASSA = 0x0014
TPM_ALG_RSAPSS = 0x0016
TPM_ALG_ECDSA = 0x0018
TPM_RH_ENDORSEMENT = 0x4000000B
_HASHES = {TPM_ALG_SHA1: "sha1", TPM_ALG_SHA256: "sha256", TPM_ALG_SHA384: "sha384"}
_BANK_IDS = {"sha1": TPM_ALG_SHA1, "sha256": TPM_ALG_SHA256, "sha384": TPM_ALG_SHA384}


class QuoteError(ValueError):
    pass


class _R:
    def __init__(self, data: bytes) -> None:
        self.d = data
        self.i = 0

    def take(self, n: int) -> bytes:
        if n < 0 or self.i + n > len(self.d):
            raise QuoteError("truncated TPM structure")
        out = self.d[self.i:self.i + n]
        self.i += n
        return out

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return struct.unpack(">H", self.take(2))[0]

    def u32(self) -> int:
        return struct.unpack(">I", self.take(4))[0]

    def u64(self) -> int:
        return struct.unpack(">Q", self.take(8))[0]

    def tpm2b(self) -> bytes:
        return self.take(self.u16())

    def done(self) -> bool:
        return self.i == len(self.d)


def parse_attest(data: bytes) -> Dict[str, Any]:
    r = _R(data)
    magic = r.u32()
    if magic != TPM_GENERATED_VALUE:
        raise QuoteError("TPMS_ATTEST magic is not TPM_GENERATED_VALUE")
    st = r.u16()
    if st != TPM_ST_ATTEST_QUOTE:
        raise QuoteError(f"TPMS_ATTEST type {st:#06x} is not TPM_ST_ATTEST_QUOTE")
    qualified_signer = r.tpm2b()
    extra = r.tpm2b()
    clock, reset_count, restart_count, safe = r.u64(), r.u32(), r.u32(), r.u8()
    firmware = r.u64()
    selections = []
    for _ in range(r.u32()):
        alg = r.u16()
        size = r.u8()
        bitmap = r.take(size)
        pcrs = [byte * 8 + bit for byte in range(size) for bit in range(8) if bitmap[byte] & (1 << bit)]
        selections.append({"bank": _HASHES.get(alg, f"alg-{alg:#06x}"), "alg": alg, "pcrs": pcrs})
    pcr_digest = r.tpm2b()
    if not r.done():
        raise QuoteError("trailing bytes after TPMS_QUOTE_INFO")
    return {
        "qualified_signer": qualified_signer.hex(),
        "extra_data": extra.hex(),
        "clock_info": {"clock": clock, "reset_count": reset_count, "restart_count": restart_count, "safe": bool(safe)},
        "firmware_version": firmware,
        "pcr_select": selections,
        "pcr_digest": pcr_digest.hex(),
    }


def parse_signature(data: bytes) -> Dict[str, Any]:
    r = _R(data)
    alg = r.u16()
    hash_alg = r.u16()
    if alg in (TPM_ALG_RSASSA, TPM_ALG_RSAPSS):
        sig = {"alg": alg, "hash": hash_alg, "rsa": r.tpm2b()}
    elif alg == TPM_ALG_ECDSA:
        sig = {"alg": alg, "hash": hash_alg, "r": r.tpm2b(), "s": r.tpm2b()}
    else:
        raise QuoteError(f"unsupported signature algorithm {alg:#06x}")
    if not r.done():
        raise QuoteError("trailing bytes after TPMT_SIGNATURE")
    return sig


def selection_from_string(selection: str) -> List[Tuple[str, List[int]]]:
    """'sha256:0,1,4' -> [('sha256', [0, 1, 4])] (tpm2-tools syntax, '+' separates banks)."""
    out = []
    for part in selection.split("+"):
        bank, _, indexes = part.partition(":")
        out.append((bank.strip(), sorted(int(x) for x in indexes.split(",") if x.strip())))
    return out


def expected_pcr_digest(selection: str, pcr_values: Dict[str, str]) -> str:
    h = hashlib.sha256()
    for _bank, indexes in selection_from_string(selection):
        for index in indexes:
            value = pcr_values.get(str(index))
            if value is None:
                raise QuoteError(f"PCR {index} value missing for digest")
            h.update(bytes.fromhex(str(value).lower().removeprefix("0x")))
    return h.hexdigest()


def load_public_key(data: bytes) -> Tuple[Any, str, Optional[bytes]]:
    """Return (key, format, tpmt_public_bytes or None)."""
    from cryptography.hazmat.primitives import serialization

    if b"-----BEGIN" in data:
        return serialization.load_pem_public_key(data), "pem", None
    try:
        return serialization.load_der_public_key(data), "der", None
    except Exception:
        pass
    from backend.services.tpm_ek_chain import parse_tpm2b_public

    key = parse_tpm2b_public(data)
    return key, "tpm2b_public", data[2:]


def spki_sha256(key: Any) -> str:
    from cryptography.hazmat.primitives import serialization

    return hashlib.sha256(key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).hexdigest()


def tpm_name(tpmt_public: bytes) -> bytes:
    """TPM object name with nameAlg sha256: 0x000B || sha256(TPMT_PUBLIC)."""
    return struct.pack(">H", TPM_ALG_SHA256) + hashlib.sha256(tpmt_public).digest()


def qualified_name(parent_qn: bytes, name: bytes) -> bytes:
    return struct.pack(">H", TPM_ALG_SHA256) + hashlib.sha256(parent_qn + name).digest()


def ak_qualified_name_under_ek(ek_tpmt_public: bytes, ak_tpmt_public: bytes) -> bytes:
    ek_qn = qualified_name(struct.pack(">I", TPM_RH_ENDORSEMENT), tpm_name(ek_tpmt_public))
    return qualified_name(ek_qn, tpm_name(ak_tpmt_public))


def verify_signature(key: Any, attest: bytes, sig: Dict[str, Any]) -> None:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils

    hash_name = _HASHES.get(sig["hash"])
    if hash_name is None:
        raise QuoteError("unsupported signature hash")
    algo = {"sha1": hashes.SHA1, "sha256": hashes.SHA256, "sha384": hashes.SHA384}[hash_name]()
    if sig["alg"] == TPM_ALG_RSASSA:
        if not isinstance(key, rsa.RSAPublicKey):
            raise QuoteError("RSASSA signature but AK is not RSA")
        key.verify(sig["rsa"], attest, padding.PKCS1v15(), algo)
    elif sig["alg"] == TPM_ALG_RSAPSS:
        if not isinstance(key, rsa.RSAPublicKey):
            raise QuoteError("RSAPSS signature but AK is not RSA")
        key.verify(sig["rsa"], attest, padding.PSS(mgf=padding.MGF1(algo), salt_length=padding.PSS.AUTO), algo)
    else:
        if not isinstance(key, ec.EllipticCurvePublicKey):
            raise QuoteError("ECDSA signature but AK is not ECC")
        der = utils.encode_dss_signature(int.from_bytes(sig["r"], "big"), int.from_bytes(sig["s"], "big"))
        key.verify(der, attest, ec.ECDSA(algo))


def verify_quote(
    *,
    attest: bytes,
    signature: bytes,
    ak_public: bytes,
    expected_nonce_hex: str,
    expected_selection: str,
    pcr_values: Dict[str, str],
    ak_public_tpm2b: Optional[bytes] = None,
    ek_public_tpm2b: Optional[bytes] = None,
) -> Dict[str, Any]:
    """Full verifier-side check. Never raises; returns {"ok": bool, "reasons": [...], ...}."""
    result: Dict[str, Any] = {"ok": False, "tool": "gen16.tpm_quote_verify", "reasons": []}
    reasons: List[str] = result["reasons"]
    try:
        parsed = parse_attest(attest)
        sig = parse_signature(signature)
    except QuoteError as error:
        reasons.append(f"quote_unparseable:{error}")
        return result
    result["attest"] = parsed
    result["attest_sha256"] = hashlib.sha256(attest).hexdigest()
    result["signature_sha256"] = hashlib.sha256(signature).hexdigest()
    try:
        key, key_format, tpmt = load_public_key(ak_public)
    except Exception as error:  # noqa: BLE001
        reasons.append(f"ak_public_unparseable:{type(error).__name__}")
        return result
    result["ak_public_format"] = key_format
    result["ak_spki_sha256"] = spki_sha256(key)
    if ak_public_tpm2b:
        try:
            tpm_key, _, tpmt2 = load_public_key(ak_public_tpm2b)
            if spki_sha256(tpm_key) != result["ak_spki_sha256"]:
                reasons.append("ak_tpm2b_does_not_match_ak_public")
            tpmt = tpmt2 or tpmt
        except Exception as error:  # noqa: BLE001
            reasons.append(f"ak_tpm2b_unparseable:{type(error).__name__}")
    if tpmt:
        result["ak_name"] = tpm_name(tpmt).hex()
        if ek_public_tpm2b:
            try:
                expected_qn = ak_qualified_name_under_ek(ek_public_tpm2b[2:], tpmt).hex()
                result["expected_qualified_signer"] = expected_qn
                result["qualified_signer_matches_ek_parent"] = expected_qn == parsed["qualified_signer"]
            except Exception:  # noqa: BLE001
                result["qualified_signer_matches_ek_parent"] = None
    try:
        verify_signature(key, attest, sig)
        result["signature_valid"] = True
    except Exception as error:  # noqa: BLE001
        result["signature_valid"] = False
        reasons.append(f"signature_invalid:{type(error).__name__}")
    if parsed["extra_data"] != str(expected_nonce_hex).lower():
        reasons.append("nonce_mismatch")
    wanted = [(b, i) for b, i in selection_from_string(expected_selection)]
    got = [(s["bank"], s["pcrs"]) for s in parsed["pcr_select"]]
    if wanted != got:
        reasons.append("pcr_selection_mismatch")
        result["quoted_selection"] = got
    else:
        try:
            expected = expected_pcr_digest(expected_selection, pcr_values)
            result["expected_pcr_digest"] = expected
            if expected != parsed["pcr_digest"]:
                reasons.append("pcr_digest_mismatch")
        except QuoteError as error:
            reasons.append(f"pcr_values_incomplete:{error}")
    result["ok"] = not reasons
    return result
