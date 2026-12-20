"""Clean-room RFC 8554 / NIST SP 800-208 HSS/LMS + LM-OTS post-quantum signature verifier.

Implemented strictly from scratch using ONLY Python stdlib (hashlib.sha256, struct).
Zero ARDA imports. Zero C bindings.

References:
  - RFC 8554: Leighton-Micali Hash-Based Signatures (April 2019)
    - Section 3.1.3 coef(S, i, w)
    - Section 4.3-4.6 LM-OTS Parameters, Checksum, Algorithm 4b (Public Key Candidate)
    - Section 5.3-5.4.2 LMS Parameters, Algorithm 6a (LMS Signature Verification)
    - Section 6.2-6.3 HSS Public Key & Algorithm 8 (HSS Multi-Level Verification)
"""
from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass
from typing import Dict, Tuple

# RFC 8554 Domain Separation Constants
D_PBLC = b"\x80\x80"
D_MESG = b"\x81\x81"
D_LEAF = b"\x82\x82"
D_INTR = b"\x83\x83"


class HssLmsValidationError(ValueError):
    """Raised when HSS/LMS/LM-OTS parsing or verification fails."""


@dataclass(frozen=True)
class LmotsParams:
    typecode: int
    name: str
    n: int
    w: int
    p: int
    ls: int


@dataclass(frozen=True)
class LmsParams:
    typecode: int
    name: str
    m: int
    h: int


# RFC 8554 Table 1 (SHA-256 LM-OTS parameter sets)
LMOTS_PARAMS: Dict[int, LmotsParams] = {
    0x00000001: LmotsParams(1, "LMOTS_SHA256_N32_W1", n=32, w=1, p=265, ls=7),
    0x00000002: LmotsParams(2, "LMOTS_SHA256_N32_W2", n=32, w=2, p=133, ls=6),
    0x00000003: LmotsParams(3, "LMOTS_SHA256_N32_W4", n=32, w=4, p=67, ls=4),
    0x00000004: LmotsParams(4, "LMOTS_SHA256_N32_W8", n=32, w=8, p=34, ls=0),
}

# RFC 8554 Table 2 (SHA-256 LMS parameter sets)
LMS_PARAMS: Dict[int, LmsParams] = {
    0x00000005: LmsParams(5, "LMS_SHA256_M32_H5", m=32, h=5),
    0x00000006: LmsParams(6, "LMS_SHA256_M32_H10", m=32, h=10),
    0x00000007: LmsParams(7, "LMS_SHA256_M32_H15", m=32, h=15),
    0x00000008: LmsParams(8, "LMS_SHA256_M32_H20", m=32, h=20),
    0x00000009: LmsParams(9, "LMS_SHA256_M32_H25", m=32, h=25),
}


def _sha256(*parts: bytes) -> bytes:
    h = hashlib.sha256()
    for p in parts:
        h.update(p)
    return h.digest()


def _coef(S: bytes, i: int, w: int) -> int:
    """RFC 8554 Section 3.1.3 coef(S, i, w): extract i-th w-bit unsigned integer from S."""
    bits_per_byte = 8 // w
    byte_val = S[i // bits_per_byte]
    shift = 8 - (w * ((i % bits_per_byte) + 1))
    return (byte_val >> shift) & ((1 << w) - 1)


def _cksm(S: bytes, params: LmotsParams) -> int:
    """RFC 8554 Section 4.4 Checksum over n-byte string S."""
    total = 0
    max_val = (1 << params.w) - 1
    num_coefs = (8 * params.n) // params.w
    for i in range(num_coefs):
        total += max_val - _coef(S, i, params.w)
    return (total << params.ls) & 0xFFFF


def parse_lms_public_key(raw: bytes, offset: int = 0) -> Tuple[LmsParams, LmotsParams, bytes, bytes, int]:
    """Parse an RFC 8554 Section 5.3 LMS public key: u32str(lms_type) || u32str(lmots_type) || I(16) || T[1](m)."""
    if offset + 24 > len(raw):
        raise HssLmsValidationError("truncated LMS public key header")
    lms_type, lmots_type = struct.unpack_from(">II", raw, offset)
    if lms_type not in LMS_PARAMS:
        raise HssLmsValidationError(f"unsupported LMS typecode: 0x{lms_type:08x}")
    if lmots_type not in LMOTS_PARAMS:
        raise HssLmsValidationError(f"unsupported LM-OTS typecode: 0x{lmots_type:08x}")
    lms_p = LMS_PARAMS[lms_type]
    ots_p = LMOTS_PARAMS[lmots_type]
    end = offset + 24 + lms_p.m
    if end > len(raw):
        raise HssLmsValidationError("truncated LMS public key root T[1]")
    I = raw[offset + 8 : offset + 24]
    T1 = raw[offset + 24 : end]
    return lms_p, ots_p, I, T1, end


def parse_hss_public_key(raw: bytes) -> Dict[str, object]:
    """Parse an RFC 8554 Section 6.2 HSS public key: u32str(L) || pub[0]."""
    if len(raw) < 4:
        raise HssLmsValidationError("truncated HSS public key")
    (levels,) = struct.unpack_from(">I", raw, 0)
    if levels < 1 or levels > 8:
        raise HssLmsValidationError(f"invalid HSS level count L={levels}")
    lms_p, ots_p, I, T1, end = parse_lms_public_key(raw, 4)
    if end != len(raw):
        raise HssLmsValidationError(
            f"trailing bytes in HSS public key: {len(raw) - end}"
        )
    return {
        "levels": levels,
        "lms_type": lms_p.typecode,
        "lms_name": lms_p.name,
        "lmots_type": ots_p.typecode,
        "lmots_name": ots_p.name,
        "I_hex": I.hex(),
        "root_hex": T1.hex(),
        "key_id_sha256": hashlib.sha256(raw).hexdigest(),
        "length_bytes": len(raw),
    }


def _lmots_candidate_pk(
    I: bytes,
    q: int,
    expected_ots_type: int,
    sig_bytes: bytes,
    offset: int,
    message: bytes,
) -> Tuple[bytes, int]:
    """RFC 8554 Section 4.6 Algorithm 4b: compute candidate LM-OTS public key Kc from signature."""
    if offset + 4 > len(sig_bytes):
        raise HssLmsValidationError("truncated LM-OTS signature typecode")
    (sig_ots_type,) = struct.unpack_from(">I", sig_bytes, offset)
    offset += 4
    if sig_ots_type != expected_ots_type:
        raise HssLmsValidationError(
            f"LM-OTS typecode mismatch: sig 0x{sig_ots_type:08x} != pub 0x{expected_ots_type:08x}"
        )
    if sig_ots_type not in LMOTS_PARAMS:
        raise HssLmsValidationError(f"unsupported LM-OTS typecode: 0x{sig_ots_type:08x}")
    ots = LMOTS_PARAMS[sig_ots_type]

    need = ots.n * (1 + ots.p)
    if offset + need > len(sig_bytes):
        raise HssLmsValidationError("truncated LM-OTS signature body")
    C = sig_bytes[offset : offset + ots.n]
    offset += ots.n

    q_be = struct.pack(">I", q)
    Q = _sha256(I, q_be, D_MESG, C, message)
    Q_cksm = Q + struct.pack(">H", _cksm(Q, ots))

    max_step = (1 << ots.w) - 1
    z_hasher = hashlib.sha256()
    z_hasher.update(I)
    z_hasher.update(q_be)
    z_hasher.update(D_PBLC)

    for i in range(ots.p):
        y_i = sig_bytes[offset : offset + ots.n]
        offset += ots.n
        a = _coef(Q_cksm, i, ots.w)
        tmp = y_i
        i_be = struct.pack(">H", i)
        for j in range(a, max_step):
            tmp = _sha256(I, q_be, i_be, bytes([j]), tmp)
        z_hasher.update(tmp)

    return z_hasher.digest(), offset


def _verify_lms_at(
    pub_raw: bytes,
    pub_offset: int,
    message: bytes,
    sig_raw: bytes,
    sig_offset: int,
) -> Tuple[int, int]:
    """RFC 8554 Section 5.4.2 Algorithm 6a: verify one LMS signature, returning (pub_end, sig_end)."""
    lms_p, ots_p, I, T1, pub_end = parse_lms_public_key(pub_raw, pub_offset)
    if sig_offset + 4 > len(sig_raw):
        raise HssLmsValidationError("truncated LMS signature leaf index q")
    (q,) = struct.unpack_from(">I", sig_raw, sig_offset)
    sig_offset += 4
    if q >= (1 << lms_p.h):
        raise HssLmsValidationError(f"LMS leaf index q={q} out of range [0, {1 << lms_p.h})")

    Kc, sig_offset = _lmots_candidate_pk(I, q, ots_p.typecode, sig_raw, sig_offset, message)

    if sig_offset + 4 > len(sig_raw):
        raise HssLmsValidationError("truncated LMS signature typecode")
    (sig_lms_type,) = struct.unpack_from(">I", sig_raw, sig_offset)
    sig_offset += 4
    if sig_lms_type != lms_p.typecode:
        raise HssLmsValidationError(
            f"LMS typecode mismatch: sig 0x{sig_lms_type:08x} != pub 0x{lms_p.typecode:08x}"
        )

    path_len = lms_p.h * lms_p.m
    if sig_offset + path_len > len(sig_raw):
        raise HssLmsValidationError("truncated LMS authentication path")

    node_num = (1 << lms_p.h) + q
    tmp = _sha256(I, struct.pack(">I", node_num), D_LEAF, Kc)

    for _ in range(lms_p.h):
        sibling = sig_raw[sig_offset : sig_offset + lms_p.m]
        sig_offset += lms_p.m
        parent = node_num >> 1
        if node_num & 1:
            tmp = _sha256(I, struct.pack(">I", parent), D_INTR, sibling, tmp)
        else:
            tmp = _sha256(I, struct.pack(">I", parent), D_INTR, tmp, sibling)
        node_num = parent

    if tmp != T1:
        raise HssLmsValidationError("LMS Merkle root mismatch")
    return pub_end, sig_offset


def _measure_lms_sig_length(buf: bytes, offset: int) -> int:
    """Compute exact byte length of an LMS signature starting at offset."""
    if offset + 8 > len(buf):
        raise HssLmsValidationError("truncated LMS signature header")
    _, ots_type = struct.unpack_from(">II", buf, offset)
    if ots_type not in LMOTS_PARAMS:
        raise HssLmsValidationError(f"unsupported LM-OTS typecode in sig: 0x{ots_type:08x}")
    ots = LMOTS_PARAMS[ots_type]
    lms_type_off = offset + 4 + 4 + ots.n * (1 + ots.p)
    if lms_type_off + 4 > len(buf):
        raise HssLmsValidationError("truncated LMS signature lms_type")
    (lms_type,) = struct.unpack_from(">I", buf, lms_type_off)
    if lms_type not in LMS_PARAMS:
        raise HssLmsValidationError(f"unsupported LMS typecode in sig: 0x{lms_type:08x}")
    lms = LMS_PARAMS[lms_type]
    return (lms_type_off + 4 + lms.h * lms.m) - offset


def verify_hss_signature(pub_hss: bytes, message: bytes, sig_hss: bytes) -> Dict[str, object]:
    """RFC 8554 Section 6.3 Algorithm 8: verify an L-level HSS signature over message."""
    info = parse_hss_public_key(pub_hss)
    levels = int(info["levels"])

    if len(sig_hss) < 4:
        raise HssLmsValidationError("truncated HSS signature Nspk")
    (nspk,) = struct.unpack_from(">I", sig_hss, 0)
    if nspk + 1 != levels:
        raise HssLmsValidationError(f"HSS Nspk={nspk} does not match public key L={levels}")

    sig_off = 4
    cur_pub = pub_hss[4:]
    for _ in range(nspk):
        sig_i_len = _measure_lms_sig_length(sig_hss, sig_off)
        pub_next_off = sig_off + sig_i_len
        _, _, _, _, pub_next_end = parse_lms_public_key(sig_hss, pub_next_off)
        next_pub = sig_hss[pub_next_off:pub_next_end]
        _, verified_sig_end = _verify_lms_at(cur_pub, 0, next_pub, sig_hss, sig_off)
        if verified_sig_end != pub_next_off:
            raise HssLmsValidationError("internal LMS signature framing mismatch")
        cur_pub = next_pub
        sig_off = pub_next_end

    _, final_off = _verify_lms_at(cur_pub, 0, message, sig_hss, sig_off)
    if final_off != len(sig_hss):
        raise HssLmsValidationError(
            f"trailing unparsed bytes in HSS signature: {len(sig_hss) - final_off}"
        )

    return {
        "ok": True,
        "levels": levels,
        "top_lms": info["lms_name"],
        "top_lmots": info["lmots_name"],
        "key_id_sha256": info["key_id_sha256"],
        "sig_bytes": len(sig_hss),
    }
