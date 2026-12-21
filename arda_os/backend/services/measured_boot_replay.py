"""Measured-boot log parsing and PCR replay (Keylime-style appraisal).

Borrowed mechanism: Keylime's measured-boot verifier does not trust the
final PCR *values* in a quote at face value. It takes the TCG event log
the agent presents, replays every PCR-extend operation, and checks that
the recomputed PCRs equal the quoted PCRs -- then a policy can be
evaluated over the *attested* log contents (which kernel/initrd/firmware
components were actually measured, in which order).

Supports both:
  1. Real Linux kernel securityfs TCG2 crypto-agile logs
     (``/sys/kernel/security/tpm0/binary_bios_measurements``):
     leading legacy SHA-1 ``TCG_PCClientPCREvent`` carrying
     ``Spec ID Event03`` (``TCG_EfiSpecIdEventStruct``) followed by
     ``TCG_PCR_EVENT2`` records with ``TPML_DIGEST_VALUES``.
  2. Compact synthetic test logs (optional ``TCG_PCClient`` header +
     ``TPM2B_DIGEST`` u16-prefixed events).

PCR extend (TPM2, per bank):  PCR_new = H_bank(PCR_old || event_digest)
All integers little-endian in the kernel log.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

# TPM_ALG_ID values we understand.
_ALG_SHA1 = 0x0004
_ALG_SHA256 = 0x000B
_ALG_SHA384 = 0x000C
_ALG_SHA512 = 0x000D
_ALG_SM3_256 = 0x0012

ALG_TO_HASHLIB = {
    _ALG_SHA1: "sha1",
    _ALG_SHA256: "sha256",
    _ALG_SHA384: "sha384",
    _ALG_SHA512: "sha512",
}
ALG_TO_DIGEST_SIZE = {
    _ALG_SHA1: 20,
    _ALG_SHA256: 32,
    _ALG_SHA384: 48,
    _ALG_SHA512: 64,
    _ALG_SM3_256: 32,
}

EV_NO_ACTION = 0x00000003
SPEC_ID_EVENT03_SIG = b"Spec ID Event03"
TCG_SIGNATURE = b"TCG_PCClientRequiredSignature\x00"


class EventLogParseError(ValueError):
    """Raised when a measured-boot log cannot be parsed."""


@dataclass(frozen=True)
class BootEvent:
    pcr_index: int
    event_type: int
    # digest bytes per bank, keyed by hashlib name (e.g. "sha256").
    digests: Dict[str, bytes] = field(default_factory=dict)
    event_data: bytes = b""


@dataclass(frozen=True)
class ReplayResult:
    pcrs: Dict[int, Dict[str, str]]  # pcr -> bank -> hex
    events_replayed: int
    mismatches: Dict[int, Dict[str, Dict[str, str]]]  # pcr -> bank -> {expected, replayed}


def _parse_spec_id_event03(data: bytes) -> Optional[Tuple[Dict[int, int], int]]:
    """Detect and parse a leading legacy SHA-1 TCG_PCClientPCREvent carrying
    ``Spec ID Event03`` (``TCG_EfiSpecIdEventStruct``).

    Returns (alg_id -> digest_size map, offset_after_header) or None if *data*
    does not begin with a Spec ID Event03 record.
    """
    # Legacy TCG_PCClientPCREvent header: pcrIndex(u32) + eventType(u32) + digest(20B) + eventSize(u32) = 32 bytes.
    if len(data) < 32 + 16:
        return None
    _pcr_idx, ev_type = struct.unpack_from("<II", data, 0)
    (ev_size,) = struct.unpack_from("<I", data, 28)
    if ev_type != EV_NO_ACTION:
        return None
    if not data[32 : 32 + len(SPEC_ID_EVENT03_SIG)].startswith(SPEC_ID_EVENT03_SIG):
        return None
    header_end = 32 + ev_size
    if header_end > len(data):
        raise EventLogParseError("truncated Spec ID Event03 header")

    # TCG_EfiSpecIdEventStruct:
    #   signature[16], platformClass u32, specVersionMinor u8, specVersionMajor u8,
    #   specErrata u8, uintnSize u8, numberOfAlgorithms u32,
    #   digestSizes[numberOfAlgorithms] of (algorithmId u16, digestSize u16),
    #   vendorInfoSize u8, vendorInfo[vendorInfoSize]
    off = 32 + 16
    if off + 4 + 4 + 4 > header_end:
        raise EventLogParseError("truncated TCG_EfiSpecIdEventStruct")
    off += 4  # platformClass
    off += 4  # specVersionMinor/Major/Errata/uintnSize
    (num_algs,) = struct.unpack_from("<I", data, off)
    off += 4
    alg_sizes: Dict[int, int] = dict(ALG_TO_DIGEST_SIZE)
    for _ in range(num_algs):
        if off + 4 > header_end:
            raise EventLogParseError("truncated digestSizes in Spec ID Event03")
        alg_id, dsize = struct.unpack_from("<HH", data, off)
        off += 4
        if dsize == 0:
            raise EventLogParseError(f"invalid zero digest size for alg 0x{alg_id:04x}")
        alg_sizes[alg_id] = dsize
    if off + 1 > header_end:
        raise EventLogParseError("truncated vendorInfoSize in Spec ID Event03")
    vendor_size = data[off]
    off += 1 + vendor_size
    if off > header_end:
        raise EventLogParseError("truncated vendorInfo in Spec ID Event03")
    return alg_sizes, header_end


def _parse_crypto_agile_events(data: bytes, alg_sizes: Dict[int, int], off: int) -> List[BootEvent]:
    """Parse standard TCG_PCR_EVENT2 records following a Spec ID Event03 header."""
    events: List[BootEvent] = []
    while off < len(data):
        if off + 12 > len(data):
            raise EventLogParseError(f"truncated TCG_PCR_EVENT2 header at offset {off}")
        pcr_index, event_type, digest_count = struct.unpack_from("<III", data, off)
        off += 12
        if digest_count > 32:
            raise EventLogParseError(f"implausible digest count {digest_count} at offset {off - 4}")
        digests: Dict[str, bytes] = {}
        for _ in range(digest_count):
            if off + 2 > len(data):
                raise EventLogParseError(f"truncated digest algorithm id at offset {off}")
            (alg_id,) = struct.unpack_from("<H", data, off)
            off += 2
            dsize = alg_sizes.get(alg_id)
            if dsize is None:
                raise EventLogParseError(f"unknown TPM hash algorithm 0x{alg_id:04x} at offset {off - 2}")
            if off + dsize > len(data):
                raise EventLogParseError(f"truncated digest bytes for alg 0x{alg_id:04x} at offset {off}")
            raw_digest = data[off : off + dsize]
            off += dsize
            name = ALG_TO_HASHLIB.get(alg_id)
            if name is not None:
                digests[name] = raw_digest
        if off + 4 > len(data):
            raise EventLogParseError(f"truncated event size at offset {off}")
        (event_size,) = struct.unpack_from("<I", data, off)
        off += 4
        if off + event_size > len(data):
            raise EventLogParseError(f"truncated event data at offset {off} (need {event_size}, have {len(data) - off})")
        event_data = data[off : off + event_size]
        off += event_size
        events.append(
            BootEvent(pcr_index=pcr_index, event_type=event_type, digests=digests, event_data=event_data)
        )
    return events


def _parse_header(data: bytes) -> Tuple[List[Tuple[int, int]], int]:
    """Return (algorithms, offset_after_header). Supports compact synthetic logs."""
    if not data.startswith(b"TCG_PCClient"):
        return [(_ALG_SHA256, 32)], 0
    off = 16  # signature[16]
    if len(data) < off + 4 + 4 + 4:
        raise EventLogParseError("truncated TCG header")
    off += 4  # platformClass
    off += 4  # specVersionMinor/Major/Errata/uintnSize
    (num_algs,) = struct.unpack_from("<I", data, off)
    off += 4
    algorithms: List[Tuple[int, int]] = []
    for _ in range(num_algs):
        if off + 4 > len(data):
            raise EventLogParseError("truncated algorithm list in TCG header")
        alg_id, digest_size = struct.unpack_from("<HH", data, off)
        off += 4
        algorithms.append((alg_id, digest_size))
    if off + 1 > len(data):
        raise EventLogParseError("truncated vendorInfoSize in TCG header")
    vendor_size = data[off]
    off += 1 + vendor_size
    if off > len(data):
        raise EventLogParseError("truncated vendorInfo in TCG header")
    if not algorithms:
        algorithms = [(_ALG_SHA256, 32)]
    return algorithms, off


def parse_tcg2_event_log(data: bytes) -> List[BootEvent]:
    """Parse a TPM2 measured-boot event log into BootEvent records.

    Handles real Linux securityfs logs (leading legacy SHA-1 ``Spec ID Event03``
    + crypto-agile ``TCG_PCR_EVENT2`` records) as well as compact synthetic logs.
    """
    if not data:
        raise EventLogParseError("empty event log")

    spec_id = _parse_spec_id_event03(data)
    if spec_id is not None:
        alg_sizes, off = spec_id
        return _parse_crypto_agile_events(data, alg_sizes, off)

    algorithms, off = _parse_header(data)
    events: List[BootEvent] = []
    total_digest = sum(size for _, size in algorithms)
    while off < len(data):
        if off + 8 > len(data):
            raise EventLogParseError(f"truncated event header at offset {off}")
        pcr_index, event_type = struct.unpack_from("<II", data, off)
        off += 8
        if off + 2 > len(data):
            raise EventLogParseError("truncated digest size")
        (digest_size,) = struct.unpack_from("<H", data, off)
        off += 2
        if digest_size != total_digest:
            if digest_size == 20 and len(algorithms) == 1 and algorithms[0][0] == _ALG_SHA256:
                raise EventLogParseError(
                    "sha1-sized digest in declared sha256 log; refusing ambiguous replay"
                )
        if off + digest_size > len(data):
            raise EventLogParseError("truncated event digest")
        raw_digest = data[off : off + digest_size]
        off += digest_size
        if off + 4 > len(data):
            raise EventLogParseError("truncated event size")
        (event_size,) = struct.unpack_from("<I", data, off)
        off += 4
        if off + event_size > len(data):
            raise EventLogParseError("truncated event data")
        event_data = data[off : off + event_size]
        off += event_size

        digests: Dict[str, bytes] = {}
        cursor = 0
        for alg_id, size in algorithms:
            name = ALG_TO_HASHLIB.get(alg_id)
            if name is not None and cursor + size <= len(raw_digest):
                digests[name] = raw_digest[cursor : cursor + size]
            cursor += size
        if not digests and raw_digest:
            digests["sha256"] = raw_digest[:32]
        events.append(
            BootEvent(pcr_index=pcr_index, event_type=event_type, digests=digests, event_data=event_data)
        )
    return events


def replay_pcrs(events: List[BootEvent], initial: Optional[Dict[int, Dict[str, str]]] = None) -> Dict[int, Dict[str, str]]:
    """Recompute PCR values by replaying extends from the all-zero state.

    Per TCG PC Client PFP, EV_NO_ACTION (0x00000003) records carrying all-zero
    digests (e.g. StartupLocality / Spec ID metadata) do not extend PCRs.
    """
    state: Dict[int, Dict[str, bytes]] = {}
    if initial:
        for pcr, banks in initial.items():
            state[int(pcr)] = {bank: bytes.fromhex(value) for bank, value in banks.items()}

    for event in events:
        if event.event_type == EV_NO_ACTION and (
            not event.digests or all(d == b"\x00" * len(d) for d in event.digests.values())
        ):
            continue
        pcr_banks = state.setdefault(event.pcr_index, {})
        for bank, digest in event.digests.items():
            if bank not in hashlib.algorithms_available:
                continue
            current = pcr_banks.get(bank, b"\x00" * len(digest))
            pcr_banks[bank] = hashlib.new(bank, current + digest).digest()

    return {pcr: {bank: val.hex() for bank, val in banks.items()} for pcr, banks in state.items()}


def verify_replay(
    events: List[BootEvent],
    quoted_pcrs: Dict[Any, Any],
    *,
    banks: Optional[List[str]] = None,
) -> ReplayResult:
    """Replay *events* and compare every quoted PCR bank against the result.

    ``quoted_pcrs`` may be either ``{pcr_index: hex_digest}`` (assumed sha256,
    matching Arda's existing ``tpm_pcr_quote.pcr_values`` shape) or
    ``{pcr_index: {bank: hex_digest}}``.
    """
    replayed = replay_pcrs(events)
    mismatches: Dict[int, Dict[str, Dict[str, str]]] = {}

    for raw_pcr, quoted in (quoted_pcrs or {}).items():
        pcr = int(raw_pcr)
        expected_banks: Dict[str, str] = (
            {"sha256": str(quoted).lower()}
            if isinstance(quoted, str)
            else {str(b).lower(): str(v).lower() for b, v in quoted.items()}
        )
        for bank, expected_hex in expected_banks.items():
            if banks and bank not in banks:
                continue
            actual_hex = replayed.get(pcr, {}).get(bank)
            if actual_hex is None:
                # A PCR with zero extends in the log has value 00..00.
                actual_hex = "00" * (len(expected_hex) // 2)
            if actual_hex != expected_hex:
                mismatches.setdefault(pcr, {})[bank] = {
                    "expected": expected_hex,
                    "replayed": actual_hex,
                }

    return ReplayResult(pcrs=replayed, events_replayed=len(events), mismatches=mismatches)
