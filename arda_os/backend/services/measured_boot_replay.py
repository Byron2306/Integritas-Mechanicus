"""Measured-boot log parsing and PCR replay (Keylime-style appraisal).

Borrowed mechanism: Keylime's measured-boot verifier does not trust the
final PCR *values* in a quote at face value. It takes the TCG event log
the agent presents, replays every PCR-extend operation, and checks that
the recomputed PCRs equal the quoted PCRs -- then a policy can be
evaluated over the *attested* log contents (which kernel/initrd/firmware
components were actually measured, in which order).

Arda previously compared final PCR hex strings against a baseline dict
and its ``boot_eventlog_reader`` returned synthetic records even when the
real log file existed. This module implements the real thing for the
kernel's ``/sys/kernel/security/tpm0/binary_bios_measurements`` format
(TCG PC Client TPM2 event log).

PCR extend (TPM2, per bank):  PCR_new = H_bank(PCR_old || event_digest)
See TCG PC Client Platform Firmware Profile, "PCR Event Log" format:
  - optional header: signature[16], platformClass u32,
    specVersionMinor u8, specVersionMajor u8, specErrata u8, uintnSize u8,
    numberOfAlgorithms u32, {algorithmId u16, digestSize u16}[],
    vendorInfoSize u8, vendorInfo[]
  - events (TCG_PCR_EVENT2): pcrIndex u32, eventType u32,
    digest TPM2B_DIGEST (u16 size + bytes), eventSize u32, event[]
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

ALG_TO_HASHLIB = {
    _ALG_SHA1: "sha1",
    _ALG_SHA256: "sha256",
    _ALG_SHA384: "sha384",
    _ALG_SHA512: "sha512",
}
ALG_TO_DIGEST_SIZE = {_ALG_SHA1: 20, _ALG_SHA256: 32, _ALG_SHA384: 48, _ALG_SHA512: 64}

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


def _parse_header(data: bytes) -> Tuple[List[Tuple[int, int]], int]:
    """Return (algorithms, offset_after_header). Supports headerless logs."""
    # Kernel securityfs logs carry a 16-byte signature field whose content
    # begins "TCG_PCClient" (the full constant is longer than the field).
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

    The digest field is a TPM2B_DIGEST whose payload concatenates one
    digest per active bank, in header order. A single-bank sha256 log
    (the common securityfs case) yields ``digests={"sha256": ...}``.
    """
    if not data:
        raise EventLogParseError("empty event log")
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
            # Be liberal: accept the declared size and split what is there.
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
    """Recompute PCR values by replaying extends from the all-zero state."""
    state: Dict[int, Dict[str, bytes]] = {}
    if initial:
        for pcr, banks in initial.items():
            state[int(pcr)] = {bank: bytes.fromhex(value) for bank, value in banks.items()}
    for event in events:
        banks = state.setdefault(event.pcr_index, {})
        for bank_name, digest in event.digests.items():
            current = banks.get(bank_name)
            if current is None:
                current = b"\x00" * hashlib.new(bank_name).digest_size
            banks[bank_name] = hashlib.new(bank_name, current + digest).digest()
    return {pcr: {bank: value.hex() for bank, value in banks.items()} for pcr, banks in state.items()}


def verify_replay(
    events: List[BootEvent],
    quoted_pcrs: Dict[Any, Any],
    banks: Optional[List[str]] = None,
) -> ReplayResult:
    """Replay *events* and compare against quoted PCR values.

    ``quoted_pcrs`` accepts ``{pcr: hex}`` (single-bank sha256 assumed)
    or ``{pcr: {bank: hex}}``. Returns mismatches for banks present in
    both the replay and the quote. A PCR present in the quote but with
    no replayed events is reported as a mismatch (expected-vs-missing),
    because a real TPM measure must appear in the log.
    """
    replayed = replay_pcrs(events)
    normalized: Dict[int, Dict[str, str]] = {}
    for pcr, value in quoted_pcrs.items():
        if isinstance(value, dict):
            normalized[int(pcr)] = {str(b).lower(): str(v).lower() for b, v in value.items()}
        else:
            normalized[int(pcr)] = {"sha256": str(value).lower()}

    mismatches: Dict[int, Dict[str, Dict[str, str]]] = {}
    wanted_banks = set(banks) if banks else None
    for pcr, bank_map in normalized.items():
        replay_banks = replayed.get(pcr, {})
        for bank, expected in bank_map.items():
            if wanted_banks is not None and bank not in wanted_banks:
                continue
            actual = replay_banks.get(bank, "")
            if actual != expected:
                mismatches.setdefault(pcr, {})[bank] = {"expected": expected, "replayed": actual}
    return ReplayResult(pcrs=replayed, events_replayed=len(events), mismatches=mismatches)


def read_securityfs_event_log(path: str = "/sys/kernel/security/tpm0/binary_bios_measurements") -> bytes:
    with open(path, "rb") as handle:
        return handle.read()
