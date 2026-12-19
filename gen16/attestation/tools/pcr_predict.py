#!/usr/bin/env python3
"""Predict PCRs 4/8/9 after a kernel/grub/initrd update, so the update can be pre-approved before the reboot.

Read-only. Needs the current TCG event log as YAML from tpm2_eventlog (reading
/sys/kernel/security/tpm0/binary_bios_measurements needs root; ROLLOUT.md U-1 captures it into a log dir) and the
current PCR values (tpm2_pcrread sha256:4,8,9 output, or JSON {"4": "...", ...}).

How each PCR is predicted (replaying the log with substituted events):
  PCR 4  EV_EFI_BOOT_SERVICES_APPLICATION digests are the Authenticode SHA-256 of the PE image (shim, grub, kernel
         EFI stub).  --pe OLD=NEW replaces the event whose digest == authenticode(OLD) with authenticode(NEW).
  PCR 9  GRUB measures every file it reads (kernel, initrd, grub.cfg, modules) as sha256(file).
         --file OLD=NEW replaces the event(s) whose digest == sha256(OLD) with sha256(NEW).
  PCR 8  GRUB measures each executed command and the kernel command line as sha256(string).
         --sub OLD=NEW rewrites the text of every PCR 8 EV_IPL string event and re-hashes it (e.g.
         --sub vmlinuz-6.12.57+deb13-amd64=vmlinuz-6.12.63+deb13-amd64). A changed grub.cfg can also change which
         commands run; if it does the prediction will not match after reboot and the gate fails closed (re-baseline).

Safety checks (refuses to emit a candidate otherwise):
  * replaying the UNMODIFIED log must equal the current PCR values for every predicted PCR;
  * every PCR 8 string event must re-hash to its recorded digest (so the string convention is known);
  * every --pe/--file/--sub must match at least one event (no silent no-op substitutions).

Usage:
  pcr_predict.py predict --eventlog LOG.yaml --current-pcrs PCRREAD.txt --candidate-id kernel-6.12.63 \
      --reason "..." --pe /boot/vmlinuz-OLD=/boot/vmlinuz-NEW --file /boot/vmlinuz-OLD=/boot/vmlinuz-NEW \
      --file /boot/initrd.img-OLD=/boot/initrd.img-NEW --file /boot/grub/grub.cfg=/path/to/new/grub.cfg \
      --sub 6.12.57+deb13-amd64=6.12.63+deb13-amd64 [--pcrs 4,8,9] [--days 7] --out candidate.json
  pcr_predict.py approve --policy CURRENT_POLICY.json --candidate candidate.json --approved-by byron --out NEW_POLICY.json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

ZERO = "0" * 64
STRING_EVENT_TYPES = {"EV_IPL"}
PE_EVENT_TYPES = {"EV_EFI_BOOT_SERVICES_APPLICATION", "EV_EFI_BOOT_SERVICES_DRIVER", "EV_EFI_RUNTIME_SERVICES_DRIVER"}


class PredictError(RuntimeError):
    pass


# ----------------------------------------------------------------------------- Authenticode (PE/COFF image hash)
def pe_authenticode_sha256(data: bytes) -> str:
    """Authenticode SHA-256 of a PE/COFF image, as UEFI LoadImage measures it into PCR 4 (Microsoft PE spec,
    'Calculating the PE Image Hash'): headers minus CheckSum and the Certificate Table entry, sections in file order
    by PointerToRawData, then any trailing data outside the attribute certificate table."""
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise PredictError("not a PE image (no MZ)")
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe:pe + 4] != b"PE\0\0":
        raise PredictError("not a PE image (no PE signature)")
    coff = pe + 4
    number_of_sections = struct.unpack_from("<H", data, coff + 2)[0]
    size_of_optional = struct.unpack_from("<H", data, coff + 16)[0]
    opt = coff + 20
    magic = struct.unpack_from("<H", data, opt)[0]
    if magic == 0x10B:
        dd_base = opt + 96
    elif magic == 0x20B:
        dd_base = opt + 112
    else:
        raise PredictError(f"unknown optional header magic {magic:#x}")
    checksum_off = opt + 64
    size_of_headers = struct.unpack_from("<I", data, opt + 60)[0]
    num_dirs = struct.unpack_from("<I", data, dd_base - 4)[0]
    cert_entry = dd_base + 4 * 8
    cert_off, cert_size = (0, 0)
    if num_dirs > 4:
        cert_off, cert_size = struct.unpack_from("<II", data, cert_entry)
    h = hashlib.sha256()
    h.update(data[:checksum_off])
    if num_dirs > 4:
        h.update(data[checksum_off + 4:cert_entry])
        h.update(data[cert_entry + 8:size_of_headers])
    else:
        h.update(data[checksum_off + 4:size_of_headers])
    sec_table = opt + size_of_optional
    sections = []
    for i in range(number_of_sections):
        base = sec_table + 40 * i
        size_raw, ptr_raw = struct.unpack_from("<II", data, base + 16)
        if size_raw:
            sections.append((ptr_raw, size_raw))
    sum_of_bytes = size_of_headers
    for ptr_raw, size_raw in sorted(sections):
        h.update(data[ptr_raw:ptr_raw + size_raw])
        sum_of_bytes += size_raw
    file_size = len(data)
    if file_size > sum_of_bytes:
        extra_end = file_size - cert_size if cert_size and cert_off + cert_size <= file_size else file_size
        if extra_end > sum_of_bytes:
            h.update(data[sum_of_bytes:extra_end])
    return h.hexdigest()


# ----------------------------------------------------------------------------- event log + PCR value parsing
def load_eventlog(path: str) -> List[Dict[str, Any]]:
    text = Path(path).read_text(encoding="utf-8", errors="replace")
    try:
        doc = json.loads(text)
    except ValueError:
        try:
            import yaml  # type: ignore
        except ImportError as error:
            raise PredictError("PyYAML needed for tpm2_eventlog YAML (or pass JSON)") from error
        doc = yaml.safe_load(text)
    events = doc.get("events") if isinstance(doc, dict) else doc
    if not isinstance(events, list):
        raise PredictError("event log has no events list")
    return events


def event_digest(event: Dict[str, Any], bank: str = "sha256") -> Optional[str]:
    for entry in event.get("Digests") or ():
        if str(entry.get("AlgorithmId", "")).lower() == bank:
            return str(entry.get("Digest", "")).lower().removeprefix("0x")
    return None


def event_string(event: Dict[str, Any]) -> Optional[str]:
    body = event.get("Event")
    if isinstance(body, dict) and isinstance(body.get("String"), str):
        return body["String"]
    if isinstance(body, str):
        return body
    return None


def parse_pcr_values(path: str) -> Dict[str, str]:
    text = Path(path).read_text(encoding="utf-8")
    try:
        raw = json.loads(text)
        raw = raw.get("pcrs", raw)
        return {str(int(k)): str(v).lower().removeprefix("0x") for k, v in raw.items()}
    except ValueError:
        pass
    values = {}
    for line in text.splitlines():
        match = re.match(r"\s*(\d+)\s*:\s*(?:0x)?([0-9A-Fa-f]{64})\s*$", line)
        if match:
            values[str(int(match.group(1)))] = match.group(2).lower()
    if not values:
        raise PredictError(f"no PCR values found in {path}")
    return values


def replay(events: List[Dict[str, Any]], pcrs: List[int], bank: str = "sha256") -> Dict[str, str]:
    state = {p: bytes(32) for p in pcrs}
    for event in events:
        index = int(event.get("PCRIndex", -1))
        if index not in state or event.get("EventType") == "EV_NO_ACTION":
            continue
        digest = event_digest(event, bank)
        if digest is None:
            raise PredictError(f"event {event.get('EventNum')} has no {bank} digest")
        state[index] = hashlib.sha256(state[index] + bytes.fromhex(digest)).digest()
    return {str(p): v.hex() for p, v in state.items()}


def _string_convention(events: List[Dict[str, Any]]) -> str:
    seen = set()
    for event in events:
        if int(event.get("PCRIndex", -1)) != 8 or event.get("EventType") not in STRING_EVENT_TYPES:
            continue
        text = event_string(event)
        digest = event_digest(event)
        if text is None or digest is None:
            continue
        raw = text.encode("utf-8")
        if hashlib.sha256(raw).hexdigest() == digest:
            seen.add("plain")
        elif hashlib.sha256(raw + b"\0").hexdigest() == digest:
            seen.add("nul")
        elif hashlib.sha256(raw.rstrip(b"\0")).hexdigest() == digest:
            seen.add("plain")
        else:
            raise PredictError(f"PCR 8 event {event.get('EventNum')} does not re-hash to its digest; refuse to predict")
    if len(seen) > 1:
        raise PredictError("mixed PCR 8 string conventions")
    return seen.pop() if seen else "plain"


def _split_pair(text: str) -> Tuple[str, str]:
    if "=" not in text:
        raise PredictError(f"expected OLD=NEW, got {text!r}")
    old, new = text.split("=", 1)
    return old, new


def predict(
    events: List[Dict[str, Any]],
    current: Dict[str, str],
    *,
    pcrs: List[int],
    pe: List[Tuple[bytes, bytes]] = (),
    files: List[Tuple[bytes, bytes]] = (),
    subs: List[Tuple[str, str]] = (),
) -> Dict[str, Any]:
    baseline_replay = replay(events, pcrs)
    for p in pcrs:
        key = str(p)
        if current.get(key) != baseline_replay[key]:
            raise PredictError(f"replay of the current log does not reproduce PCR {key} "
                               f"(replay {baseline_replay[key][:16]}…, live {str(current.get(key))[:16]}…); refuse")
    convention = _string_convention(events)
    modified = [dict(e, Digests=[dict(d) for d in e.get("Digests") or ()]) for e in events]
    applied: List[Dict[str, Any]] = []

    def set_digest(event: Dict[str, Any], new_hex: str) -> None:
        for entry in event["Digests"]:
            if str(entry.get("AlgorithmId", "")).lower() == "sha256":
                entry["Digest"] = new_hex

    for old_data, new_data in pe:
        old_hash, new_hash = pe_authenticode_sha256(old_data), pe_authenticode_sha256(new_data)
        hits = [e for e in modified if int(e.get("PCRIndex", -1)) == 4 and e.get("EventType") in PE_EVENT_TYPES
                and event_digest(e) == old_hash]
        if not hits:
            raise PredictError(f"--pe: no PCR 4 image event with authenticode {old_hash[:16]}…")
        for e in hits:
            set_digest(e, new_hash)
        applied.append({"kind": "pe", "pcr": 4, "events": [e.get("EventNum") for e in hits],
                        "old_authenticode": old_hash, "new_authenticode": new_hash})
    for old_data, new_data in files:
        old_hash, new_hash = hashlib.sha256(old_data).hexdigest(), hashlib.sha256(new_data).hexdigest()
        hits = [e for e in modified if int(e.get("PCRIndex", -1)) in (8, 9) and event_digest(e) == old_hash]
        if not hits:
            raise PredictError(f"--file: no PCR 8/9 event with sha256 {old_hash[:16]}…")
        for e in hits:
            set_digest(e, new_hash)
        applied.append({"kind": "file", "pcrs": sorted({int(e["PCRIndex"]) for e in hits}),
                        "events": [e.get("EventNum") for e in hits], "old_sha256": old_hash, "new_sha256": new_hash})
    for old_text, new_text in subs:
        hits = []
        for e in modified:
            if int(e.get("PCRIndex", -1)) != 8 or e.get("EventType") not in STRING_EVENT_TYPES:
                continue
            text = event_string(e)
            if text is None or old_text not in text:
                continue
            new_string = text.replace(old_text, new_text)
            raw = new_string.encode("utf-8")
            set_digest(e, hashlib.sha256(raw + (b"\0" if convention == "nul" else b"")).hexdigest())
            e["Event"] = {"String": new_string}
            hits.append(e.get("EventNum"))
        if not hits:
            raise PredictError(f"--sub: {old_text!r} not found in any PCR 8 string event")
        applied.append({"kind": "sub", "pcr": 8, "events": hits, "old": old_text, "new": new_text})

    predicted = replay(modified, pcrs)
    return {
        "current": {str(p): current[str(p)] for p in pcrs},
        "predicted": predicted,
        "changed_pcrs": [str(p) for p in pcrs if predicted[str(p)] != current[str(p)]],
        "string_convention": convention,
        "substitutions": applied,
        "replay_matches_current": True,
    }


def build_candidate(result: Dict[str, Any], *, candidate_id: str, reason: str, days: int,
                    eventlog_sha256: str, now: Optional[datetime] = None) -> Dict[str, Any]:
    current = (now or datetime.now(timezone.utc)).astimezone(timezone.utc).replace(microsecond=0)
    return {
        "candidate_id": candidate_id,
        "reason": reason,
        "created_at": current.isoformat().replace("+00:00", "Z"),
        "not_after": (current + timedelta(days=days)).isoformat().replace("+00:00", "Z"),
        "pcrs": dict(result["predicted"]),
        "source": {
            "tool": "gen16/attestation/tools/pcr_predict.py",
            "eventlog_sha256": eventlog_sha256,
            "current_pcrs": result["current"],
            "changed_pcrs": result["changed_pcrs"],
            "string_convention": result["string_convention"],
            "substitutions": result["substitutions"],
        },
    }


def _cmd_predict(args: argparse.Namespace) -> int:
    pcrs = [int(x) for x in args.pcrs.split(",")]
    events = load_eventlog(args.eventlog)
    current = parse_pcr_values(args.current_pcrs)
    pe = [(Path(o).read_bytes(), Path(n).read_bytes()) for o, n in map(_split_pair, args.pe)]
    files = [(Path(o).read_bytes(), Path(n).read_bytes()) for o, n in map(_split_pair, args.file)]
    subs = [_split_pair(s) for s in args.sub]
    result = predict(events, current, pcrs=pcrs, pe=pe, files=files, subs=subs)
    candidate = build_candidate(result, candidate_id=args.candidate_id, reason=args.reason, days=args.days,
                                eventlog_sha256=hashlib.sha256(Path(args.eventlog).read_bytes()).hexdigest())
    Path(args.out).write_text(json.dumps(candidate, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"ok": True, "out": args.out, "changed_pcrs": result["changed_pcrs"],
                      "predicted": result["predicted"]}, indent=2))
    return 0


def _cmd_approve(args: argparse.Namespace) -> int:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "patched"))
    import pcr_policy  # noqa: E402

    policy = json.loads(Path(args.policy).read_text(encoding="utf-8"))
    candidate = json.loads(Path(args.candidate).read_text(encoding="utf-8"))
    candidate["approved_by"] = args.approved_by
    candidate["approved_at"] = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    updated = pcr_policy.prune_expired(pcr_policy.add_candidate(policy, candidate))
    pcr_policy.parse_policy(updated)
    Path(args.out).write_text(json.dumps(updated, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"ok": True, "out": args.out, "candidate_id": candidate["candidate_id"],
                      "not_after": candidate["not_after"],
                      "pre_approved": [c["candidate_id"] for c in updated["pre_approved"]]}, indent=2))
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("predict")
    p.add_argument("--eventlog", required=True)
    p.add_argument("--current-pcrs", required=True)
    p.add_argument("--candidate-id", required=True)
    p.add_argument("--reason", required=True)
    p.add_argument("--pe", action="append", default=[])
    p.add_argument("--file", action="append", default=[])
    p.add_argument("--sub", action="append", default=[])
    p.add_argument("--pcrs", default="4,8,9")
    p.add_argument("--days", type=int, default=7)
    p.add_argument("--out", required=True)
    a = sub.add_parser("approve")
    a.add_argument("--policy", required=True)
    a.add_argument("--candidate", required=True)
    a.add_argument("--approved-by", required=True)
    a.add_argument("--out", required=True)
    args = parser.parse_args(argv)
    try:
        return _cmd_predict(args) if args.cmd == "predict" else _cmd_approve(args)
    except PredictError as error:
        print(json.dumps({"ok": False, "error": str(error)}))
        return 2


if __name__ == "__main__":
    sys.exit(main())
