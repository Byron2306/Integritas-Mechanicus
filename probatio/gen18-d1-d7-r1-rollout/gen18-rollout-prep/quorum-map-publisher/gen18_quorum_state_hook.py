#!/usr/bin/env python3
"""Post-quorum hook for arda-quorum-routine.service (Wave 2 Gen18 ABI state writer).

Reads live arda-grade JSON (offline, 0 spend), builds a gate JSON compatible with
arda_quorum_state_writer.py, invokes it, verifies the 56-byte struct arda_quorum_state_v1
against libarda_gen18_abi.so when present, and atomically writes:
  /var/lib/arda/gen18/quorum_state_v1.bin
  /var/lib/arda/gen18/quorum_state_v1.json

Then publishes the exact same 56 bytes into the pinned Gen 18 BPF map
/sys/fs/bpf/arda/arda_quorum_state_map (key u32 0) via
`arda_quorum_state_writer.py publish --bin ... --apply`, which BEAST X6/X7 read.
Before the Wave 1 cutover pins that map, publish reports map_pin_missing and exits 0,
so this routine hook never breaks. The publish result is recorded in the receipt
(quorum_state_v1.json -> map_publish). This hook never changes its own exit status
because of publishing (it is an ExecStartPost of arda-quorum-routine.service).
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict

OUT_DIR = Path(os.environ.get("ARDA_GEN18_STATE_DIR", "/var/lib/arda/gen18"))
WRITER = Path("/usr/local/libexec/arda/foedus/gen18/arda_quorum_state_writer.py")
BRIDGE_DIR = Path("/usr/local/libexec/arda/foedus/gen18/r24")
MAP_PIN = os.environ.get("ARDA_GEN18_QUORUM_MAP_PIN", "/sys/fs/bpf/arda/arda_quorum_state_map")
BPFTOOL = os.environ.get("ARDA_GEN18_BPFTOOL") or None
PUBLISH_TIMEOUT_S = 60


def _atomic_write_bytes(path: Path, data: bytes, mode: int = 0o640) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".tmp-")
    try:
        os.write(fd, data)
        os.fsync(fd)
        os.close(fd)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except Exception:
        try:
            os.close(fd)
        except Exception:
            pass
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def _approval_count(qs) -> int:
    """Live quorum_shadow.approvals is a LIST of witness ids; approvals_count is the int."""
    ac = qs.get("approvals_count")
    if isinstance(ac, int) and not isinstance(ac, bool):
        return ac
    ap = qs.get("approvals")
    if isinstance(ap, (list, tuple)):
        return len(ap)
    if isinstance(ap, int) and not isinstance(ap, bool):
        return ap
    return 0


def _publish_to_map(bin_path: Path) -> Dict[str, Any]:
    """Publish bin_path (56 bytes) into the pinned quorum map with --apply (never --require-pin)."""
    cmd = [sys.executable, "-B", str(WRITER), "publish", "--bin", str(bin_path),
           "--apply", "--map-pin", MAP_PIN]
    if BPFTOOL:
        cmd += ["--bpftool", BPFTOOL]
    try:
        pr = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=PUBLISH_TIMEOUT_S)
    except subprocess.TimeoutExpired:
        return {"map_updated": False, "reason": f"publish_timeout:{PUBLISH_TIMEOUT_S}s", "publish_rc": None}
    except OSError as exc:
        return {"map_updated": False, "reason": f"publish_os_error:{exc.__class__.__name__}", "publish_rc": None}
    try:
        out = json.loads(pr.stdout) if pr.stdout.strip() else {}
    except json.JSONDecodeError:
        out = {"raw_stdout": pr.stdout.strip()[:1000]}
    if not isinstance(out, dict):
        out = {"raw_stdout": str(out)[:1000]}
    out["publish_rc"] = pr.returncode
    if pr.stderr.strip():
        out["publish_stderr"] = pr.stderr.strip()[:1000]
    return out


def main() -> int:
    boot_id = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
    proc = subprocess.run(["arda-grade"], capture_output=True, text=True, check=False)
    if proc.returncode != 0 or not proc.stdout.strip():
        print(f"WARN: arda-grade exited rc={proc.returncode}; skipping Gen18 quorum state update", file=sys.stderr)
        return 0
    grade = json.loads(proc.stdout)
    qs = grade.get("quorum_shadow") or {}
    approvals = _approval_count(qs)
    outcome = str(qs.get("outcome") or "unknown")
    quorum_ok = bool(outcome == "green" and approvals >= 2)
    gen = int(grade.get("active_generation") or 0)
    if gen <= 0:
        gen = 18

    now_ns = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
    updated_ns = now_ns
    expires_ns = now_ns + 900 * 1_000_000_000
    max_vote_age_s = int(qs.get("max_vote_age_s") or 0)

    gate_payload = {
        "ok": quorum_ok,
        "outcome": outcome,
        "quorum_ok": quorum_ok,
        "approvals": approvals,
        "approvals_count": approvals,
        "boot_id": boot_id,
        "active_generation": gen,
        "max_vote_age_s": max_vote_age_s,
        "manifest_id": grade.get("active_manifest_id"),
    }

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
        json.dump(gate_payload, tf)
        gate_path = tf.name

    try:
        ev = subprocess.run(
            [
                sys.executable, "-B", str(WRITER), "evaluate",
                "--gate-json", gate_path,
                "--expected-boot-id", boot_id,
                "--expected-generation", str(gen),
                "--now-ns", str(now_ns),
                "--updated-ns", str(updated_ns),
                "--expires-ns", str(expires_ns),
                "--max-vote-age-s", str(max_vote_age_s),
            ],
            capture_output=True, text=True, check=False,
        )
    finally:
        if os.path.exists(gate_path):
            os.unlink(gate_path)

    writer_out = None
    if ev.stdout.strip():
        try:
            writer_out = json.loads(ev.stdout)
        except json.JSONDecodeError:
            writer_out = {"raw_stdout": ev.stdout.strip()}

    abi_ok = None
    abi_rc = None
    abi_reason = "BRIDGE_NOT_INSTALLED"
    raw_bytes = None
    if (BRIDGE_DIR / "beast_crystal_r24c.py").is_file():
        sys.path.insert(0, str(BRIDGE_DIR))
        import beast_crystal_r24c as br  # type: ignore
        st = br.QuorumStateV1(
            updated_boottime_ns=updated_ns,
            expires_boottime_ns=expires_ns,
            active_generation=gen,
            boot_id=boot_id,
            abi_version=1,
            quorum_ok=1 if quorum_ok else 0,
            approvals_count=approvals,
            max_vote_age_s=max_vote_age_s,
        )
        raw_bytes = st.to_bytes()
        if (BRIDGE_DIR / "libarda_gen18_abi.so").is_file():
            abi = br.QuorumStateABI(BRIDGE_DIR / "libarda_gen18_abi.so")
            abi_ok, abi_rc, abi_reason = abi.verify_bytes(
                raw_bytes, now_ns=now_ns, expected_generation=gen, expected_boot_id=boot_id
            )

    payload_source = "r24c_bridge" if raw_bytes is not None else None
    no_payload_reason = "no_payload"
    writer_hex = writer_out.get("payload_hex") if isinstance(writer_out, dict) else None
    bridge_matches_writer = None
    if raw_bytes is not None and isinstance(writer_hex, str):
        bridge_matches_writer = raw_bytes.hex() == writer_hex.strip().lower()
    if raw_bytes is None and WRITER.is_file():
        # Fallback when the R24C bridge is absent: pack the hook's own fields with the
        # writer's <5Q4I packer (NOT the writer's evaluate payload, which is derived from a
        # gate JSON lacking decision/distinct_domains and would always be quorum_ok=0).
        try:
            sys.path.insert(0, str(WRITER.parent))
            import arda_quorum_state_writer as qw  # type: ignore
            raw_bytes = qw.pack_quorum_state_v1(
                updated_boottime_ns=updated_ns,
                expires_boottime_ns=expires_ns,
                active_generation=gen,
                boot_id=boot_id,
                quorum_ok=quorum_ok,
                approvals_count=approvals,
                max_vote_age_s=max_vote_age_s,
            )
            payload_source = "writer_packer"
        except Exception as exc:
            raw_bytes = None
            no_payload_reason = f"writer_packer_failed:{exc.__class__.__name__}"

    map_publish: Dict[str, Any] = {"map_updated": False, "reason": no_payload_reason}
    if raw_bytes is not None:
        if len(raw_bytes) != 56:
            map_publish = {"map_updated": False, "reason": f"invalid_payload_size:{len(raw_bytes)}!=56"}
        else:
            bin_path = OUT_DIR / "quorum_state_v1.bin"
            _atomic_write_bytes(bin_path, raw_bytes, 0o640)
            try:
                map_publish = _publish_to_map(bin_path)
            except Exception as exc:  # never let publishing break the routine hook
                map_publish = {"map_updated": False, "reason": f"publish_exception:{exc.__class__.__name__}"}

    receipt = {
        "schema": "arda.gen18.quorum_state_hook_receipt.v1",
        "boot_id": boot_id,
        "active_generation": gen,
        "quorum_outcome": outcome,
        "approvals": approvals,
        "updated_boottime_ns": updated_ns,
        "expires_boottime_ns": expires_ns,
        "writer_rc": ev.returncode,
        "writer_output": writer_out,
        "c_abi_verified": abi_ok,
        "c_abi_rc": abi_rc,
        "c_abi_reason": abi_reason,
        "payload_source": payload_source,
        "payload_hex": raw_bytes.hex() if raw_bytes is not None else None,
        "bridge_matches_writer": bridge_matches_writer,
        "map_publish": map_publish,
    }
    _atomic_write_bytes(
        OUT_DIR / "quorum_state_v1.json",
        (json.dumps(receipt, indent=2) + "\n").encode("utf-8"),
        0o640,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
