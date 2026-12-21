#!/usr/bin/env python3
"""Post-quorum hook for arda-quorum-routine.service (Wave 2 Gen18 ABI state writer).

Reads live arda-grade JSON (offline, 0 spend), builds a gate JSON compatible with
arda_quorum_state_writer.py, invokes it, verifies the 56-byte struct arda_quorum_state_v1
against libarda_gen18_abi.so when present, and atomically writes:
  /var/lib/arda/gen18/quorum_state_v1.bin
  /var/lib/arda/gen18/quorum_state_v1.json
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

OUT_DIR = Path(os.environ.get("ARDA_GEN18_STATE_DIR", "/var/lib/arda/gen18"))
WRITER = Path("/usr/local/libexec/arda/foedus/gen18/arda_quorum_state_writer.py")
BRIDGE_DIR = Path("/usr/local/libexec/arda/foedus/gen18/r24")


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

    if raw_bytes is not None:
        _atomic_write_bytes(OUT_DIR / "quorum_state_v1.bin", raw_bytes, 0o640)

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
    }
    _atomic_write_bytes(
        OUT_DIR / "quorum_state_v1.json",
        (json.dumps(receipt, indent=2) + "\n").encode("utf-8"),
        0o640,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
