#!/usr/bin/env python3
"""Wave 4 Portable Proofs exporter + clean-room verifier wrapper (0 CF/Rekor spend, offline)."""

from __future__ import annotations

import json
import os
import platform
import subprocess
import sys
import time
from pathlib import Path

GEN18_DIR = Path("/usr/local/libexec/arda/foedus/gen18")
OUT_DIR = Path(os.environ.get("ARDA_PORTABLE_PROOFS_DIR", "/var/lib/arda/gen18/portable-proofs"))
ARCHIVE_DIR = Path(os.environ.get("ARDA_ARCHIVE_DIR", "/var/lib/arda/foedus/archive"))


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


def _distinct_domains(qs) -> list[str]:
    """Extract distinct domain labels from live quorum_shadow without inventing values."""
    dd = qs.get("distinct_domains")
    if isinstance(dd, (list, tuple)) and dd:
        return sorted({str(x) for x in dd if str(x).strip()})
    ap = qs.get("approvals")
    if isinstance(ap, (list, tuple)) and ap:
        domains = []
        for item in ap:
            if isinstance(item, dict):
                dom = item.get("domain") or item.get("witness_domain") or item.get("id") or item.get("witness_id")
                if dom:
                    domains.append(str(dom).split(":", 1)[0])
            elif isinstance(item, str) and item.strip():
                domains.append(item.strip().split(":", 1)[0])
        if domains:
            return sorted(set(domains))
    return []


def build_snapshot(grade: dict, boot_id: str, now_s: int) -> dict:
    qs = grade.get("quorum_shadow") or {}
    gen = int(grade.get("active_generation") or 16)
    approvals = _approval_count(qs)
    domains = _distinct_domains(qs)
    quorum_ok = (qs.get("quorum_ok") is True and qs.get("outcome") == "green" and approvals >= 2)
    max_vote_age_s = int(qs.get("max_vote_age_s") or 300)
    oldest_age_s = int(qs.get("oldest_counted_vote_age_s") or 0)
    pcr11 = str(grade.get("pcr11_sha256") or (grade.get("tpm") or {}).get("pcr11_sha256") or "")

    return {
        "schema": "arda.gen18.snapshot.v1",
        "boot_id": boot_id,
        "active_generation": gen,
        "active_manifest_id": grade.get("active_manifest_id"),
        "hardware_rooted_os_grade": grade.get("hardware_rooted_os_grade"),
        "overall_pass": bool(grade.get("ok")) and quorum_ok,
        "ok": grade.get("ok"),
        "captured_at": now_s,
        "quorum_state": {
            "quorum_ok": quorum_ok,
            "distinct_domains": domains,
            "approvals_count": approvals,
            "boot_id": boot_id,
            "active_generation": gen,
            "max_vote_age_s": max_vote_age_s,
            "oldest_counted_vote_age_s": oldest_age_s,
            "outcome": qs.get("outcome"),
        },
        "tpm_pcr11": {
            "kernel_release": platform.release(),
            "pcr11_sha256": pcr11,
        },
        "bpf_lsm_topology": {
            "hooks": 6,
            "maps": 21,
            "protected_inodes_max": 256,
            "protected_inodes_resident": int((grade.get("bpf") or {}).get("protected_inodes_resident") or 0),
        },
        "aeternitas_archive": {
            "segments": 0,
            "sealed_segments": 0,
            "total_entries": 0,
            "last_entry_sha256": "",
        },
    }


def main() -> int:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    now_s = int(time.time())
    boot_id = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()

    proc = subprocess.run(["arda-grade"], capture_output=True, text=True, check=False)
    if proc.returncode != 0 or not proc.stdout.strip():
        raise SystemExit(f"FAIL: arda-grade failed (rc={proc.returncode})")
    grade = json.loads(proc.stdout)
    snapshot = build_snapshot(grade, boot_id, now_s)
    gen = int(snapshot["active_generation"])

    snap_path = OUT_DIR / "latest-snapshot.json"
    eat_path = OUT_DIR / "latest-eat.json"
    snap_path.write_text(json.dumps(snapshot, indent=2) + "\n", encoding="utf-8")

    exp = subprocess.run(
        [
            sys.executable, "-B", str(GEN18_DIR / "arda_rats_eat_export.py"),
            "--snapshot", str(snap_path), "--out", str(eat_path),
            "--iat", str(now_s), "--ttl", "3600",
        ],
        capture_output=True, text=True, check=False,
    )

    ver_eat = subprocess.run(
        [
            sys.executable, "-B", str(GEN18_DIR / "verify_portable_proofs.py"),
            "verify-eat", "--eat", str(eat_path), "--now", str(now_s),
            "--expected-boot-id", boot_id, "--expected-generation", str(gen),
        ],
        capture_output=True, text=True, check=False,
    ) if exp.returncode == 0 else None

    tiles_status = "SKIPPED_NO_ARCHIVE_RECORDS"
    tiles_dir = OUT_DIR / "tlog-tiles"
    if ARCHIVE_DIR.is_dir() and any(ARCHIVE_DIR.iterdir()):
        t_exp = subprocess.run(
            [
                sys.executable, "-B", str(GEN18_DIR / "arda_tlog_tiles_export.py"),
                "--archive-dir", str(ARCHIVE_DIR), "--out-dir", str(tiles_dir),
                "--origin", "valinor.arda.foedus/gen18",
            ],
            capture_output=True, text=True, check=False,
        )
        if t_exp.returncode == 0:
            t_ver = subprocess.run(
                [
                    sys.executable, "-B", str(GEN18_DIR / "verify_portable_proofs.py"),
                    "verify-tiles", "--tiles-dir", str(tiles_dir),
                ],
                capture_output=True, text=True, check=False,
            )
            tiles_status = "PASS" if t_ver.returncode == 0 else f"VERIFY_FAIL_RC_{t_ver.returncode}"
        else:
            tiles_status = f"EXPORT_FAIL_RC_{t_exp.returncode}"

    receipt = {
        "schema": "arda.gen18.portable_proofs_receipt.v1",
        "exported_at_unix": now_s,
        "boot_id": boot_id,
        "active_generation": gen,
        "eat_export_rc": exp.returncode,
        "eat_verify_rc": ver_eat.returncode if ver_eat is not None else -1,
        "eat_verify_ok": bool(ver_eat is not None and ver_eat.returncode == 0),
        "tlog_tiles_status": tiles_status,
        "cf_rekor_spend": 0,
    }
    (OUT_DIR / "portable-proofs-receipt.json").write_text(
        json.dumps(receipt, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps(receipt, indent=2))
    return 0 if (exp.returncode == 0 and receipt["eat_verify_ok"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
