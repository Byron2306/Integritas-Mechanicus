#!/usr/bin/env python3
"""Read-only preview of the os-grade using the gradefix modules, WITHOUT installing them.

Loads the live ARDA package from /usr/lib/arda/src/arda_os, then shadows
backend.services.{tpm_ek_chain,valinor_os_grade,valinor_os_grade_live} with
gen15/gradefix/patched/* and runs inspect_live_valinor_os_grade() exactly like
arda-grade does (OsEnforcementService(arm=False).get_status() is read-only).
Writes nothing (no bytecode, no grade receipt).

  sudo python3 gf_preview.py --policy advisory|strict|live [--json]
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ARDA = os.environ.get("ARDA_SRC_ROOT", "/usr/lib/arda/src/arda_os")


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--policy", choices=("advisory", "strict", "live"), default="advisory")
    ap.add_argument("--verdict", default="/var/lib/arda/verifier/latest-verdict.json")
    ap.add_argument("--key", default="/etc/arda/verifier/verifier-key.pub.pem")
    ap.add_argument("--key-id", default=os.environ.get("ARDA_OS_GRADE_VERIFIER_KEY_ID", "arda-lenovo-r13-20261015"))
    ap.add_argument("--json", action="store_true", help="print the full grade JSON")
    a = ap.parse_args()

    sys.path.insert(0, ARDA)
    import backend.services  # noqa: F401  (live package)

    _load("backend.services.tpm_ek_chain", HERE / "patched" / "tpm_ek_chain.py")
    _load("backend.services.valinor_os_grade", HERE / "patched" / "valinor_os_grade.py")
    live = _load("backend.services.valinor_os_grade_live", HERE / "patched" / "valinor_os_grade_live.py")

    with tempfile.TemporaryDirectory() as td:
        if a.policy == "strict":
            p = Path(td) / "policy.json"
            p.write_text(json.dumps({"require_ek_chain_verified": True}))
            os.environ["ARDA_OS_GRADE_POLICY"] = str(p)
        elif a.policy == "advisory":
            os.environ["ARDA_OS_GRADE_POLICY"] = str(Path(td) / "absent.json")
        r = live.inspect_live_valinor_os_grade(
            verdict_path=Path(a.verdict),
            verifier_public_key=Path(a.key),
            verifier_key_id=a.key_id,
        )
    ek = r.get("ek_chain") or {}
    summary = {
        "preview_policy": a.policy,
        "ok": r.get("ok"),
        "hardware_rooted_os_grade": r.get("hardware_rooted_os_grade"),
        "failures": r.get("failures"),
        "manufacturer_rooted_tpm": (r.get("hardware_checks") or {}).get("manufacturer_rooted_tpm"),
        "ek_chain_policy": r.get("ek_chain_policy"),
        "ek_chain_verified": ek.get("verified"),
        "ek_chain_reason": ek.get("reason"),
        "capture_chain_verified": ek.get("capture_chain_verified"),
        "capture_reason": ek.get("capture_reason"),
        "regrade_chain_verified": ek.get("regrade_chain_verified"),
        "regrade_spki_match": ek.get("regrade_spki_match"),
        "verifier_signature_verified": r.get("verifier_signature_verified"),
    }
    print(json.dumps(r if a.json else summary, indent=1, sort_keys=True, default=str))
    return 0 if r.get("ok") is True else 1


if __name__ == "__main__":
    sys.exit(main())
