#!/usr/bin/env python3
"""Fail-closed FOEDUS Sophia projection refresh quorum gate (gen17).

Invoked as ExecStartPre= for arda-sophia-foedus-refresh.service.
When /etc/arda/quorum/enforcement.json sets mode == "mandatory" and
enforce_on_foedus_refresh == true, exits 0 ONLY when the routine quorum is
verified green for the current boot, fresh within max_vote_age_s, and
policy-pinned. Otherwise prints a structured JSON refusal and exits 1.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import quorum_enforcement as qe  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="ARDA FOEDUS Sophia projection refresh quorum gate")
    ap.add_argument("--config", type=Path, default=qe.DEFAULT_CONFIG_PATH, help="Path to enforcement.json")
    ap.add_argument("--policy-dir", type=Path, default=qe.DEFAULT_POLICY_DIR, help="Path to quorum policy dir")
    ap.add_argument("--state-dir", type=Path, default=qe.DEFAULT_STATE_DIR, help="Path to quorum shadow state dir")
    ap.add_argument("--boot-id-path", type=Path, default=qe.DEFAULT_BOOT_ID_PATH, help="Path to kernel boot_id")
    args = ap.parse_args(argv)

    gate = qe.evaluate_foedus_refresh_gate(
        config_path=args.config,
        policy_dir=args.policy_dir,
        state_dir=args.state_dir,
        boot_id_path=args.boot_id_path,
    )
    print(json.dumps(gate, indent=2, sort_keys=True))
    if not gate.get("allowed"):
        print(
            f"FOEDUS_QUORUM_GATE_REFUSE reason={gate.get('reason')} "
            f"mode={gate.get('enforcement_mode')} round_id={gate.get('round_id')}",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
