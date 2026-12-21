#!/usr/bin/env python3
"""Parser test matrix for the Phase 2 JSON readers (real non-root arda-grade + synthetic schemas)."""
import json, subprocess, sys, importlib.util
from pathlib import Path

P2 = Path("/data/byron/PROBATIO-GEN18-ROLLOUT-PREP/phase2")
H = P2 / "gen18_phase2_json.py"
results = []

def run(args, stdin=None):
    p = subprocess.run([sys.executable, "-IB", str(H), *args], input=stdin, capture_output=True, text=True)
    return p.returncode, (p.stdout + p.stderr).strip()

real = subprocess.run(["arda-grade"], capture_output=True, text=True).stdout

cases = {
  "real_nonroot_arda_grade": real,
  "root_green_list_approvals": json.dumps({"ok": True, "hardware_rooted_os_grade": True, "active_generation": None,
      "quorum_shadow": {"outcome": "green", "status": "evaluated", "quorum_ok": True, "mode": "enforcing",
                        "enforcement_mode": "mandatory", "approvals": ["acer:debian-1", "hf:Byron230686.arda-pq-policy-witness"],
                        "approvals_count": 2, "distinct_domains": ["lan-acer", "cloud-hf"]}}),
  "root_green_list_only_no_count": json.dumps({"quorum_shadow": {"outcome": "green", "quorum_ok": True,
                        "approvals": ["acer:debian-1", "hf:x"]}}),
  "legacy_int_approvals": json.dumps({"quorum_shadow": {"outcome": "green", "approvals": 2}}),
  "approvals_null": json.dumps({"quorum_shadow": {"outcome": "green", "quorum_ok": True, "approvals": None, "approvals_count": None}}),
  "quorum_shadow_null": json.dumps({"ok": False, "quorum_shadow": None}),
  "quorum_shadow_missing": json.dumps({"ok": False}),
  "insufficient_one_approval": json.dumps({"quorum_shadow": {"outcome": "insufficient", "quorum_ok": False, "approvals": ["acer:debian-1"], "approvals_count": 1}}),
  "green_but_quorum_ok_false": json.dumps({"quorum_shadow": {"outcome": "green", "quorum_ok": False, "approvals_count": 2}}),
  "witnesses_only": json.dumps({"quorum_shadow": {"outcome": "green", "quorum_ok": True, "witnesses": {
        "a": {"status": "counted", "decision": "approve"}, "b": {"status": "counted", "decision": "approve"}, "c": {"status": "missing", "decision": None}}}}),
  "empty_input": "",
  "garbage_input": "not json",
  "top_level_list": "[]",
}
expect_green = {"root_green_list_approvals": True, "root_green_list_only_no_count": True, "legacy_int_approvals": True, "witnesses_only": True}

for name, payload in cases.items():
    rc_req, out_req = run(["grade-quorum", "--label", "POST_CUSTODIA_QUORUM", "--require-2of2"], payload)
    rc_rb, out_rb = run(["grade-quorum", "--label", "POST_ROLLBACK_QUORUM"], payload)
    rc_sum, out_sum = run(["grade-summary"], payload)
    want = expect_green.get(name, False)
    ok = (rc_req == 0) == want and rc_rb == 0 and rc_sum == 0 and "Traceback" not in (out_req + out_rb + out_sum)
    results.append({"case": name, "reader": "grade-quorum --require-2of2 / rollback / grade-summary",
                    "require_rc": rc_req, "expected_green_2of2": want, "rollback_rc": rc_rb, "summary_rc": rc_sum,
                    "pass": ok, "output": out_req.splitlines()[0] if out_req else ""})

# file/stdin readers
tmp = Path("/tmp/p2_parser_test"); tmp.mkdir(exist_ok=True)
(tmp / "qs.json").write_text(json.dumps({"quorum_outcome": "green", "approvals": 2, "c_abi_verified": True, "c_abi_reason": "OK"}))
(tmp / "qs_none.json").write_text(json.dumps({"quorum_outcome": None, "approvals": None, "c_abi_verified": None}))
(tmp / "pp.json").write_text(json.dumps({"eat_verify_ok": True, "tlog_tiles_status": "SKIPPED_NO_ARCHIVE_RECORDS", "cf_rekor_spend": 0}))
(tmp / "bad.json").write_text("{bad")
for name, args in [
  ("quorum-state ok", ["quorum-state", "--file", str(tmp / "qs.json")]),
  ("quorum-state nulls", ["quorum-state", "--file", str(tmp / "qs_none.json")]),
  ("quorum-state bad json", ["quorum-state", "--file", str(tmp / "bad.json")]),
  ("quorum-state missing file", ["quorum-state", "--file", str(tmp / "absent.json")]),
  ("portable-proofs ok", ["portable-proofs", "--file", str(tmp / "pp.json")]),
  ("portable-proofs bad", ["portable-proofs", "--file", str(tmp / "bad.json")]),
]:
    rc, out = run(args)
    results.append({"case": name, "reader": args[0], "rc": rc, "pass": rc == 0 and "Traceback" not in out, "output": out})

st = subprocess.run([sys.executable, "-IB", str(P2 / "beast_crystal_r24c.py"), "--self-test"], capture_output=True, text=True).stdout
for name, payload, want_rc in [("r24c-selftest real", st, 0), ("r24c-selftest empty", "", 1),
                               ("r24c-selftest ok=false", json.dumps({"ok": False}), 1),
                               ("r24c-selftest missing bridge error text", "python3: can't open file ...", 1)]:
    rc, out = run(["r24c-selftest"], payload)
    results.append({"case": name, "reader": "r24c-selftest", "rc": rc, "pass": rc == want_rc and "Traceback" not in out, "output": out})

# hook + exporter _approval_count
for mod in ("gen18_quorum_state_hook", "gen18_export_portable_proofs"):
    spec = importlib.util.spec_from_file_location(mod, P2 / f"{mod}.py")
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    checks = [
        ({"approvals": ["a", "b"], "approvals_count": 2}, 2),
        ({"approvals": ["a", "b"]}, 2),
        ({"approvals": 2}, 2),
        ({"approvals": None}, 0),
        ({"approvals": None, "approvals_count": None}, 0),
        ({}, 0),
        ({"approvals_count": 3, "approvals": ["a"]}, 3),
    ]
    bad = [c for c, want in checks if m._approval_count(c) != want]
    results.append({"case": f"{mod}._approval_count", "reader": mod, "pass": not bad, "failures": bad})

passed = sum(1 for r in results if r["pass"])
report = {"schema": "arda.gen18.phase2_parser_tests.v1", "total": len(results), "passed": passed, "results": results}
(P2 / "PHASE2_PARSER_TESTS.json").write_text(json.dumps(report, indent=2) + "\n")
for r in results:
    print(("PASS" if r["pass"] else "FAIL"), r["case"], "|", r.get("output", "")[:220])
print(f"PARSER_TESTS {passed}/{len(results)}")
sys.exit(0 if passed == len(results) else 1)
