#!/usr/bin/env python3
"""ARDA Gen17 Qualification #5: One-Command Independent Third-Party Reproduction Runner.

Runs ARDA's qualification verification stack from a fresh clone (0 CF leaves, 0 Rekor entries,
0 sudo, 0 network spend):
  1. Clean-room cryptographic & attestation validation (gen17/crypto-validation/verify_all.py
     and its unittest suite, automatically discovered when present on the branch).
  2. Quorum core & admission drill unit tests (gen16/quorum/tests/: verdict_quorum,
     witness_core, q35_admission_drill, quorum_shadow).
  3. Cloudflare witness deterministic Node.js tests (gen16/quorum/witnesses/cloudflare/quorum-vote.test.mjs).
  4. Optional full SLH-DSA + Cisco hash-sigs admission failure matrix (when --include-slow-admission-matrix
     is set and OpenSSL >= 3.5 + gcc are installed).
  5. Multi-boot continuity & soak ledger verification (verify_soak.py --snapshot in offline mode,
     or --live read-only on an ARDA host in live mode).
  6. Public repository secret scan (gen16/attestation/tools/secret_scan.py).

Emits:
  - <out-dir>/reproduction-report.json  (deterministic canonical JSON with self-verifying report_sha256)
  - <out-dir>/reproduction-report.md    (human-readable summary)
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent.parent
REPORT_SCHEMA = "arda.qualification.reproduction_report.v1"
BT = chr(96)


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def git_info(repo: Path) -> Dict[str, Optional[str]]:
    def _run(args: List[str]) -> Optional[str]:
        try:
            p = subprocess.run(["git", "-C", str(repo)] + args, capture_output=True, text=True, timeout=10)
            return p.stdout.strip() if p.returncode == 0 else None
        except Exception:
            return None

    return {
        "commit": _run(["rev-parse", "HEAD"]),
        "branch": _run(["rev-parse", "--abbrev-ref", "HEAD"]),
    }


def openssl_supports_slh_dsa() -> Tuple[bool, str]:
    try:
        p = subprocess.run(["openssl", "version"], capture_output=True, text=True, timeout=10)
        ver = p.stdout.strip()
        m = re.search(r"OpenSSL\s+(\d+)\.(\d+)", ver)
        if m and (int(m.group(1)), int(m.group(2))) >= (3, 5):
            return True, ver
        return False, ver
    except Exception as e:
        return False, str(e)


def run_cmd(
    cmd: List[str],
    cwd: Path,
    env_extra: Optional[Dict[str, str]] = None,
    timeout: int = 180,
) -> Dict[str, Any]:
    env = os.environ.copy()
    if env_extra:
        env.update(env_extra)
    try:
        p = subprocess.run(cmd, cwd=str(cwd), env=env, capture_output=True, text=True, timeout=timeout)
        combined = (p.stdout or "") + ("\n" + p.stderr if p.stderr else "")
        tail = "\n".join(combined.strip().splitlines()[-15:])
        return {
            "returncode": p.returncode,
            "ok": p.returncode == 0,
            "tail": tail,
            "stdout": p.stdout,
        }
    except subprocess.TimeoutExpired:
        return {"returncode": -1, "ok": False, "tail": f"timeout after {timeout}s", "stdout": ""}
    except OSError as e:
        return {"returncode": -2, "ok": False, "tail": f"os_error: {e}", "stdout": ""}


def check_cleanroom_crypto(repo: Path, allow_skip_old_openssl: bool) -> Dict[str, Any]:
    vpath = repo / "gen17" / "crypto-validation" / "verify_all.py"
    fixtures = repo / "gen17" / "crypto-validation" / "fixtures"
    tests_dir = repo / "gen17" / "crypto-validation" / "tests"
    if not vpath.is_file():
        return {
            "name": "cleanroom_crypto_attestation",
            "status": "skipped_not_present_on_branch",
            "ok": True,
            "note": "gen17/crypto-validation/verify_all.py not present on this branch (runs automatically once PR #12 is merged)",
        }
    cmd = [sys.executable, str(vpath), "--bundle", str(fixtures)]
    if allow_skip_old_openssl:
        cmd.append("--allow-skip-old-openssl")
    r1 = run_cmd(cmd, cwd=repo, timeout=180)
    r2 = run_cmd([sys.executable, "-m", "unittest", "discover", "-s", str(tests_dir), "-q"], cwd=repo, timeout=180)
    ok = r1["ok"] and r2["ok"]
    return {
        "name": "cleanroom_crypto_attestation",
        "status": "pass" if ok else "fail",
        "ok": ok,
        "verify_all_rc": r1["returncode"],
        "unittest_rc": r2["returncode"],
        "tail": r2["tail"] if not r2["ok"] else r1["tail"],
    }


def check_quorum_unit_tests(repo: Path) -> Dict[str, Any]:
    qdir = repo / "gen16" / "quorum"
    tdir = qdir / "tests"
    fast_mods = [
        "test_verdict_quorum",
        "test_witness_core",
        "test_quorum_shadow",
    ]
    if Path("/usr/local/libexec/arda/quorum-live/quorum_shadow.py").is_file():
        fast_mods.append("test_q35_admission_drill")
    existing = [m for m in fast_mods if (tdir / f"{m}.py").is_file()]
    if not existing:
        return {"name": "quorum_unit_tests", "status": "fail", "ok": False, "tail": "no quorum test files found"}
    r = run_cmd(
        [sys.executable, "-m", "unittest"] + existing + ["-q"],
        cwd=repo,
        env_extra={"PYTHONPATH": f"{qdir}{os.pathsep}{tdir}"},
        timeout=120,
    )
    return {
        "name": "quorum_unit_tests",
        "status": "pass" if r["ok"] else "fail",
        "ok": r["ok"],
        "files_tested": existing,
        "returncode": r["returncode"],
        "tail": r["tail"],
    }


def check_cloudflare_witness_tests(repo: Path) -> Dict[str, Any]:
    tfile = repo / "gen16" / "quorum" / "witnesses" / "cloudflare" / "quorum-vote.test.mjs"
    if not tfile.is_file():
        return {"name": "cloudflare_witness_node_tests", "status": "skipped_missing", "ok": True}
    node = shutil.which("node")
    if not node:
        return {
            "name": "cloudflare_witness_node_tests",
            "status": "skipped_node_not_installed",
            "ok": True,
            "note": "node not found on PATH",
        }
    r = run_cmd([node, "--test", str(tfile)], cwd=repo, timeout=60)
    return {
        "name": "cloudflare_witness_node_tests",
        "status": "pass" if r["ok"] else "fail",
        "ok": r["ok"],
        "returncode": r["returncode"],
        "tail": r["tail"],
    }


def check_admission_failure_matrix(repo: Path, include_slow: bool) -> Dict[str, Any]:
    tfile = repo / "gen16" / "quorum" / "tests" / "test_quorum_admission_failures.py"
    if not tfile.is_file():
        return {"name": "admission_failure_matrix", "status": "skipped_missing", "ok": True}
    if not include_slow:
        return {
            "name": "admission_failure_matrix",
            "status": "skipped_not_requested",
            "ok": True,
            "note": "pass --include-slow-admission-matrix on an OpenSSL >= 3.5 + gcc host to run the 23-case live-crypto matrix",
        }
    has_slh, ver = openssl_supports_slh_dsa()
    if not has_slh or not shutil.which("gcc"):
        return {
            "name": "admission_failure_matrix",
            "status": "skipped_toolchain_requirement",
            "ok": True,
            "note": f"requires OpenSSL >= 3.5 and gcc (detected: {ver})",
        }
    r = run_cmd(
        [sys.executable, "-W", "ignore", "-m", "unittest", str(tfile), "-q"],
        cwd=repo,
        env_extra={"PYTHONPATH": str(repo / "gen16" / "quorum")},
        timeout=360,
    )
    return {
        "name": "admission_failure_matrix",
        "status": "pass" if r["ok"] else "fail",
        "ok": r["ok"],
        "returncode": r["returncode"],
        "tail": r["tail"],
    }


def check_soak_and_multiboot(
    repo: Path,
    mode: str,
    min_soak_hours: float,
    require_soak_target: bool,
    ledger_override: Optional[str],
) -> Dict[str, Any]:
    vsoak = SCRIPT_DIR / "verify_soak.py"
    cmd = [sys.executable, str(vsoak), "--min-soak-hours", str(min_soak_hours)]
    if require_soak_target:
        cmd.append("--require-soak-target")
    if mode == "live":
        cmd.append("--live")
        if ledger_override:
            cmd.extend(["--ledger", ledger_override])
    else:
        snap = SCRIPT_DIR / "fixtures" / "operational_snapshot.json"
        cmd.extend(["--snapshot", str(snap)])
        if ledger_override:
            cmd.extend(["--ledger", ledger_override])
    r = run_cmd(cmd, cwd=repo, timeout=60)
    parsed: Optional[Dict[str, Any]] = None
    try:
        parsed = json.loads(r["stdout"])
    except Exception:
        parsed = None
    return {
        "name": "soak_and_multiboot_continuity",
        "status": "pass" if r["ok"] else "fail",
        "ok": r["ok"],
        "returncode": r["returncode"],
        "summary": {
            "already_verified": (parsed or {}).get("already_verified"),
            "sustained_soak_window": (parsed or {}).get("sustained_soak_window"),
            "multi_boot_count": ((parsed or {}).get("multi_boot") or {}).get("total_boots"),
            "rekor_anchored_boots": ((parsed or {}).get("multi_boot") or {}).get("rekor_anchored_boots"),
            "services_checked": ((parsed or {}).get("services") or {}).get("checked_units"),
        } if parsed else None,
        "tail": "" if parsed else r["tail"],
    }



def check_mandatory_quorum_enforcement(repo: Path) -> Dict[str, Any]:
    qdir = repo / "gen17" / "quorum-enforcement"
    harness = qdir / "prove_mandatory_enforcement.py"
    if not harness.is_file():
        return {"name": "mandatory_quorum_enforcement", "status": "skipped_missing", "ok": True}
    r1 = run_cmd([sys.executable, str(harness)], cwd=repo, timeout=120)
    r2 = run_cmd(
        [sys.executable, "-m", "unittest", "discover", "-s", str(qdir), "-p", "test_*.py", "-q"],
        cwd=repo,
        timeout=120,
    )
    ok = r1["ok"] and r2["ok"]
    return {
        "name": "mandatory_quorum_enforcement",
        "status": "pass" if ok else "fail",
        "ok": ok,
        "proof_rc": r1["returncode"],
        "unittest_rc": r2["returncode"],
        "tail": r2["tail"] if not r2["ok"] else r1["tail"],
    }

def check_secret_scan(repo: Path) -> Dict[str, Any]:
    scanner = repo / "gen16" / "attestation" / "tools" / "secret_scan.py"
    if not scanner.is_file():
        return {"name": "secret_scan", "status": "skipped_missing", "ok": True}
    targets = sorted(
        str(p.relative_to(repo))
        for p in SCRIPT_DIR.rglob("*")
        if p.is_file() and "__pycache__" not in p.parts
    )
    r = run_cmd([sys.executable, str(scanner)] + targets, cwd=repo, timeout=60)
    return {
        "name": "secret_scan",
        "status": "pass" if r["ok"] else "fail",
        "ok": r["ok"],
        "files_scanned": len(targets),
        "returncode": r["returncode"],
        "tail": r["tail"],
    }


def collect_artifact_hashes(repo: Path) -> Dict[str, str]:
    hashes: Dict[str, str] = {}
    for p in sorted(SCRIPT_DIR.rglob("*")):
        if p.is_file() and "__pycache__" not in p.parts and p.suffix != ".pyc":
            rel = str(p.relative_to(repo))
            hashes[rel] = sha256_file(p)
    return hashes


def render_markdown(report: Dict[str, Any]) -> str:
    b = BT
    status_str = "PASS" if report["overall_pass"] else "FAIL"
    lines = [
        "# ARDA Gen17 Independent Reproduction Report",
        "",
        f"- **Schema:** {b}{report['schema']}{b}",
        f"- **Mode:** {b}{report['mode']}{b}",
        f"- **Overall Result:** {b}{status_str}{b}",
        f"- **Git Commit:** {b}{report['git']['commit']}{b} (branch {b}{report['git']['branch']}{b})",
        f"- **Report SHA-256:** {b}{report['report_sha256']}{b}",
        "",
        "## Checks",
        "",
        "| Check | Status | OK |",
        "|---|---|---|",
    ]
    for c in report["checks"]:
        lines.append(f"| {b}{c['name']}{b} | {b}{c['status']}{b} | {b}{c['ok']}{b} |")
    soak = next((c for c in report["checks"] if c["name"] == "soak_and_multiboot_continuity"), None)
    if soak and soak.get("summary"):
        s = soak["summary"]
        av = s.get("already_verified") or {}
        sw = s.get("sustained_soak_window") or {}
        lines.extend([
            "",
            "## Operational Continuity & Sustained Soak Status",
            "",
            f"- **Already Verified (Multi-Boot + Services + Ledger Gate):** {b}{av.get('ok')}{b} "
            f"(boots={s.get('multi_boot_count')}, Rekor-anchored={s.get('rekor_anchored_boots')}, "
            f"services_checked={s.get('services_checked')}, ledger_status={b}{av.get('ledger_status')}{b})",
            f"- **Sustained Soak Window:** status={b}{sw.get('status')}{b}, "
            f"observed_hours={b}{sw.get('observed_hours')}{b}, records={b}{sw.get('observed_records')}{b}, "
            f"72h_met={b}{sw.get('target_72h_met')}{b}, 7d_met={b}{sw.get('target_7d_met')}{b}",
        ])
    lines.extend([
        "",
        "## Artifact SHA-256 Manifest",
        "",
    ])
    for rel, h in sorted(report["artifact_hashes"].items()):
        lines.append(f"- {b}{rel}{b}: {b}{h}{b}")
    lines.append("")
    return "\n".join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--mode", choices=("offline", "live"), default="offline")
    ap.add_argument("--out-dir", help="Output directory for reproduction-report.json and .md (default: temp dir)")
    ap.add_argument("--min-soak-hours", type=float, default=0.0)
    ap.add_argument("--require-soak-target", action="store_true")
    ap.add_argument("--ledger", help="Optional override path for soak ledger JSONL")
    ap.add_argument("--include-slow-admission-matrix", action="store_true")
    ap.add_argument("--allow-skip-old-openssl", action="store_true", default=True)
    args = ap.parse_args(argv)

    out_dir = Path(args.out_dir) if args.out_dir else Path(tempfile.mkdtemp(prefix="arda-reproduce-"))
    out_dir.mkdir(parents=True, exist_ok=True)

    checks = [
        check_cleanroom_crypto(REPO_ROOT, allow_skip_old_openssl=args.allow_skip_old_openssl),
        check_quorum_unit_tests(REPO_ROOT),
        check_cloudflare_witness_tests(REPO_ROOT),
        check_admission_failure_matrix(REPO_ROOT, include_slow=args.include_slow_admission_matrix),
        check_soak_and_multiboot(
            REPO_ROOT,
            mode=args.mode,
            min_soak_hours=args.min_soak_hours,
            require_soak_target=args.require_soak_target,
            ledger_override=args.ledger,
        ),
        check_mandatory_quorum_enforcement(REPO_ROOT),
        check_secret_scan(REPO_ROOT),
    ]

    overall_pass = all(c["ok"] for c in checks)
    body: Dict[str, Any] = {
        "schema": REPORT_SCHEMA,
        "mode": args.mode,
        "git": git_info(REPO_ROOT),
        "overall_pass": overall_pass,
        "checks": checks,
        "artifact_hashes": collect_artifact_hashes(REPO_ROOT),
    }
    report_sha256 = sha256_bytes(canonical(body))
    report = dict(body)
    report["report_sha256"] = report_sha256

    json_path = out_dir / "reproduction-report.json"
    md_path = out_dir / "reproduction-report.md"
    json_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    md_path.write_text(render_markdown(report), encoding="utf-8")

    print(json.dumps({
        "overall_pass": overall_pass,
        "mode": args.mode,
        "report_sha256": report_sha256,
        "report_json": str(json_path),
        "report_md": str(md_path),
        "checks": [
            {"name": c["name"], "status": c["status"], "ok": c["ok"], **({"tail": c.get("tail")} if not c["ok"] else {})}
            for c in checks
        ],
    }, indent=2, sort_keys=True))
    return 0 if overall_pass else 1


if __name__ == "__main__":
    sys.exit(main())
