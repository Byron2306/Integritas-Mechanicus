#!/usr/bin/env python3
"""q-35: gen16/gen17 admission-tier quorum collector + controlled failure-mode drill (Qualification #3).

Admission tier policy: arda-gen16-quorum-admission-v2-acer0502 (3-of-4, Acer required, 3 distinct failure
domains, reject veto, Rekor anchor required before activation). Witnesses: Acer, HF Space, GitHub admission
workflow, Cloudflare. Cloudflare is NEVER contacted (every CF vote spends 1 HSS leaf) and no Rekor entry is
written: 0 CF leaves, 0 Rekor entries.

The request is built with the installed routine collector q-30 (same fresh TPM quote with the persistent quorum
AK 0x81010002, same evidence fields); only policy.tier and policy.quorum_policy_sha256 are changed to the
admission policy. Nothing is written to /var/lib/arda or /etc/arda: every output goes to --out-dir
(default ~/gen17-admission-quorum-<stamp>/, owned by the operator). Never prints tokens.

Modes
  --dry-run (default)   build the admission request + fresh quote, contact nobody.
  --verify-only         check prerequisites (policies, pins, q-30, gh login), contact nobody.
  --prepare-request     build + save the request, print its sha256 and the gh commands that publish it to the
                        dedicated branch arda-quorum-requests (public raw URL for the GitHub workflow) and dispatch
                        arda-quorum-vote with tier=admission. Executes nothing on GitHub.
  --live                contact Acer + HF Space with the saved request, optionally add the GitHub vote
                        (--github-vote FILE | --github-run RUN_ID), grade against policy v2 and run the drill.
  --drill               re-run the drill offline from a previous --live output dir (--from-dir DIR).
"""
from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

HERE = Path(__file__).resolve().parent
GEN16 = HERE.parent
TOOL = "q-35-admission-quorum-drill.v1"
ACER = "acer:debian-1"
HF = "hf:Byron230686.arda-pq-policy-witness"
GH = "github:Byron2306.arda-pq-witnesses.admission"
CF = "cloudflare:arda-pq-release-witness"
SHORT = {ACER: "acer", HF: "hf", GH: "github", CF: "cloudflare"}
POLICY_V2 = HERE / "policies" / "policy-admission-v2-acer0502.json"
POLICY_V1 = HERE / "policies" / "quorum-policy-admission.json"
ETC_POLICY_DIR = Path("/etc/arda/quorum")
Q30_CANDIDATES = [Path("/usr/local/libexec/arda/quorum-live/q-30-collect-routine-quorum.py"),
                  HERE / "live" / "q-30-collect-routine-quorum.py"]
LIB_CANDIDATES = [HERE / "live" / "lib", Path("/usr/local/libexec/arda/quorum-live"), HERE]
PROTECTED_PREFIXES = ("/etc/arda", "/var/lib/arda", "/usr/lib/arda", "/usr/local/libexec/arda")
GH_REPO = "Byron2306/arda-pq-witnesses"
GH_REQUEST_BRANCH = "arda-quorum-requests"
BINDING = {"release_id": "gen16-boot-r1",
           "boot_deployment_fields_sha256": "bdfa8f79f0c294796b6dec65341dc368283e5019a6282f3acdd9de4ef6cbe8b0",
           "enrollment_sha256": "8325bd6dd20d712c25741b378128b6169a7a60d841382460c5ff3b6249afe674"}


def log(msg: str) -> None:
    print(f"[q-35 {datetime.now().astimezone().isoformat(timespec='seconds')}] {msg}", flush=True)


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


for cand in LIB_CANDIDATES:
    if (cand / "verdict_quorum.py").is_file():
        sys.path.insert(0, str(cand))
        break
import verdict_quorum as vq  # noqa: E402

sys.path.insert(0, str(GEN16 / "qualification"))
import admission_activation as aa  # noqa: E402


def quorum_verifiers() -> Dict[str, Any]:
    for cand in LIB_CANDIDATES:
        if (cand / "quorum_shadow.py").is_file():
            return _load_module("quorum_shadow_q35", cand / "quorum_shadow.py").quorum_verifiers()
    return {}


def read_json(p: Path) -> Any:
    return json.loads(Path(p).read_text(encoding="utf-8"))


def sha256_file(p: Path) -> str:
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def guard_out(d: Path) -> None:
    rp = str(Path(d).resolve())
    for pre in PROTECTED_PREFIXES:
        if rp == pre or rp.startswith(pre + "/"):
            raise SystemExit(f"REFUSE: output dir {rp} is under protected {pre}")


def write_json(p: Path, obj: Any, mode: int = 0o644) -> None:
    p = Path(p)
    guard_out(p.parent)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.chmod(p, mode)


def operator_home() -> Path:
    op = os.environ.get("SUDO_USER") or os.environ.get("USER") or "byron"
    try:
        import pwd
        return Path(pwd.getpwnam(op).pw_dir)
    except Exception:
        return Path.home()


def chown_to_operator(d: Path) -> None:
    op = os.environ.get("SUDO_USER")
    if os.geteuid() == 0 and op:
        import pwd
        pw = pwd.getpwnam(op)
        for root, dirs, files in os.walk(d):
            for n in dirs + files:
                os.chown(os.path.join(root, n), pw.pw_uid, pw.pw_gid)
        os.chown(d, pw.pw_uid, pw.pw_gid)


# ------------------------------------------------------------------ policies
def load_policy_v2(path: Optional[Path] = None) -> Tuple[Dict[str, Any], str]:
    p = Path(path) if path else POLICY_V2
    pol = read_json(p)
    vq.validate_policy(pol)
    sha = vq.policy_sha256(pol)
    pin_path = p.with_suffix(".sha256")
    if pin_path.is_file():
        pin = pin_path.read_text(encoding="utf-8").strip()
        if pin != sha:
            raise SystemExit(f"REFUSE: {p} computes {sha} but pin file says {pin}")
    if pol.get("tier") != "admission":
        raise SystemExit("REFUSE: policy is not admission tier")
    return pol, sha


def installed_admission_policy() -> Dict[str, Any]:
    p = ETC_POLICY_DIR / "policy-admission.json"
    if not p.is_file():
        return {"present": False}
    pol = read_json(p)
    acer = [w for w in pol["witnesses"] if w["witness_id"] == ACER][0]
    return {"present": True, "policy_id": pol.get("policy_id"), "policy_sha256": vq.policy_sha256(pol),
            "acer_key_id": acer["key_id"]}


# ------------------------------------------------------------------ request
def load_q30():
    for c in Q30_CANDIDATES:
        if c.is_file():
            return _load_module("q30_for_q35", c), c
    raise SystemExit("REFUSE: q-30 collector not found (needed to build the request + fresh quote)")


def build_admission_request(policy: Dict[str, Any], psha: str) -> Dict[str, Any]:
    q30, src = load_q30()
    log(f"building request with {src}")
    cfg = q30.load_config()
    for k, v in BINDING.items():
        if cfg.get(k) != v:
            log(f"NOTE: collector config {k}={cfg.get(k)} differs from expected {v}")
    handle = q30.ak_handle(cfg)
    td = Path(tempfile.mkdtemp(prefix="arda-q35-quote-"))
    try:
        rnd = vq.new_round(policy, datetime.now(timezone.utc).replace(microsecond=0))
        quote = q30.fresh_quote(rnd["nonce"], td, handle)
        req = q30.build_request(cfg, policy, rnd, quote)
    finally:
        shutil.rmtree(td, ignore_errors=True)
    req["policy"]["tier"] = "admission"
    req["policy"]["quorum_policy_sha256"] = psha
    errs = vq.validate_request(req)
    if errs:
        raise SystemExit(f"REFUSE: request invalid: {errs}")
    return req


def request_fresh(req: Dict[str, Any], margin_s: int = 60) -> Tuple[bool, float]:
    exp = vq.parse_time(req["round"]["expires_at"])
    left = (exp - datetime.now(timezone.utc)).total_seconds()
    return left > margin_s, left


# ------------------------------------------------------------------ collection
def collect_http(q30, cfg: Dict[str, Any], req: Dict[str, Any], targets: List[str]) -> Tuple[List[Dict[str, Any]], Dict[str, str]]:
    sub = {"witnesses": {}}
    for wid in targets:
        wc = dict(cfg["witnesses"].get(wid) or {})
        if not wc.get("url"):
            continue
        wc["enabled"] = True
        sub["witnesses"][wid] = wc
    missing = [w for w in targets if w not in sub["witnesses"]]
    votes, errors = q30.collect_votes(sub, req)
    for w in missing:
        errors[w] = "no_url_configured"
    return votes, errors


def github_vote_from_run(run_id: str, digest: str, out: Path) -> Tuple[Optional[Dict[str, Any]], str]:
    d = out / f"gh-run-{run_id}"
    d.mkdir(parents=True, exist_ok=True)
    r = subprocess.run(["gh", "run", "download", str(run_id), "-R", GH_REPO, "-n", f"vote-{digest}", "-D", str(d)],
                       capture_output=True, text=True, timeout=120)
    if r.returncode != 0:
        return None, f"gh_run_download_failed:{(r.stderr or '').strip()[:200]}"
    p = d / "vote.json"
    if not p.is_file():
        return None, "vote_json_missing_in_artifact"
    return read_json(p), "ok"


# ------------------------------------------------------------------ grading helpers
def grade(req, votes, pol, now=None) -> Dict[str, Any]:
    return vq.grade_quorum(req, votes, pol, now=now or datetime.now(timezone.utc), verifiers=quorum_verifiers())


def by_witness(votes: List[Dict[str, Any]]) -> Dict[str, List[Dict[str, Any]]]:
    out: Dict[str, List[Dict[str, Any]]] = {}
    for v in votes:
        if isinstance(v, dict):
            out.setdefault(v.get("witness_id"), []).append(v)
    return out


def summarize_votes(votes: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    rows = []
    for v in votes:
        rows.append({"witness_id": v.get("witness_id"), "decision": v.get("decision"), "key_id": v.get("key_id"),
                     "sig_scheme": v.get("sig_scheme"), "issued_at": v.get("issued_at"), "expires_at": v.get("expires_at"),
                     "failed_checks": [c.get("name") for c in v.get("checks", []) if c.get("result") != "pass"],
                     "vote_sha256": vq.vote_sha256(v)})
    return rows


def _invalid(cert, wid=None) -> List[str]:
    return [f"{i.get('witness_id')}:{i.get('reason')}" for i in cert.get("invalid", []) if wid is None or i.get("witness_id") == wid]


# ------------------------------------------------------------------ drill
def run_drill(req: Dict[str, Any], votes: List[Dict[str, Any]], pol: Dict[str, Any],
              policy_v1: Optional[Dict[str, Any]] = None, now: Optional[datetime] = None) -> Dict[str, Any]:
    """Controlled failure-mode drill on the collected admission votes. Pure in-memory; returns report dict."""
    now = now or datetime.now(timezone.utc)
    rows: List[Dict[str, Any]] = []
    idx = by_witness(votes)
    base = grade(req, votes, pol, now)
    base_act = aa.evaluate_activation(base, None)

    def row(sid, desc, cert, expect_outcome, ok, activation=None, note=""):
        rows.append({"id": sid, "scenario": desc, "outcome": cert.get("outcome") if cert else None,
                     "expected": expect_outcome, "reasons": cert.get("reasons") if cert else None,
                     "approvals": cert.get("approvals") if cert else None,
                     "invalid": _invalid(cert) if cert else None,
                     "equivocating": cert.get("equivocating") if cert else None,
                     "activation": activation, "pass": bool(ok), "note": note})

    ok = base["outcome"] == "green" and CF not in base["approvals"] and len(base["approvals"]) >= 3
    row("D1", "live 3-of-4 admission quorum, Cloudflare intentionally absent", base, "green", ok,
        activation=base_act["activation"],
        note="grader green; activation stays blocked until a verified Rekor anchor exists (not spent here)")

    def without(wid):
        return [v for v in votes if v.get("witness_id") != wid]

    c = grade(req, without(ACER), pol, now)
    row("D2", "drop Acer (required witness)", c, "insufficient",
        c["outcome"] == "insufficient" and ACER not in c["approvals"]
        and (any(r.startswith("missing_required:") for r in c["reasons"]) or any("< k" in r for r in c["reasons"])),
        note="grader checks k before required witnesses, so dropping Acer from 3 approvals reports approvals 2 < k 3")

    c = grade(req, without(HF), pol, now)
    row("D3", "drop HF Space (2 of 4 approvals < k=3)", c, "insufficient",
        c["outcome"] == "insufficient" and any("approvals" in r and "< k" in r for r in c["reasons"]))

    c = grade(req, without(GH), pol, now)
    row("D3b", "drop GitHub admission witness (2 of 4 approvals < k=3)", c, "insufficient",
        c["outcome"] == "insufficient" and any("approvals" in r and "< k" in r for r in c["reasons"]))

    for wid in (HF, GH, ACER):
        if wid in idx:
            t = copy.deepcopy(idx[wid][0])
            t["decision"] = "reject"
            t["checks"] = list(t.get("checks") or []) + [{"name": "drill_injected", "result": "fail"}]
            c = grade(req, without(wid) + [t], pol, now)
            row("D4", f"flip {SHORT[wid]} live vote approve->reject without re-signing", c, "insufficient",
                c["outcome"] != "green" and not c["rejects"] and any("bad_signature" in x for x in _invalid(c, wid)),
                note="a tampered reject is invalid: neither counted nor a veto; a validly signed reject veto is "
                     "covered by the offline matrix (reject_veto_from_* rows)")
            break

    try:
        latest = max(vq.parse_time(v["expires_at"]) for v in votes if isinstance(v, dict) and "expires_at" in v)
        later = latest + timedelta(seconds=int(pol["max_clock_skew_s"]) + 5)
        c = grade(req, votes, pol, later)
        row("D5", "evaluate the same live votes after expiry (+skew)", c, "insufficient",
            c["outcome"] != "green" and sum("vote_expired" in x for x in _invalid(c)) >= 1,
            note=f"graded_at={vq.fmt_time(later)}")
    except Exception as e:  # noqa: BLE001
        row("D5", "evaluate the same live votes after expiry (+skew)", None, "insufficient", False, note=str(e))

    for wid in (ACER, GH, HF):
        if wid in idx:
            t = copy.deepcopy(idx[wid][0])
            sig = bytearray(base64.b64decode(t["signature"]))
            sig[0] ^= 0x01
            t["signature"] = base64.b64encode(bytes(sig)).decode()
            c = grade(req, without(wid) + [t], pol, now)
            row("D6a", f"corrupt one signature byte of the {SHORT[wid]} live vote", c, "insufficient",
                c["outcome"] != "green" and any("bad_signature" in x for x in _invalid(c, wid)))
            break

    if policy_v1 is not None and ACER in idx:
        r1 = copy.deepcopy(req)
        r1["policy"]["quorum_policy_sha256"] = vq.policy_sha256(policy_v1)
        c = grade(r1, votes, policy_v1, now)
        row("D6b", "live votes graded under stale admission policy v1 (Acer pinned a86aa33f)", c, "insufficient",
            c["outcome"] != "green" and (any("key_id_mismatch" in x for x in _invalid(c, ACER))
                                         or any("policy_mismatch" in x for x in _invalid(c))),
            note="votes carry the v2 policy sha, so they are policy_mismatch under v1; the Acer key pin differs too")

    if ACER in idx and policy_v1 is not None:
        old = [w for w in policy_v1["witnesses"] if w["witness_id"] == ACER][0]["key_id"]
        t = copy.deepcopy(idx[ACER][0])
        t["key_id"] = old
        c = grade(req, without(ACER) + [t], pol, now)
        row("D6c", "Acer live vote re-labelled with stale key_id a86aa33f", c, "insufficient",
            c["outcome"] != "green" and any("key_id_mismatch" in x for x in _invalid(c, ACER)))

    for wid in (HF, GH, ACER):
        if wid in idx:
            t = copy.deepcopy(idx[wid][0])
            t["seq"] = int(t.get("seq", 0)) + 1
            c = grade(req, votes + [t], pol, now)
            c2 = grade(req, votes + [copy.deepcopy(idx[wid][0])], pol, now)
            row("D7", f"second, conflicting {SHORT[wid]} vote in the same round (seq changed, not re-signed)", c,
                "green (forged copy ignored)",
                c["outcome"] == base["outcome"] and c["approvals"] == base["approvals"]
                and any("bad_signature" in x for x in _invalid(c, wid)) and c2["approvals"] == base["approvals"],
                note="a genuinely signed conflicting vote (true equivocation) needs the witness private key; "
                     "that case is covered by the offline matrix (equivocation_* rows)")
            break

    if votes:
        c = grade(req, votes + [copy.deepcopy(votes[0])], pol, now)
        row("D7b", "duplicate identical vote submitted twice", c, base["outcome"],
            c["outcome"] == base["outcome"] and c["approvals"] == base["approvals"])

    a_missing = aa.evaluate_activation(base, None)
    wrong = {"schema": aa.ANCHOR_SCHEMA, "verified": True, "certificate_digest": "00" * 32}
    a_wrong = aa.evaluate_activation(base, wrong)
    unver = {"schema": aa.ANCHOR_SCHEMA, "verified": False, "certificate_digest": base.get("certificate_digest")}
    a_unver = aa.evaluate_activation(base, unver)
    rows.append({"id": "D8", "scenario": "Rekor anchor missing / for another certificate / unverified",
                 "outcome": base["outcome"], "expected": "activation blocked",
                 "activation": {"missing": a_missing, "wrong_certificate": a_wrong, "unverified": a_unver},
                 "pass": base["outcome"] != "green" or (
                     a_missing["activation"] == "blocked" and "anchor_required" in a_missing["reasons"]
                     and a_wrong["activation"] == "blocked" and a_unver["activation"] == "blocked"),
                 "note": "no Rekor entry written; anchor evidence is evaluated only"})

    if votes:
        t = copy.deepcopy(votes[0])
        t["round_id"] = t["round_id"] + "-replay"
        c = grade(req, list(votes[1:]) + [t], pol, now)
        row("D9", f"replay {SHORT.get(votes[0].get('witness_id'), '?')} vote with a different round_id", c,
            "insufficient", c["outcome"] != "green" and any("round_mismatch" in x for x in _invalid(c)))

    return {"tool": TOOL, "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "policy_id": pol["policy_id"], "policy_sha256": vq.policy_sha256(pol),
            "request_digest": vq.request_digest(req), "round_id": req["round"]["round_id"],
            "boot_id": req.get("boot_id"), "votes": summarize_votes(votes),
            "spend": {"cf_leaves": 0, "rekor_entries": 0},
            "scenarios": rows, "all_pass": all(r["pass"] for r in rows)}


def drill_markdown(rep: Dict[str, Any], collection: Optional[Dict[str, Any]] = None) -> str:
    L = ["# ARDA admission-tier quorum: live 3-of-4 round + controlled failure-mode drill", "",
         f"- Generated: {rep['generated_at']} (UTC)",
         f"- Policy: {rep['policy_id']} sha256 {rep['policy_sha256']}",
         f"- Round: {rep['round_id']}  boot: {rep['boot_id']}",
         f"- Request digest: {rep['request_digest']}",
         "- Spend: 0 CF leaves, 0 Rekor entries",
         f"- All expectations met: {rep['all_pass']}", ""]
    if collection:
        L += ["## Collection", "", "~~~json", json.dumps(collection, indent=2, sort_keys=True), "~~~", ""]
    L += ["## Votes", "", "| Witness | Decision | Key | Scheme | Issued | Expires | Failed checks |",
          "|---|---|---|---|---|---|---|"]
    for v in rep["votes"]:
        L.append(f"| {v['witness_id']} | {v['decision']} | {str(v['key_id'])[:8]} | {v['sig_scheme']} | {v['issued_at']} | "
                 f"{v['expires_at']} | {', '.join(v['failed_checks']) or '-'} |")
    L += ["", "## Drill", "", "| ID | Scenario | Outcome | Expected | Reasons | Invalid | Pass | Note |",
          "|---|---|---|---|---|---|---|---|"]
    for r in rep["scenarios"]:
        L.append(f"| {r['id']} | {r['scenario']} | {r['outcome']} | {r['expected']} | {'; '.join(r.get('reasons') or []) or '-'} | "
                 f"{'; '.join(r.get('invalid') or []) or '-'} | {'PASS' if r['pass'] else 'FAIL'} | {r.get('note', '')} |")
    return "\n".join(L) + "\n"


# ------------------------------------------------------------------ modes
def verify_only(a) -> int:
    rc = 0
    pol, psha = load_policy_v2(a.policy)
    log(f"policy v2 {pol['policy_id']} sha256={psha} k={pol['k']} n={len(pol['witnesses'])} "
        f"min_domains={pol['min_distinct_domains']} require_rekor={pol['require_rekor']}")
    for w in pol["witnesses"]:
        log(f"  witness {w['witness_id']} key_id={w['key_id'][:8]} domain={w['failure_domain']} required={w['required']}")
    log(f"installed /etc/arda/quorum admission policy: {json.dumps(installed_admission_policy(), sort_keys=True)}")
    for c in Q30_CANDIDATES:
        if c.is_file():
            log(f"q-30 present: {c} sha256={sha256_file(c)}")
            break
    else:
        log("FAIL q-30 not found"); rc = 1
    pins = HERE / "pins" / "pins-admission-v2.json"
    if pins.is_file():
        d = read_json(pins)
        ok = d.get("quorum_policy_sha256") == psha and all(d.get(k) == v for k, v in BINDING.items())
        log(f"pins {pins} sha256={sha256_file(pins)} bound_to_v2_and_gen17={ok}")
        rc |= 0 if ok else 1
    else:
        log(f"FAIL missing {pins}"); rc = 1
    if shutil.which("gh"):
        r = subprocess.run(["gh", "auth", "status"], capture_output=True, text=True)
        log(f"gh auth: {'ok' if r.returncode == 0 else 'not logged in'}")
    print("VERIFY_OK" if rc == 0 else "VERIFY_FAIL")
    return rc


def prepare_request(a, out: Path) -> int:
    pol, psha = load_policy_v2(a.policy)
    req = build_admission_request(pol, psha)
    p = out / "admission-request.json"
    write_json(p, req, 0o644)
    raw_sha = sha256_file(p)
    digest = vq.request_digest(req)
    name = f"admission-request-{digest}.json"
    url = f"https://raw.githubusercontent.com/{GH_REPO}/{GH_REQUEST_BRANCH}/requests/{name}"
    repo_dir = "~/arda-gen14-work/gen16-boot-release-authority"
    publish = (f"cd {repo_dir} && git fetch -q origin && WT=$(mktemp -d /tmp/arda-quorum-requests.XXXX) && "
               f"if git ls-remote --exit-code --heads origin {GH_REQUEST_BRANCH} >/dev/null; then "
               f"git worktree add -q $WT -B {GH_REQUEST_BRANCH} origin/{GH_REQUEST_BRANCH}; else "
               f"git worktree add -q --detach $WT origin/main && git -C $WT checkout -q --orphan {GH_REQUEST_BRANCH} && "
               f"git -C $WT rm -rfq --cached . && git -C $WT clean -fdq && "
               f"git -C $WT commit -q --allow-empty -m 'admission quorum request publication branch'; fi && "
               f"mkdir -p $WT/requests && cp {p} $WT/requests/{name} && git -C $WT add requests/{name} && "
               f"git -C $WT commit -q -m 'admission request {digest[:12]}' && git -C $WT push origin {GH_REQUEST_BRANCH}; "
               f"git worktree remove --force $WT")
    info = {"request_path": str(p), "request_file_sha256": raw_sha, "request_digest": digest,
            "round_id": req["round"]["round_id"], "expires_at": req["round"]["expires_at"],
            "policy_sha256": psha, "tier": req["policy"]["tier"], "public_url_after_publish": url,
            "publish_command_NOT_executed": publish,
            "publish_check_NOT_executed": f"curl -fsSL {url} | sha256sum   # must equal {raw_sha}",
            "dispatch_command_NOT_executed": f"gh workflow run arda-quorum-vote.yml -R {GH_REPO} --ref main "
                                             f"-f tier=admission -f request_digest={digest} -f request_url={url}",
            "approval": "arda-quorum-admission environment requires reviewer Byron2306: approve the pending deployment "
                        "in the Actions UI (round TTL 900 s, so approve promptly)"}
    write_json(out / "prepare-request.json", info)
    print(json.dumps(info, indent=2, sort_keys=True))
    print("PREPARE_REQUEST_OK")
    return 0


def live(a, out: Path) -> int:
    pol, psha = load_policy_v2(a.policy)
    rp = Path(a.request) if a.request else out / "admission-request.json"
    if not rp.is_file():
        log(f"REFUSE: request {rp} missing; run --prepare-request first (same --out-dir)")
        return 1
    req = read_json(rp)
    if req["policy"].get("tier") != "admission" or req["policy"].get("quorum_policy_sha256") != psha:
        log("REFUSE: saved request is not bound to admission policy v2")
        return 1
    fresh, left = request_fresh(req)
    log(f"request round {req['round']['round_id']} expires in {left:.0f}s")
    if not fresh:
        log("REFUSE: request round expired or about to expire; run --prepare-request again")
        return 1
    log("Cloudflare is never contacted by q-35 (each CF vote spends 1 HSS leaf); Rekor is never written")
    q30, _ = load_q30()
    cfg = q30.load_config()
    votes, errors = collect_http(q30, cfg, req, [ACER, HF])
    digest = vq.request_digest(req)
    gh_status = "not_provided"
    if a.github_vote:
        votes.append(read_json(Path(a.github_vote))); gh_status = f"file:{a.github_vote}"
    elif a.github_run:
        deadline = time.time() + a.github_wait_s
        while True:
            v, gh_status = github_vote_from_run(a.github_run, digest, out)
            if v is not None or time.time() > deadline:
                break
            log(f"github vote not ready ({gh_status}); waiting 20s")
            time.sleep(20)
        if v is not None:
            votes.append(v)
    collection = {"collector": TOOL, "collected_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                  "witness_errors": errors, "github": gh_status, "cloudflare": "intentionally absent (excluded)",
                  "votes_collected": [v.get("witness_id") for v in votes]}
    write_json(out / "admission-votes.json", {"request_digest": digest, "votes": votes, "collection": collection})
    cert = grade(req, votes, pol)
    write_json(out / "admission-certificate.json", cert)
    act = aa.evaluate_activation(cert, None)
    log(f"admission outcome={cert['outcome']} approvals={cert['approvals']} rejects={cert['rejects']} "
        f"invalid={cert['invalid']} reasons={cert['reasons']} activation={act['activation']} {act['reasons']}")
    rep = run_drill(req, votes, pol, read_json(POLICY_V1) if POLICY_V1.is_file() else None)
    write_json(out / "admission-drill-report.json", rep)
    (out / "admission-drill-report.md").write_text(drill_markdown(rep, collection), encoding="utf-8")
    for r in rep["scenarios"]:
        log(f"{'PASS' if r['pass'] else 'FAIL'} [{r['id']}] {r['scenario']}: outcome={r['outcome']} reasons={r.get('reasons')}")
    print(f"ADMISSION_LIVE_OUTCOME={cert['outcome']}")
    print("ADMISSION_DRILL=" + ("PASS" if rep["all_pass"] else "FAIL"))
    return 0 if rep["all_pass"] else 1


def drill_only(a, out: Path) -> int:
    src = Path(a.from_dir) if a.from_dir else out
    pol, _ = load_policy_v2(a.policy)
    req = read_json(src / "admission-request.json")
    votes = read_json(src / "admission-votes.json")["votes"]
    rep = run_drill(req, votes, pol, read_json(POLICY_V1) if POLICY_V1.is_file() else None)
    write_json(out / "admission-drill-report.rerun.json", rep)
    for r in rep["scenarios"]:
        log(f"{'PASS' if r['pass'] else 'FAIL'} [{r['id']}] {r['scenario']}: outcome={r['outcome']}")
    print("ADMISSION_DRILL=" + ("PASS" if rep["all_pass"] else "FAIL"))
    return 0 if rep["all_pass"] else 1


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--dry-run", action="store_true", help="default: build request + fresh quote, contact nobody")
    g.add_argument("--verify-only", action="store_true")
    g.add_argument("--prepare-request", action="store_true")
    g.add_argument("--live", action="store_true")
    g.add_argument("--drill", action="store_true")
    ap.add_argument("--exclude", default="cloudflare", help="accepted for clarity; Cloudflare is always excluded")
    ap.add_argument("--out-dir", type=Path, default=None)
    ap.add_argument("--policy", type=Path, default=None)
    ap.add_argument("--request", type=Path, default=None)
    ap.add_argument("--github-vote", type=Path, default=None)
    ap.add_argument("--github-run", default=None)
    ap.add_argument("--github-wait-s", type=int, default=0)
    ap.add_argument("--from-dir", type=Path, default=None)
    a = ap.parse_args(argv)
    stamp = datetime.now().strftime("%Y%m%dT%H%M%S")
    out = a.out_dir or (a.from_dir if (a.drill and a.from_dir) else operator_home() / f"gen17-admission-quorum-{stamp}")
    out = Path(out)
    guard_out(out)
    out.mkdir(parents=True, exist_ok=True)
    mode = ("live" if a.live else "prepare-request" if a.prepare_request else "verify-only" if a.verify_only
            else "drill" if a.drill else "dry-run")
    log(f"mode={mode} out={out}")
    try:
        if a.verify_only:
            return verify_only(a)
        if a.prepare_request:
            return prepare_request(a, out)
        if a.live:
            return live(a, out)
        if a.drill:
            return drill_only(a, out)
        pol, psha = load_policy_v2(a.policy)
        req = build_admission_request(pol, psha)
        write_json(out / "admission-request.dry-run.json", req)
        log(f"DRY-RUN request round={req['round']['round_id']} digest={vq.request_digest(req)} tier={req['policy']['tier']} "
            f"policy={req['policy']['quorum_policy_sha256'][:8]} binding={req['software_binding']}")
        print("DRY_RUN_OK")
        return 0
    finally:
        chown_to_operator(out)


if __name__ == "__main__":
    raise SystemExit(main())
