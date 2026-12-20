#!/usr/bin/env python3
"""GEN16 single-process quorum collector (generated from g15_collect.py by make_g16_collect.py). Byron runs the live modes.

The R13 challenge lives 120 s and tools/production_admission.activate re-checks it at activation
time, so capture -> 3 votes -> certificate -> Rekor -> permit -> activation must all happen inside
that window. The GitHub authorities (review vote, Rekor, permit) are dispatched and approved
BEFORE the capture (ready-first, PR #35); this process then does the timed part in one go:

  capture  R13 capture (attest_cloud as byron/tss, or --capture-file); window anchored here
  votes    GitHub (review inbox) + HF + Cloudflare in parallel, each with its own timeout
  cert     certificate assembled and checked with the pinned R13 gate (verify_with_r13)
  rekor    certificate digest -> Rekor inbox; bundle downloaded
  permit   {certificate, bundle, permit_id, not_after} -> permit inbox; permit verified locally
  activate evidence installed (sudo -n) and the protected launcher run   [only with --activate]

Every stage is timed (timing.jsonl + a table) and guarded: a stage does not start unless enough of
the window is left (GUARDS), so a slow attempt stops BEFORE activation and never consumes the host
review. A failed attempt costs at most one Cloudflare HSS leaf and one Rekor entry.

Subcommands
  predispatch --review-ref REF [--dry-run]   dispatch the 3 ready-first runs, write a state file
  ready --state FILE                         wait for the 3 readiness artifacts, check HF/CF health
  collect --state FILE [--stop-before S | --activate]       live attempt (default stops before activate)
  collect --rehearse  (alias --dry-run)      fully offline rehearsal: disposable keys, synthetic TPM
                                             capture, fixture Rekor, guest journal. No network, no gh,
                                             no sudo, no CF leaf, no workflow. Uses the REAL verifiers.
No secret is printed or written: review tokens come from the environment or a hidden prompt, the
HF token from ~/.cache/huggingface/token, and only digests are logged.
"""
import argparse
import base64
import concurrent.futures as cf
import contextlib
import getpass
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

HOME = Path.home()
PREP = HOME / "arda-gen16-prep"
OUT = Path(os.environ.get("G16_COLLECT_OUT", str(PREP / "out")))
REPO_DEFAULT = Path(os.environ.get("G16_WITNESS_REPO", str(HOME / "arda-gen16-work/arda-pq-witnesses-collector")))
APPROVAL = Path("/etc/arda/gen16-admission")
LAUNCHER = "/usr/local/libexec/arda/gen16-host-bootstrap.py"
GH_REPO = "Byron2306/arda-pq-witnesses"
HF_URL = "https://byron230686-arda-pq-policy-witness.hf.space"
CF_URL = "https://arda-pq-release-witness.dio-workflows.workers.dev"
AK_HANDLE = "0x81000130"
R13_TOKEN = HOME / ".local/state/arda-r13-cloudflare-test-45abb5ae/lenovo.token"
VERIFIER_ID = "cloudflare-r13-v2"
PROVIDERS = ("github", "hf", "cloudflare")
STAGES = ("votes", "rekor", "permit", "activate")
# Seconds of R13 window that must be left before a stage may START.
# activate=25: the host re-verifies R13 only after its read-only checkpoint + canary, and the permit
# again after the review is consumed, so a late start can burn that certificate's review.
GUARDS = {"votes": 60, "rekor": 30, "permit": 18, "activate": 25}
ARTIFACTS = {"review_ready": "arda-github-review-ready", "rekor_ready": "arda-rekor-ready",
             "permit_ready": "arda-gen14-permit-ready", "vote": "arda-github-pq-review-vote",
             "rekor": "arda-rekor-commitment", "permit": "arda-gen14-admission-permit-"}
# Rehearsal latency model (seconds). Estimates until the live probe; override with --latency.
LATENCY_ESTIMATE = {"capture": 5.0, "github": 18.0, "hf": 4.0, "cloudflare": 5.0,
                    "rekor": 22.0, "permit": 14.0, "activate": 20.0}


class Abort(Exception):
    """Stop the attempt. Raised before a stage starts when the window is too short."""


def need(ok, reason):
    if not ok:
        raise Abort(reason)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def safe_reason(exc):
    text = str(exc)
    return text if re.fullmatch(r"[A-Za-z0-9_:. /=,<>-]{1,160}", text) else type(exc).__name__


def load_repo(repo, *, tests=False):
    for p in ([repo / "tests"] if tests else []) + [repo / "reviewed-runtime", repo]:
        if str(p) not in sys.path:
            sys.path.insert(0, str(p))


# ----------------------------------------------------------------------------- clock and timing
class RealClock:
    virtual = False

    def time(self):
        return time.time()

    def now(self):
        return int(self.time())

    def advance_to(self, t):  # live time cannot be advanced; providers really take that long
        pass


class VirtualClock(RealClock):
    """Wall clock plus modeled provider latency. Concurrent stages advance to the max, not the sum."""
    virtual = True

    def __init__(self):
        self.offset, self.lock = 0.0, threading.Lock()

    def time(self):
        return time.time() + self.offset

    def advance_to(self, t):
        with self.lock:
            self.offset = max(self.offset, t - time.time())


class Timeline:
    def __init__(self, clock, run_dir, out=sys.stdout):
        self.clock, self.run_dir, self.out = clock, run_dir, out
        self.t0 = self.expires = None
        self.rows = []
        self.lock = threading.Lock()

    def anchor(self, issued_at, expires_at):
        self.t0, self.expires = issued_at, expires_at

    def rel(self, t):
        return None if self.t0 is None else round(t - self.t0, 2)

    def remaining(self):
        return None if self.expires is None else self.expires - self.clock.time()

    def record(self, stage, start, end, ok, **extra):
        row = dict(stage=stage, start_s=self.rel(start), end_s=self.rel(end),
                   seconds=round(end - start, 2), ok=ok, **extra)
        if self.expires is not None:
            row["window_left_s"] = round(self.expires - end, 2)
        with self.lock:
            self.rows.append(row)
            with open(self.run_dir / "timing.jsonl", "a") as f:
                f.write(json.dumps(row, sort_keys=True) + "\n")
        left = "" if "window_left_s" not in row else f"  left={row['window_left_s']:6.1f}s"
        at = "" if row["end_s"] is None else f"  t+{row['end_s']:6.1f}s"
        print(f"[timing] {stage:<16} {row['seconds']:6.2f}s{at}{left}  {'ok' if ok else 'FAILED'}"
              + (f"  {extra.get('note')}" if extra.get("note") else ""), file=self.out, flush=True)
        return row

    @contextlib.contextmanager
    def stage(self, name, **extra):
        start = self.clock.time()
        try:
            yield
        except Abort as exc:
            self.record(name, start, self.clock.time(), False, note=safe_reason(exc), **extra)
            raise
        except Exception as exc:  # verifier refusals (ValueError etc.) end the attempt as an Abort
            self.record(name, start, self.clock.time(), False, note=safe_reason(exc), **extra)
            raise Abort(f"{name}:{safe_reason(exc)}") from exc
        self.record(name, start, self.clock.time(), True, **extra)

    def guard(self, stage, guards):
        left = self.remaining()
        need(left is not None and left >= guards[stage],
             f"window_guard:{stage}:left={left if left is None else round(left, 1)}<{guards[stage]}")


# ----------------------------------------------------------------------------- context
class Context:
    """Pinned inputs that activation will use, loaded and cross-checked before the capture."""

    def __init__(self, *, request_raw, context_raw, context_sha256, enrollment_raw, release_pem,
                 verifier_pem, ak_pem, approved_pcrs_raw):
        from arda_quorum.quorum import strict_load
        from arda_quorum.r13_bridge import PinnedR13
        from tools import production_admission as pa
        self.request_raw, self.context_raw, self.context_sha256 = request_raw, context_raw, context_sha256
        self.trusted, self.expected, self.plan, self.deployment = pa.admission_context(
            context_raw, context_sha256, request_raw)
        need(sha(enrollment_raw) == self.trusted["enrollment_sha256"], "enrollment_pin")
        need(sha(release_pem) == self.trusted["release_key_pem_sha256"], "release_key_pin")
        self.enrollment_raw, self.policy = enrollment_raw, strict_load(enrollment_raw)
        self.release_pem = release_pem
        self.verifier_pem, self.ak_pem, self.approved_pcrs_raw = verifier_pem, ak_pem, approved_pcrs_raw
        d = self.deployment
        self.gate = PinnedR13(verifier_pem, ak_pem, strict_load(approved_pcrs_raw), dict(
            verifier_spki_sha256=d["r13_verifier_spki_sha256"], ak_spki_sha256=d["r13_ak_spki_sha256"],
            policy_sha256=d["r13_policy_sha256"], node_id=d["r13_subject_node_id"], verifier_id=VERIFIER_ID))
        self.boot_id = self.expected["boot_id"]

    def summary(self):
        return dict(request_sha256=sha(self.request_raw), context_sha256=self.context_sha256,
                    boot_id=self.boot_id, manifest_id=self.expected["manifest_id"],
                    enrollment_epoch=self.policy["epoch"], enrollment_expires_at=self.policy["expires_at"])


def build_proposal(ctx, evidence, capture):
    expected = dict(ctx.expected, r13_evidence_sha256=sha(canonical(capture)))
    # issued_at = the R13 receipt time (verifier clock): never ahead of any provider's clock.
    return dict(expected, schema="arda.pq.proposal.v1", action="review_staged_release",
                proposal_id=secrets.token_hex(16), nonce=secrets.token_hex(32), epoch=ctx.policy["epoch"],
                policy_sha256=sha(canonical(ctx.policy)), issued_at=evidence["issued_at"],
                expires_at=evidence["expires_at"]), expected


# ----------------------------------------------------------------------------- the collector
def collect(ctx, ports, timeline, *, stop_before=None, guards=GUARDS, backends=None):
    """Run one attempt. Returns a summary dict; raises Abort on a guard or a refusal."""
    from arda_quorum.quorum import strict_load
    from arda_quorum.r13_bridge import verify_with_r13
    from arda_quorum.crypto import Backends
    from tools import production_admission as pa
    backends = backends or Backends()
    clock, run = timeline.clock, timeline.run_dir
    result = dict(stopped_before=None, activated=False)

    # 1. capture: the window starts at the challenge's issued_at
    with timeline.stage("capture"):
        capture_raw = ports.capture(run)
        capture = strict_load(capture_raw)
        challenge = capture["issued_challenge"]["challenge"]
        timeline.anchor(challenge["issued_at"], challenge["expires_at"])
        evidence = ctx.gate.verify(capture, expected_boot=ctx.boot_id, now=clock.now())
        need(evidence["r13_valid"], "capture_refused:" + str(evidence.get("reason", ""))[:80])
        timeline.anchor(challenge["issued_at"], min(challenge["expires_at"], evidence["expires_at"]))
    if not (run / "r13-capture.json").exists():
        (run / "r13-capture.json").write_bytes(capture_raw)
    result["r13"] = dict(capture_sha256=evidence["capture_sha256"], issued_at=challenge["issued_at"],
                         expires_at=timeline.expires)
    if stop_before == "votes":
        result["stopped_before"] = "votes"
        return result

    # 2. votes, concurrently
    timeline.guard("votes", guards)
    proposal, expected = build_proposal(ctx, evidence, capture)
    request = dict(schema="arda.pq.witness_request.v1", proposal=proposal, capture=capture)
    (run / "witness-request.json").write_bytes(canonical(request))
    votes, failures = {}, {}
    with timeline.stage("votes"):
        started = clock.time()
        budget = timeline.remaining() - guards["rekor"]
        need(budget > 0, "window_guard:votes_budget")
        pool = cf.ThreadPoolExecutor(max_workers=3, thread_name_prefix="vote")
        futures = {pool.submit(_timed_vote, ports, timeline, p, request, started, budget): p for p in PROVIDERS}
        done, pending = cf.wait(futures, timeout=budget)
        for fut in done:
            p = futures[fut]
            try:
                votes[p] = fut.result()
            except Exception as exc:  # noqa: BLE001 - provider details are never echoed
                failures[p] = safe_reason(exc)
        for fut in pending:
            failures[futures[fut]] = "timeout"
        pool.shutdown(wait=False, cancel_futures=True)
        need(not failures, "votes_failed:" + ",".join(f"{k}={v}" for k, v in sorted(failures.items())))

    # 3. certificate
    with timeline.stage("certificate"):
        certificate = dict(proposal=proposal, votes=[votes[p] for p in PROVIDERS])
        cert_raw = canonical(certificate)
        checked = verify_with_r13(certificate, ctx.policy, expected=expected, capture=capture,
                                  r13_gate=ctx.gate, now=clock.now(), backends=backends)
        need(checked.get("quorum_valid") is True and checked.get("r13_valid") is True,
             "certificate_refused:" + str(checked.get("reason", ""))[:120])
        cert_sha = checked["certificate_sha256"]
        need(cert_sha == sha(cert_raw), "certificate_digest")
        (run / "certificate.json").write_bytes(cert_raw)
    not_after = checked["expires_at"]
    result["certificate"] = dict(certificate_sha256=cert_sha, not_after=not_after,
                                 hss_leaf=checked.get("hss_leaf"))
    if stop_before == "rekor":
        result["stopped_before"] = "rekor"
        return result

    # 4. Rekor
    timeline.guard("rekor", guards)
    with timeline.stage("rekor"):
        bundle_raw = ports.rekor(cert_sha, certificate, clock.time())
        bundle_sha = sha(bundle_raw)
        (run / "rekor-bundle.json").write_bytes(bundle_raw)
    result["rekor"] = dict(bundle_sha256=bundle_sha)
    if stop_before == "permit":
        result["stopped_before"] = "permit"
        return result

    # 5. permit
    timeline.guard("permit", guards)
    permit_id = pa.bound_permit_id(ctx.context_sha256, cert_sha, bundle_sha)
    fields = dict(certificate_sha256=cert_sha, rekor_bundle_sha256=bundle_sha, permit_id=permit_id,
                  not_after=str(not_after))
    with timeline.stage("permit"):
        permit_raw = ports.permit(fields, clock.time())
        envelope = strict_load(permit_raw)
        key = _load_pem(ctx.release_pem)
        permit = pa.verify_admission_permit(envelope, key, ctx.plan, ctx.boot_id, clock.now(), pa.AttemptTime())
        p = permit.payload
        need(p["permit_id"] == permit_id and p["certificate_sha256"] == cert_sha
             and p["rekor_bundle_sha256"] == bundle_sha and p["context_sha256"] == ctx.context_sha256
             and p["expires_at"] <= not_after and p["issued_at"] >= proposal["issued_at"], "permit_binding")
        (run / "permit.json").write_bytes(permit_raw)
    result["permit"] = dict(permit_id=permit_id, expires_at=p["expires_at"])
    if stop_before == "activate":
        result["stopped_before"] = "activate"
        return result

    # 6. activation
    timeline.guard("activate", guards)
    need(clock.now() + 3 <= p["expires_at"], "permit_too_close_to_expiry")
    files = {"certificate.json": cert_raw, "r13-capture.json": capture_raw,
             "permit.json": permit_raw, "rekor-bundle.json": bundle_raw}
    with timeline.stage("activate"):
        outcome = ports.activate(files, clock.time())
    result.update(activated=True, activation=outcome)
    return result


def _timed_vote(ports, timeline, provider, request, started, budget):
    # All three start at `started`. A rehearsal stand-in reports its own modeled end time
    # (ports.local_end), because the shared virtual clock only moves to the slowest one.
    def end():
        return getattr(ports, "local_end", {}).get(provider) or timeline.clock.time()
    try:
        vote = ports.vote(provider, request, started, budget)
        need(type(vote) is dict and vote.keys() == {"payload", "signature_b64"}
             and type(vote["payload"]) is dict and vote["payload"].get("provider") == provider,
             f"{provider}_vote_shape")
    except BaseException as exc:
        timeline.record("vote:" + provider, started, end(), False, note=safe_reason(exc))
        raise
    timeline.record("vote:" + provider, started, end(), True)
    return vote


def _load_pem(pem):
    from cryptography.hazmat.primitives.serialization import load_pem_public_key
    return load_pem_public_key(pem)


# ----------------------------------------------------------------------------- live ports
def _gh(*args, input_bytes=None, timeout=60):
    run = subprocess.run(["gh", *args], input=input_bytes, capture_output=True, timeout=timeout)
    if run.returncode != 0:
        raise Abort("gh_failed:" + " ".join(a for a in args[:2]))
    return run.stdout


def _gh_download(run_id, name, dest, budget=20.0):
    """Download one artifact, robust to a run that is still in progress: retry `gh run download`
    and fall back to the artifacts API zip, until `budget` seconds pass. Public artifacts only."""
    import io, zipfile
    dest = Path(dest)
    deadline = time.monotonic() + budget
    last = "none"
    while True:
        left = max(3.0, deadline - time.monotonic())
        try:
            _gh("run", "download", str(run_id), "-R", GH_REPO, "-n", name, "-D", str(dest), timeout=min(15, left))
            if dest.is_dir() and any(dest.iterdir()):
                return dest
            last = "run_download:empty"
        except (Abort, subprocess.TimeoutExpired) as exc:
            last = "run_download:" + type(exc).__name__
        try:
            ids = _gh("api", f"repos/{GH_REPO}/actions/runs/{run_id}/artifacts", "--jq",
                      f'.artifacts[] | select(.name=="{name}" and (.expired|not)) | .id', timeout=min(10, left)).split()
            if ids:
                z = _gh("api", f"repos/{GH_REPO}/actions/artifacts/{ids[-1].decode()}/zip", timeout=min(15, left))
                if z[:2] == b"PK":
                    dest.mkdir(parents=True, exist_ok=True)
                    zipfile.ZipFile(io.BytesIO(z)).extractall(dest)
                    return dest
                last = "api_zip:not_zip"
            else:
                last += ",api_zip:not_listed"
        except (Abort, subprocess.TimeoutExpired, zipfile.BadZipFile, OSError) as exc:
            last += ",api_zip:" + type(exc).__name__
        if time.monotonic() + 1 >= deadline:
            raise Abort("gh_download_failed:" + name + ":" + last)
        time.sleep(1)

class LivePorts:
    """Real providers. Only constructed by `collect` without --rehearse."""

    def __init__(self, repo, state, run_dir, *, capture_file=None, token_file=R13_TOKEN,
                 hf_token=None, hf_review=None, cf_review=None, sudo="sudo"):
        load_repo(repo)
        from tools import gen14_inbox
        self.inbox, self.repo, self.state, self.run = gen14_inbox, repo, state, run_dir
        self.capture_file, self.token_file = capture_file, Path(token_file)
        self.__hf_token, self.__hf_review, self.__cf_review = hf_token, hf_review, cf_review
        self.sudo, self.ctx = sudo, None

    # capture
    def capture(self, run):
        if self.capture_file:
            return Path(self.capture_file).read_bytes()
        d = self.ctx.deployment
        out = run / "r13-capture.json"
        cmd = [sys.executable, "-I", "-c",
               "import sys,runpy; sys.path.insert(0, sys.argv.pop(1)); "
               "runpy.run_module('backend.services.r13.attest_cloud', run_name='__main__', alter_sys=True)",
               str(self.repo / "reviewed-runtime"),
               "--token-file", str(self.token_file), "--node-id", d["r13_subject_node_id"],
               "--verifier-id", VERIFIER_ID, "--verifier-public-key", str(self.run / "r13-verifier-public.pem"),
               "--verifier-spki-sha256", d["r13_verifier_spki_sha256"], "--policy-sha256", d["r13_policy_sha256"],
               "--ak-handle", AK_HANDLE, "--out", str(out)]
        r = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=45)
        last = [l for l in (r.stdout + r.stderr).splitlines() if l.startswith("R13_V2_")]
        need(r.returncode == 0 and out.exists(), "capture_failed:" + (last[-1][:100] if last else str(r.returncode)))
        return out.read_bytes()

    # votes
    def vote(self, provider, request, started, budget):
        if provider == "github":
            s = self.state
            self.inbox.post("review", s["session"], s["review_run"], s.get("review_attempt", "1"), request, call=_gh)
            return self._artifact_json(s["review_run"], ARTIFACTS["vote"], "github-vote.json", budget)
        if provider == "hf":
            headers = {"Authorization": "Bearer " + self.__hf_token, "X-ARDA-Review-Token": self.__hf_review}
            return self._post(HF_URL + "/v1/review-vote", request, headers, budget, retry=True)["vote"]
        headers = {"X-ARDA-Review-Token": self.__cf_review}
        # A retry of the SAME proposal is answered from the worker's vote cache (no new leaf).
        return self._post(CF_URL + "/v1/review-vote", request, headers, budget, retry=True)["vote"]

    def _post(self, url, body, headers, budget, retry):
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
        data = canonical(body)
        last = None
        for attempt in range(2 if retry else 1):
            req = urllib.request.Request(url, data=data, method="POST", headers=dict(
                headers, **{"Content-Type": "application/json", "User-Agent": "ARDA-Gen16-Collector"}))
            try:
                with opener.open(req, timeout=max(3, min(budget, 30))) as resp:
                    raw = resp.read(200001)
                need(len(raw) <= 200000, "response_size")
                return json.loads(raw)
            except urllib.error.HTTPError as exc:
                last = f"http_{exc.code}"
                if exc.code < 500 and exc.code != 409:
                    break
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                last = type(exc).__name__
            time.sleep(1)
        raise Abort(f"{url.split('//')[1].split('.')[0]}:{last}")

    def _artifact_json(self, run_id, name, filename, timeout):
        self.inbox.wait_for(run_id, name, timeout, call=_gh, interval=1.0)
        d = self.run / ("dl-" + name)
        _gh_download(run_id, name, d, budget=20)
        return json.loads((d / filename).read_bytes())

    def rekor(self, cert_sha, certificate, started):
        from arda_quorum.proposal import public_commitment
        s = self.state
        self.inbox.post("rekor", s["session"], s["rekor_run"], s.get("rekor_attempt", "1"), cert_sha, call=_gh)
        self.inbox.wait_for(s["rekor_run"], ARTIFACTS["rekor"], 90, call=_gh, interval=1.0)
        d = self.run / "dl-rekor"
        _gh_download(s["rekor_run"], ARTIFACTS["rekor"], d, budget=20)
        need((d / "public-commitment.json").read_bytes() == canonical(public_commitment(certificate)),
             "rekor_commitment_mismatch")
        return (d / "public-commitment.json.sigstore.json").read_bytes()

    def permit(self, fields, started):
        s = self.state
        self.inbox.post("permit", s["session"], s["permit_run"], s.get("permit_attempt", "1"), fields, call=_gh)
        name = ARTIFACTS["permit"] + fields["permit_id"]
        self.inbox.wait_for(s["permit_run"], name, 60, call=_gh, interval=1.0)
        d = self.run / "dl-permit"
        _gh_download(s["permit_run"], name, d, budget=15)
        return (d / "gen14-permit.json").read_bytes()

    def activate(self, files, started):
        stage = self.run / "evidence"
        stage.mkdir(mode=0o700, exist_ok=True)
        for name, raw in files.items():
            (stage / name).write_bytes(raw)
            r = subprocess.run([self.sudo, "-n", "install", "-o", "root", "-g", "root", "-m", "0600",
                                str(stage / name), str(APPROVAL / "evidence" / name)],
                               stdin=subprocess.DEVNULL, capture_output=True, timeout=10)
            need(r.returncode == 0, "evidence_install_failed:" + name)
        r = subprocess.run([self.sudo, "-n", "/usr/bin/python3", "-I", "-S", "-B", LAUNCHER, "activate"],
                           stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=90)
        (self.run / "activation-stdout.json").write_text(r.stdout)
        try:
            out = json.loads(r.stdout.strip().splitlines()[-1])
        except (ValueError, IndexError):
            out = dict(status="UNPARSEABLE")
        need(r.returncode == 0 and out.get("status") == "GEN16_HOST_ACTIVATION_COMMITTED",
             "activation_not_confirmed:" + str(out.get("reason", out.get("status")))[:120])
        return out


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def load_live_context(approval, enrollment_path):
    def rd(name):
        return (approval / name).read_bytes()
    pin = rd("approved-context.sha256").decode("ascii").strip()
    raw = Path(enrollment_path).read_bytes() if enrollment_path else _enrollment_from_github()
    ctx_raw = rd("approved-context.json")
    trusted = json.loads(ctx_raw)
    if sha(raw) != trusted.get("enrollment_sha256") and sha(raw + b"\n") == trusted.get("enrollment_sha256"):
        raw += b"\n"
    return Context(request_raw=rd("reviewed-request.json"), context_raw=ctx_raw, context_sha256=pin,
                   enrollment_raw=raw, release_pem=rd("release-public.pem"),
                   verifier_pem=rd("r13-verifier-public.pem"), ak_pem=rd("r13-ak-public.pem"),
                   approved_pcrs_raw=rd("approved-pcrs.json"))


def _enrollment_from_github():
    out = _gh("api", f"repos/{GH_REPO}/actions/variables/ARDA_ENROLLMENT_JSON", "--jq", ".value")
    return out.rstrip(b"\n")


def _secret(env, prompt, pattern=r"[0-9a-f]{64}"):
    value = os.environ.get(env) or getpass.getpass(prompt + " (hidden): ")
    need(re.fullmatch(pattern, value or "") is not None, env + "_format")
    return value


# ----------------------------------------------------------------------------- offline guard
_BLOCKED = {"gh", "sudo", "curl", "wget", "wrangler", "ssh"}


def offline_guard():
    """Rehearsal only: refuse every socket and every gh/sudo/curl/wrangler/ssh subprocess."""
    import socket

    class NoNet(socket.socket):
        def connect(self, *a, **k):
            raise PermissionError("rehearsal_network_blocked")
        connect_ex = connect

    socket.socket = NoNet
    socket.create_connection = lambda *a, **k: (_ for _ in ()).throw(PermissionError("rehearsal_network_blocked"))
    real = subprocess.Popen.__init__

    def guarded(self, args, *a, **k):
        argv0 = Path(str(args[0] if isinstance(args, (list, tuple)) else str(args).split()[0])).name
        if argv0 in _BLOCKED:
            raise PermissionError("rehearsal_subprocess_blocked:" + argv0)
        return real(self, args, *a, **k)

    subprocess.Popen.__init__ = guarded


# ----------------------------------------------------------------------------- CLI
def new_run_dir(tag):
    OUT.mkdir(mode=0o700, exist_ok=True)
    d = OUT / f"collect-{tag}-{time.strftime('%Y%m%dT%H%M%S')}"
    d.mkdir(mode=0o700)
    return d


def print_table(timeline, result, out=sys.stdout):
    print("\n=== GEN16 collector timing (t = seconds since the R13 challenge was issued; window 120 s) ===",
          file=out)
    for r in timeline.rows:
        t = "" if r["end_s"] is None else f"t+{r['end_s']:6.1f}"
        left = "" if "window_left_s" not in r else f"left {r['window_left_s']:6.1f}"
        print(f"  {r['stage']:<16} {r['seconds']:6.2f}s  {t:>9}  {left:>11}  {'ok' if r['ok'] else 'FAILED'}",
              file=out)
    print(json.dumps(result, indent=2, sort_keys=True, default=str), file=out)


def parse_guards(items):
    guards = dict(GUARDS)
    for kv in items:
        k, v = kv.split("=", 1)
        need(k in guards and 0 <= int(v) < 120, "guard:" + k)
        guards[k] = int(v)
    return guards


def cmd_collect(a):
    repo = Path(a.repo).resolve()
    guards = parse_guards(a.guard)
    if a.rehearse:
        offline_guard()
        load_repo(repo, tests=True)
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import g16_collect_sim as sim  # noqa: E402 (offline only)
        latency = dict(LATENCY_ESTIMATE)
        if a.latency_profile:
            latency.update(json.loads(Path(a.latency_profile).read_text()))
        for kv in a.latency:
            k, v = kv.split("=", 1)
            need(k in latency, "latency_key:" + k)
            latency[k] = float(v)
        run = new_run_dir("rehearse")
        clock = RealClock() if a.real_sleep else VirtualClock()
        world = sim.World(repo, clock, latency, request_path=a.request, real_sleep=a.real_sleep,
                          faults=dict(f.split("=", 1) for f in a.fault))
        try:
            ctx, ports = world.context(), world.ports()
            timeline = Timeline(clock, run)
            print(f"REHEARSAL (offline) run dir {run}\nlatency model: {json.dumps(latency, sort_keys=True)}"
                  f"\nclock: {'real sleeps' if a.real_sleep else 'virtual (modeled latency, real compute)'}")
            return _finish(ctx, ports, timeline, run, a.stop_before, world.backends, mode="rehearse",
                           latency=latency, guards=guards)
        finally:
            world.close()
    # live
    load_repo(repo)
    stop = None if a.activate else (a.stop_before or "activate")
    capture_only = stop == "votes"   # live R13 capture probe: no GitHub runs, no provider tokens
    state = {} if capture_only else json.loads(Path(a.state).read_text())
    for k in () if capture_only else ("session", "review_run", "rekor_run", "permit_run"):
        need(k in state, "state_missing:" + k)
    if a.activate:
        need(a.stop_before is None, "activate_and_stop_before")
        typed = input("LIVE ACTIVATION of gen16 on the running ring0. Type ACTIVATE to continue: ")
        need(typed == "ACTIVATE", "operator_declined")
        sudo_ok = subprocess.run(["sudo", "-n", "true"], capture_output=True).returncode == 0
        need(sudo_ok, "run `sudo -v` first (the collector uses sudo -n only for evidence install + launcher)")
    ctx = load_live_context(Path(a.approval), a.enrollment)
    run = new_run_dir("live")
    (run / "r13-verifier-public.pem").write_bytes(ctx.verifier_pem)
    if capture_only:
        ports = LivePorts(repo, state, run, capture_file=a.capture_file, token_file=a.token_file)
    else:
        hf_token = os.environ.get("HF_TOKEN") or (HOME / ".cache/huggingface/token").read_text().strip()
        ports = LivePorts(repo, state, run, capture_file=a.capture_file, token_file=a.token_file, hf_token=hf_token,
                          hf_review=_secret("ARDA_HF_CLIENT_TOKEN", "HF review client token"),
                          cf_review=_secret("ARDA_CF_REVIEW_CLIENT_TOKEN", "CF review client token"))
    ports.ctx = ctx
    print(f"LIVE run dir {run}; stops before: {stop or 'nothing (ACTIVATE)'}\n{json.dumps(ctx.summary(), sort_keys=True)}")
    from arda_quorum.crypto import Backends
    return _finish(ctx, ports, Timeline(RealClock(), run), run, stop, Backends(), mode="live", guards=guards)


def _finish(ctx, ports, timeline, run, stop, backends, mode, latency=None, guards=GUARDS):
    code = 0
    try:
        result = collect(ctx, ports, timeline, stop_before=stop, backends=backends, guards=guards)
        result["status"] = "ACTIVATED" if result["activated"] else f"OK_STOPPED_BEFORE_{str(result['stopped_before']).upper()}"
    except Abort as exc:
        result, code = dict(status="ABORTED", reason=safe_reason(exc), activated=False), 2
    except Exception as exc:  # noqa: BLE001
        result, code = dict(status="ERROR", reason=safe_reason(exc), activated=False), 3
    result.update(mode=mode, context=ctx.summary(), run_dir=str(run), guards=guards)
    if latency:
        result["latency_model"] = latency
    last = [r for r in timeline.rows if r["end_s"] is not None]
    if last:
        result["last_stage_end_s"] = max(r["end_s"] for r in last)
    (run / "summary.json").write_text(json.dumps(dict(result, timing=timeline.rows), indent=2, sort_keys=True,
                                                 default=str) + "\n")
    print_table(timeline, result)
    return code


def cmd_predispatch(a):
    load_repo(Path(a.repo).resolve())
    approval = Path(a.approval)
    ctx_pin = (approval / "approved-context.sha256").read_text().strip()
    request = json.loads((approval / "reviewed-request.json").read_bytes())
    plan_b64 = base64.b64encode(canonical(request["activation_plan"])).decode("ascii")
    session = secrets.token_hex(32)
    calls = [("arda-pq-review.yml", a.review_ref, [f"session={session}"]),
             ("arda-rekor-commitment.yml", "main", [f"session={session}"]),
             ("arda-gen14-permit.yml", "main", [f"plan_b64={plan_b64}", f"boot_id={request['boot_id']}",
                                                f"context_sha256={ctx_pin}", "ttl_seconds=300",
                                                f"session={session}"])]
    if a.dry_run:
        for wf, ref, fields in calls:
            print("gh workflow run", wf, "-R", GH_REPO, "--ref", ref, *sum((["-f", f] for f in fields), []))
        print("(dry run: nothing dispatched)")
        return 0
    from tools import gen14_inbox
    state = dict(schema="arda.gen16.collector_state.v1", session=session, created=int(time.time()),
                 review_ref=a.review_ref, plan_sha256=sha(canonical(request["activation_plan"])),
                 context_sha256=ctx_pin, boot_id=request["boot_id"])
    for (wf, ref, fields), key in zip(calls, ("review_run", "rekor_run", "permit_run")):
        state[key] = gen14_inbox.dispatch(wf, ref, fields, call=_gh)
        state[key.replace("_run", "_attempt")] = "1"
        print(f"dispatched {wf} @ {ref}: run {state[key]}")
    path = Path(a.state)
    need(not path.exists(), "state_exists")
    path.write_text(json.dumps(state, indent=2, sort_keys=True) + "\n")
    print(f"STATE={path}\nNow approve arda-pq-review, arda-rekor-signing and arda-gen14-permit-authority "
          f"deployments in GitHub, then: g16_collect.py ready --state {path}")
    return 0


def cmd_ready(a):
    load_repo(Path(a.repo).resolve())
    from tools import gen14_inbox
    state = json.loads(Path(a.state).read_text())
    t = time.monotonic()
    for key, name in (("review_run", ARTIFACTS["review_ready"]), ("rekor_run", ARTIFACTS["rekor_ready"]),
                      ("permit_run", ARTIFACTS["permit_ready"])):
        gen14_inbox.wait_for(state[key], name, a.timeout, call=_gh, interval=3.0)
        print(f"READY {name} (run {state[key]}) after {time.monotonic() - t:.1f}s")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    hf_token = os.environ.get("HF_TOKEN") or (HOME / ".cache/huggingface/token").read_text().strip()
    for label, url, headers, want in (("hf", HF_URL + "/healthz", {"Authorization": "Bearer " + hf_token},
                                       "configured_for_review_only"),
                                      ("cloudflare", CF_URL + "/healthz", {}, "release_review_only")):
        try:
            with opener.open(urllib.request.Request(url, headers=dict(headers, **{"User-Agent": "ARDA-Gen16-Collector"})), timeout=20) as r:
                body = json.loads(r.read(65536))
            ok = want in (body.get("status"), body.get("mode"))
            extra = f" next_leaf={body.get('next_leaf')}" if label == "cloudflare" else ""
            print(f"{'READY' if ok else 'NOT READY'} {label} healthz{extra}")
        except (urllib.error.URLError, OSError, ValueError) as exc:
            print(f"NOT READY {label} healthz ({safe_reason(exc)})")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--repo", default=str(REPO_DEFAULT))
    ap.add_argument("--approval", default=str(APPROVAL))
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("predispatch")
    p.add_argument("--review-ref", required=True, help="branch carrying the rebound review workflow")
    p.add_argument("--state", default=str(OUT / "collector-state.json"))
    p.add_argument("--dry-run", action="store_true")
    r = sub.add_parser("ready")
    r.add_argument("--state", default=str(OUT / "collector-state.json"))
    r.add_argument("--timeout", type=int, default=900)
    c = sub.add_parser("collect")
    c.add_argument("--rehearse", "--dry-run", dest="rehearse", action="store_true")
    c.add_argument("--state", default=str(OUT / "collector-state.json"))
    c.add_argument("--stop-before", choices=STAGES)
    c.add_argument("--activate", action="store_true", help="live only: go through activation")
    c.add_argument("--capture-file", help="live: use a capture taken separately (window still applies)")
    c.add_argument("--token-file", default=str(R13_TOKEN))
    c.add_argument("--enrollment", help="live: enrollment.json (default: GitHub variable ARDA_ENROLLMENT_JSON)")
    c.add_argument("--request", help="rehearse: staged request to model (default: repo inputs/)")
    c.add_argument("--latency", action="append", default=[], help="rehearse: stage=seconds")
    c.add_argument("--latency-profile", help="rehearse: JSON {stage: seconds}")
    c.add_argument("--fault", action="append", default=[], help="rehearse: provider=refuse|garbage")
    c.add_argument("--real-sleep", action="store_true", help="rehearse: really sleep the modeled latency")
    c.add_argument("--guard", action="append", default=[], help="stage=seconds of window required to start it")
    a = ap.parse_args(argv)
    try:
        return {"collect": cmd_collect, "predispatch": cmd_predispatch, "ready": cmd_ready}[a.cmd](a)
    except Abort as exc:
        print(f"G16_COLLECT_REFUSED {safe_reason(exc)}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
