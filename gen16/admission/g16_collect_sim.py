"""Offline rehearsal world for g16_collect.py (generated from g15_collect_sim.py by make_g16_collect.py).

Everything the live attempt would ask of the outside world is replaced by a disposable,
in-process stand-in built from the repo's own test fixtures, while the VERIFIERS stay real:

  R13      a software AK + Ed25519 verifier (r13_protocol.Verifier) issues a real challenge, a
           real TPM-format quote is signed and receipted; PinnedR13 checks it with real pins.
  votes    disposable ML-DSA (github), SLH-DSA (hf) and HSS (cloudflare, build/test-hss-sign) keys
           in a throwaway enrollment; each stand-in runs the provider checks (enrollment, R13 at its
           own clock, proposal_check, CF 120 s proposal window) before signing.
  rekor    the tests' fixture bundle/trust/policy; only the sigstore subprocess is stubbed (it
           still checks that the artifact is exactly the certificate's public commitment).
  permit   tools/gen14_permit_authority.issue (the real signer code) with a disposable key.
  activate tools/production_admission.activate against a GuestAdmission journal and file selector.

Latency is modeled per stage (VirtualClock): the clock every verifier sees moves by the modeled
latency, so the 120 s checks are real against modeled time. Concurrent votes advance to the max.
"""
import base64
import json
from pathlib import Path
import struct
import subprocess
import tempfile
import threading
import time
from types import SimpleNamespace

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa

from arda_quorum import r13_protocol as r
from arda_quorum.crypto import Backends
from arda_quorum.quorum import DOMAIN, PROFILES, canonical, enrollment, proposal_check, sha, strict_load

import g16_collect as collector
Abort = collector.Abort

RING = "/sys/fs/cgroup/system.slice/arda-ring0.service"


class World:
    def __init__(self, repo, clock, latency, *, request_path=None, real_sleep=False, faults=None):
        from fixture_crypto import Signers
        self.repo, self.clock, self.latency = Path(repo), clock, dict(latency)
        self.real_sleep, self.faults = real_sleep, dict(faults or {})
        self.temp = tempfile.TemporaryDirectory(prefix="g16-rehearse-")
        self.root = Path(self.temp.name)
        self.sign_lock = threading.Lock()
        self.signers = Signers()
        try:
            self._build(request_path)
        except BaseException:
            self.close()
            raise

    # --------------------------------------------------------------- disposable world
    def _build(self, request_path):
        from tools import production_admission as pa
        from tools import gen14_permit_authority as authority
        from tools.guest_admission import GuestAdmission
        self.pa, self.authority = pa, authority
        now = self.clock.now()
        # R13
        self.ak = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.r13_key = ed25519.Ed25519PrivateKey.generate()
        self.profile = {str(n): f"{n + 1:02x}" * 32 for n in r.PCRS}
        node_policy = r.NodePolicy(self.ak.public_key(), self.profile)
        state = self.root / "r13"
        state.mkdir(mode=0o700)
        self.verifier = r.Verifier("cloudflare-r13-v2", self.r13_key, {"lenovo-valinor": node_policy},
                                   state / "r13.db", clock=self.clock.now)
        pem = lambda k: k.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        verifier_pem, ak_pem = pem(self.r13_key.public_key()), pem(self.ak.public_key())
        # request: the real staged shape, re-pinned to the disposable R13 keys
        path = Path(request_path) if request_path else self.repo / "inputs/generation14-staging-request.json"
        request = json.loads(path.read_bytes())
        request["deployment"].update(r13_policy_sha256=node_policy.sha256, r13_ak_spki_sha256=node_policy.ak_sha256,
                                     r13_verifier_spki_sha256=r.public_pin(self.r13_key.public_key()),
                                     r13_subject_node_id="lenovo-valinor")
        if "activation_plan" not in request:
            request["manifest"]["cgroup_kernel_id"] = 77
            request["activation_plan"] = dict(action="activate", scope_id=77, scope_path=RING, prior_generation=12,
                                              **{k: request[k] for k in ("manifest_id", "manifest_digest",
                                                                          "generation", "node_id")})
        request_raw = canonical(request) + b"\n"
        self.boot_id, self.plan = request["boot_id"], request["activation_plan"]
        # enrollment (throwaway epoch-1 policy over the disposable PQ keys)
        policy = dict(schema="arda.pq.enrollment.v1", epoch=1, issued_at=now - 600, expires_at=now + 30 * 86400,
                      production_authorized=False, witnesses=[])
        for provider, (role, algorithm) in PROFILES.items():
            key = self.signers.keys[provider]
            policy["witnesses"].append(dict(witness_id="arda:rehearsal:" + provider, provider=provider, role=role,
                                            algorithm=algorithm, key_sha256=sha(key),
                                            public_key_b64=base64.b64encode(key).decode()))
        enrollment_raw = canonical(policy)
        # release (permit) key
        release = ed25519.Ed25519PrivateKey.generate()
        self.release_der = release.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                                 serialization.NoEncryption())
        self.release_pem = authority.pem_from_spki(release.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))
        # Rekor fixture (same shapes as tests/test_rekor_commitment.py)
        b64 = lambda v: base64.b64encode(v).decode("ascii")
        log_id = bytes(range(32))
        trust = {"mediaType": "application/vnd.dev.sigstore.clienttrustconfig.v0.1+json",
                 "trustedRoot": {"tlogs": [{"logId": {"keyId": b64(log_id)}}]}}
        rpolicy = {"schema": "arda.pq.rekor_policy.v1",
                   "certificate_identity": "https://github.com/Byron2306/arda-pq-witnesses/.github/workflows/"
                                           "arda-rekor-commitment.yml@refs/heads/main",
                   "oidc_issuer": "https://token.actions.githubusercontent.com",
                   "trust_config_sha256": sha(canonical(trust)), "rekor_log_id_sha256": log_id.hex()}
        self.bundle = canonical({"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json", "messageSignature": {},
                                 "verificationMaterial": {"tlogEntries": [{
                                     "logId": {"keyId": b64(log_id)},
                                     "kindVersion": {"kind": "hashedrekord", "version": "0.0.2"},
                                     "inclusionProof": {"checkpoint": {"envelope": "fixture-log\n1\n" + b64(bytes(32))
                                                                       + "\n\n- fixture signature\n"},
                                                        "hashes": [], "logIndex": "0", "treeSize": "1",
                                                        "rootHash": b64(bytes(32))}}]}})
        self.trust_path, self.rpolicy_path = self.root / "trust.json", self.root / "rekor-policy.json"
        self.trust_path.write_bytes(canonical(trust))
        self.rpolicy_path.write_bytes(canonical(rpolicy))
        self.expected_commitment = None
        self._real_rekor_subprocess = pa.rekor.subprocess
        pa.rekor.subprocess = SimpleNamespace(run=self._sigstore, DEVNULL=subprocess.DEVNULL)
        # approved context + collector Context (the same object the live path builds)
        context = dict(schema=pa.SCHEMA, request_sha256=sha(request_raw), current_boot_deployment_sha256="7" * 64,
                       enrollment_sha256=sha(enrollment_raw), release_key_pem_sha256=sha(self.release_pem),
                       rekor_policy_sha256=sha(self.rpolicy_path.read_bytes()))
        context_raw = canonical(context)
        self.ctx = collector.Context(request_raw=request_raw, context_raw=context_raw, context_sha256=sha(context_raw),
                                     enrollment_raw=enrollment_raw, release_pem=self.release_pem,
                                     verifier_pem=verifier_pem, ak_pem=ak_pem,
                                     approved_pcrs_raw=canonical(self.profile))
        self.backends = Backends(root=self.repo)
        self.guest = GuestAdmission(self.root / "guest", boot_id=self.boot_id, clock=self.clock.now,
                                    scope_id=self.plan["scope_id"], scope_path=RING, initial_generation=12,
                                    backends=self.backends, release_key=release.public_key())
        self.host = dict(boot_id=self.boot_id, machine_id_sha256=self.ctx.expected["machine_id_sha256"],
                         boot_deployment_sha256="7" * 64, scope_id=self.plan["scope_id"], scope_path=RING,
                         live_selector=12)

    def _sigstore(self, args, **kwargs):
        if "--offline" not in args or Path(args[-1]).read_bytes() != self.expected_commitment:
            return subprocess.CompletedProcess(args, 1)
        return subprocess.CompletedProcess(args, 0)

    def context(self):
        return self.ctx

    def ports(self):
        return SimPorts(self)

    def wait(self, start, seconds):
        """Model `seconds` of provider latency from `start`; return the stand-in's local time."""
        if self.real_sleep:
            time.sleep(max(0.0, start + seconds - self.clock.time()))
            return self.clock.time()
        self.clock.advance_to(start + seconds)
        return start + seconds

    def close(self):
        if getattr(self, "pa", None) is not None and hasattr(self, "_real_rekor_subprocess"):
            self.pa.rekor.subprocess = self._real_rekor_subprocess
        self.signers.close()
        self.temp.cleanup()


class SimPorts:
    def __init__(self, world):
        self.w = world
        self.local_end = {}

    def capture(self, run):
        w = self.w
        start = w.clock.time()
        w.wait(start, min(0.5, w.latency["capture"]))           # challenge round trip
        issued = r.sign_challenge(w.verifier.issue(dict(node_id="lenovo-valinor", boot_id=w.boot_id)), w.r13_key)
        c = issued["challenge"]
        w.wait(start, w.latency["capture"])                     # TPM quote + receipt
        mask = sum(1 << n for n in r.PCRS).to_bytes(3, "little")
        h = hashes.Hash(hashes.SHA256())
        h.update(b"".join(bytes.fromhex(w.profile[str(n)]) for n in r.PCRS))
        quote = (bytes.fromhex("ff544347801800000020") + r.qualifying_data(c) + bytes(25)
                 + bytes.fromhex("00000001000b03") + mask + bytes.fromhex("0020") + h.finalize())
        sig = w.ak.sign(quote, padding.PKCS1v15(), hashes.SHA256())
        evidence = dict(challenge_id=c["challenge_id"], boot_id=w.boot_id, pcrs=w.profile, quote_b64=r.encode(quote),
                        signature_b64=r.encode(bytes.fromhex("0014000b") + struct.pack(">H", len(sig)) + sig))
        receipt = w.verifier.verify(evidence)
        return canonical(dict(schema="arda.r13.capture.v2", issued_challenge=issued, evidence=evidence,
                              receipt=receipt)) + b"\n"

    def vote(self, provider, request, started, budget):
        w = self.w
        latency = w.latency[provider]
        if latency > budget:                                    # the live call would time out
            self.local_end[provider] = w.wait(started, budget)
            raise Abort(f"{provider}:timeout")
        local = w.wait(started, latency)
        fault = w.faults.get(provider)
        if fault == "refuse":
            raise Abort(f"{provider}:http_400")
        now = int(local)
        policy, ctx = w.ctx.policy, w.ctx
        request = strict_load(canonical(request))
        witnesses = enrollment(policy, now)
        evidence = ctx.gate.verify(request["capture"], expected_boot=ctx.boot_id, now=now)
        if not evidence["r13_valid"]:
            raise Abort(f"{provider}:r13_refused")
        p = request["proposal"]
        proposal_check(p, policy, dict(ctx.expected, r13_evidence_sha256=evidence["capture_sha256"]), now)
        if not evidence["issued_at"] <= p["issued_at"] < p["expires_at"] <= evidence["expires_at"]:
            raise Abort(f"{provider}:r13_proposal_window")
        if provider == "cloudflare" and p["expires_at"] - p["issued_at"] > 120:
            raise Abort("cloudflare:proposal_window_over_120")
        w_, _ = witnesses[provider]
        expires = min(p["expires_at"], policy["expires_at"], evidence["expires_at"])
        if not now < expires:
            raise Abort(f"{provider}:vote_window")
        payload = dict(schema="arda.pq.vote.v1", decision="APPROVE", issued_at=now, expires_at=expires,
                       policy_sha256=sha(canonical(policy)), proposal_sha256=sha(canonical(p)),
                       **{k: w_[k] for k in ("witness_id", "provider", "role", "algorithm", "key_sha256")})
        with w.sign_lock:
            signature = w.signers.sign(provider, DOMAIN + canonical(payload))
        self.local_end[provider] = local
        if fault == "garbage":
            signature = bytes(len(signature))
        return dict(payload=payload, signature_b64=base64.b64encode(signature).decode())

    def rekor(self, cert_sha, certificate, started):
        from arda_quorum.proposal import public_commitment
        w = self.w
        w.wait(started, w.latency["rekor"])
        if w.faults.get("rekor") == "refuse":
            raise Abort("rekor:artifact_timeout")
        w.expected_commitment = canonical(public_commitment(certificate))
        return w.bundle

    def permit(self, fields, started):
        w = self.w
        local = w.wait(started, w.latency["permit"])
        if w.faults.get("permit") == "refuse":
            raise Abort("permit:artifact_timeout")
        inputs = dict(fields, context_sha256=w.ctx.context_sha256)
        pid, not_after = w.authority.approved_bindings(inputs, int(local))
        env = w.authority.issue(w.plan, w.boot_id, (w.ctx.context_sha256, fields["certificate_sha256"],
                                                    fields["rekor_bundle_sha256"]), 300, w.release_der,
                                sha(w.release_pem), clock=lambda: int(local), not_after=not_after)
        assert env["payload"]["permit_id"] == pid
        return canonical(env)

    def activate(self, files, started):
        w = self.w
        w.wait(started, w.latency["activate"])                  # conservative: all host work before the checks
        bundle = w.root / "evidence-rekor-bundle.json"
        bundle.write_bytes(files["rekor-bundle.json"])
        c = w.ctx
        out = w.pa.activate(context_raw=c.context_raw, context_sha256=c.context_sha256, request_raw=c.request_raw,
                            enrollment_raw=c.enrollment_raw, release_public_pem=c.release_pem,
                            r13_verifier_pem=c.verifier_pem, r13_ak_pem=c.ak_pem,
                            approved_pcrs_raw=c.approved_pcrs_raw, certificate_raw=files["certificate.json"],
                            capture_raw=files["r13-capture.json"], permit_raw=files["permit.json"],
                            bundle_path=bundle, trust_path=w.trust_path, rekor_policy_path=w.rpolicy_path,
                            review_journal=w.guest.review, coordinator=w.guest.coordinator,
                            live_snapshot=lambda: dict(w.host))
        return dict(phase=out["phase"], active_generation=w.guest.active_generation(),
                    permit_id=out["binding"]["permit_id"], guest_journal=True)
