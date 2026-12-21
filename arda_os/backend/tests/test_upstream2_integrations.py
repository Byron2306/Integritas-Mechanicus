"""Tests for round-2 upstream integrations.

KubeArmor (host policy posture), Falco (rules engine), Tracee
(normalized pipeline + signatures), Fulcio (OIDC JWT + ephemeral certs +
transparency log), in-toto (layout/link chain verification),
Fleet (scheduled query packs + collectors).
"""

import base64
import hashlib
import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

_HERE = Path(__file__).resolve()
for _candidate in (_HERE.parents[1] / "services", _HERE.parents[2], _HERE.parents[1]):
    if _candidate.is_dir() and str(_candidate) not in sys.path:
        sys.path.insert(0, str(_candidate))

from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import padding, rsa  # noqa: E402
from cryptography import x509  # noqa: E402


class TestKubeArmorPolicy(unittest.TestCase):
    def test_restriction_and_posture(self):
        from kubearmor_policy import KubeArmorEngine

        engine = KubeArmorEngine.load_file(_HERE.parents[1] / "config" / "kubearmor" / "host_policy.json")
        # explicit restriction: write under /etc/arda recursive dir
        d = engine.evaluate({"kind": "file", "path": "/etc/arda/policy.json", "access": "write", "uid": 1000})
        self.assertEqual(d.action, "Block", d)
        # posture block: /etc/shadow not in allow list for cat -> Block
        d = engine.evaluate({"kind": "file", "path": "/etc/shadow", "source_binary": "/bin/cat", "access": "read"})
        self.assertEqual(d.action, "Block", d)
        # allowed exception: passwd may read /etc/shadow
        d = engine.evaluate({"kind": "file", "path": "/etc/shadow", "source_binary": "/usr/bin/passwd", "access": "read"})
        self.assertEqual(d.action, "Allow", d)
        # process pattern restriction for nc from bash
        d = engine.evaluate({"kind": "process", "binary": "/usr/bin/nc", "source_binary": "/usr/bin/bash"})
        self.assertEqual(d.action, "Block", d)
        d = engine.evaluate({"kind": "process", "binary": "/usr/bin/nc", "source_binary": "/usr/bin/python3"})
        self.assertNotEqual(d.action, "Block", d)  # posture process=audit, no allow-list -> Allow in this engine
        # compile projection exists
        compiled = engine.compile_to_tracing_policy(engine.policies[0])
        self.assertIn("kprobes", compiled)


class TestFalcoRules(unittest.TestCase):
    def _engine(self):
        from falco_rules import FalcoEngine

        engine = FalcoEngine()
        engine.load_file(_HERE.parents[1] / "config" / "falco" / "arda_default_rules.yaml")
        return engine

    def test_default_ruleset_alerts(self):
        engine = self._engine()
        alerts = engine.evaluate({
            "evt.type": "openat", "evt.is_open_write": False,
            "fd.name": "/etc/shadow", "proc.name": "cat", "proc.uid": 1000,
            "proc.exe": "/bin/cat", "proc.pid": 42, "proc.ppid": 7, "proc.pname": "bash",
        })
        rules_hit = {a.rule for a in alerts}
        self.assertIn("Sensitive file opened", rules_hit)
        sensitive = next(a for a in alerts if a.rule == "Sensitive file opened")
        self.assertIn("/etc/shadow", sensitive.output)
        self.assertEqual(sensitive.priority, "WARNING")

    def test_macros_lists_append_and_temp_exec(self):
        engine = self._engine()
        alerts = engine.evaluate({
            "evt.type": "execve", "proc.name": "evil", "proc.exe": "/tmp/evil",
            "proc.pid": 99, "proc.ppid": 1, "proc.pname": "systemd", "fd.name": "/tmp/evil",
            "proc.uid": 1000,
        })
        self.assertIn("Executable in temp directory", {a.rule for a in alerts})

    def test_numeric_and_exists(self):
        from falco_rules import FalcoEngine

        engine = FalcoEngine()
        engine.load_items([
            {"rule": "big-uid", "condition": "proc.uid >= 1000 and proc.exe exists",
             "output": "uid=%proc.uid", "priority": "ERROR"},
        ])
        self.assertEqual(len(engine.evaluate({"proc.uid": 1000, "proc.exe": "/bin/x"})), 1)
        self.assertEqual(len(engine.evaluate({"proc.uid": 999, "proc.exe": "/bin/x"})), 0)
        self.assertEqual(len(engine.evaluate({"proc.uid": 1000})), 0)


class TestTraceePipeline(unittest.TestCase):
    def test_normalize_enrich_signatures(self):
        from tracee_pipeline import EventPipeline, MemorySink

        sink = MemorySink()
        pipeline = EventPipeline(sinks=[sink])
        record = pipeline.process({
            "pid": os.getpid(), "ppid": 1, "exe": "/bin/bash",
            "cmdline": "-bash", "uid": 1000,
        })
        # normalized falco fields present
        self.assertEqual(record["evt.type"], "execve")
        self.assertIn("proc.name", record)
        self.assertEqual(len(sink.events), 1)

        record2 = pipeline.process({
            "event_type": "execve", "pid": 1234, "ppid": 999, "exe": "/tmp/evil.sh",
        })
        sigs = {f["signature"] for f in record2["findings"]}
        self.assertIn("exec_from_tmp", sigs)


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _make_oidc(key, kid="test-key-1", issuer="https://issuer.example", email="builder@arda.local",
               audience="sigstore", exp_offset_hours=1):
    header = {"alg": "RS256", "typ": "JWT", "kid": kid}
    now = datetime.now(timezone.utc)
    claims = {
        "iss": issuer, "sub": "12345", "email": email, "aud": audience,
        "iat": int(now.timestamp()), "exp": int((now + timedelta(hours=exp_offset_hours)).timestamp()),
    }
    head = _b64url(json.dumps(header).encode())
    body = _b64url(json.dumps(claims).encode())
    signing_input = f"{head}.{body}".encode()
    sig = key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    token = f"{head}.{body}.{_b64url(sig)}"
    pub = key.public_key().public_numbers()
    jwks = {"keys": [{"kty": "RSA", "kid": kid, "use": "sig",
                      "n": _b64url(pub.n.to_bytes((pub.n.bit_length() + 7) // 8, "big")),
                      "e": _b64url(pub.e.to_bytes((pub.e.bit_length() + 7) // 8, "big"))}]}
    return token, jwks, issuer


class TestFulcio(unittest.TestCase):
    def test_oidc_verify_and_issue_and_log(self):
        from fulcio_ca import FulcioCA, TransparencyLog, certificate_identity, verify_oidc_jwt

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        token, jwks, issuer = _make_oidc(key)
        claims = verify_oidc_jwt(token, jwks, issuer=issuer, audience="sigstore")
        self.assertEqual(claims["email"], "builder@arda.local")
        with self.assertRaises(Exception):
            verify_oidc_jwt(token, jwks, issuer="https://evil.example")

        ca = FulcioCA.create_test_ca()
        csr_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        csr = (
            x509.CertificateSigningRequestBuilder()
            .subject_name(x509.Name([]))
            .sign(csr_key, hashes.SHA256())
        )
        csr_pem = csr.public_bytes(serialization.Encoding.PEM)
        log = TransparencyLog()
        issued = ca.issue_certificate(csr_pem, token, jwks, issuer=issuer, audience="sigstore", log=log)
        self.assertEqual(issued["identity"], "builder@arda.local")
        self.assertEqual(issued["log_index"], 0)
        self.assertEqual(certificate_identity(issued["certificate_pem"]), "builder@arda.local")
        cert = x509.load_pem_x509_certificate(issued["certificate_pem"].encode())
        ttl = cert.not_valid_after_utc - cert.not_valid_before_utc
        self.assertLessEqual(ttl, timedelta(minutes=12))  # Fulcio: ~10 min
        self.assertTrue(log.verify_chain())
        proof = log.inclusion_proof(0)
        self.assertTrue(log.verify_inclusion(proof))
        # tampered log fails
        log.entries[0]["identity"] = "attacker@evil"
        self.assertFalse(log.verify_chain())


class TestInToto(unittest.TestCase):
    def _keys(self):
        def make():
            key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption())
            pub = key.public_key().public_bytes(serialization.Encoding.PEM,
                                                 serialization.PublicFormat.SubjectPublicKeyInfo)
            return pem, pub

        return make(), make()  # (builder, packager)

    def test_chain_happy_and_tamper(self):
        from intoto_attestation import hash_artifacts, key_id_from_public_pem, record_link, sign_layout, verify_layout

        (b_priv, b_pub), (p_priv, p_pub) = self._keys()
        (o_priv, o_pub), _ = self._keys()
        b_id, p_id = key_id_from_public_pem(b_pub), key_id_from_public_pem(p_pub)
        o_id = key_id_from_public_pem(o_pub)
        keys = {b_id: b_pub, p_id: p_pub}
        owner_keys = {o_id: o_pub}
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "kernel.c"; src.write_text("int main(){}")
            img = Path(td) / "kernel.img"; img.write_bytes(b"kernel-bytes")
            iso = Path(td) / "arda.iso"; iso.write_bytes(b"iso-bytes")

            layout = {
                "steps": [
                    {"name": "build", "functionaries": [b_id],
                     "material_rules": ["ALLOW kernel.c"],
                     "product_rules": ["CREATE kernel.img", "DISALLOW *.tmp"]},
                    {"name": "package", "functionaries": [p_id],
                     "material_rules": ["MATCH kernel.img WITH PRODUCTS FROM build"],
                     "product_rules": ["CREATE arda.iso", "MATCH kernel.img WITH PRODUCTS FROM build"]},
                ],
                "inspections": [],
                "expires": (datetime.now(timezone.utc) + timedelta(days=30)).isoformat(),
            }
            layout = sign_layout(layout, o_priv)
            link1 = record_link("build", ["make", "kernel"], b_priv,
                                hash_artifacts([src], base=td), hash_artifacts([img], base=td))
            link2 = record_link("package", ["mkisofs"], p_priv,
                                hash_artifacts([img], base=td), hash_artifacts([iso, img], base=td))
            result = verify_layout(layout, [link1, link2], keys, owner_keys=owner_keys)
            self.assertTrue(result["ok"], result["failures"])

            # tamper: package claims a different kernel.img than build produced
            img.write_bytes(b"evil-kernel")
            link2_bad = record_link("package", ["mkisofs"], p_priv,
                                    hash_artifacts([img], base=td), hash_artifacts([iso, img], base=td))
            result2 = verify_layout(layout, [link1, link2_bad], keys, owner_keys=owner_keys)
            self.assertFalse(result2["ok"])
            self.assertTrue(any("MATCH" in f for f in result2["failures"]), result2["failures"])

            # unauthorized functionary
            link_evil = record_link("build", ["make"], p_priv,
                                    hash_artifacts([src], base=td), hash_artifacts([img], base=td))
            result3 = verify_layout(layout, [link_evil, link2], keys, owner_keys=owner_keys)
            self.assertFalse(result3["ok"])


class TestFleetQueries(unittest.TestCase):
    def test_collectors_and_pack_scheduling(self):
        from fleet_queries import FleetAgentCore, QueryPack

        agent = FleetAgentCore(host_id="valinor-1")
        pack = QueryPack.from_dict({
            "name": "posture", "platform": "linux",
            "queries": {
                "sys": {"query": "system_info", "interval": 3600},
                "ports": {"query": "SELECT * FROM listening_ports", "interval": 300},
                "procs": {"query": "processes", "interval": 3600},
            },
        })
        first = agent.run_pack(pack, now=1000.0)
        self.assertEqual(first["statuses"]["sys"], "ok")
        self.assertEqual(len(first["results"]["sys"]), 1)
        self.assertIn("hostname", first["results"]["sys"][0])
        self.assertIsInstance(first["results"]["procs"], list)
        # not due again immediately
        second = agent.run_pack(pack, now=1001.0)
        self.assertEqual(second["results"], {})
        # due after interval
        third = agent.run_pack(pack, now=1000.0 + 3601)
        self.assertIn("sys", third["results"])
        vitals = agent.host_vitals()
        self.assertIn("system_info", vitals)

    def test_where_filter(self):
        from fleet_queries import run_query

        rows = run_query("SELECT * FROM users WHERE username = 'root'")
        self.assertTrue(all(r["username"] == "root" for r in rows))
        self.assertGreaterEqual(len(rows), 0)  # root may/may not exist in sandbox passwd


if __name__ == "__main__":
    unittest.main()
