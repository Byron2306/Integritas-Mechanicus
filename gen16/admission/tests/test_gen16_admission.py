"""Offline unit and selftests for gen16/admission and gen16/deployment (no root, no TPM, no network)."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ADM_DIR = Path(__file__).resolve().parent.parent
DEP_DIR = ADM_DIR.parent / "deployment"
sys.path.insert(0, str(ADM_DIR))
sys.path.insert(0, str(DEP_DIR))

import gen16_common as C


def _load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


g16_40 = _load(ADM_DIR / "g16-40-make-request.py", "g16_40")
g16_41 = _load(ADM_DIR / "g16-41-make-context.py", "g16_41")
g16_04 = _load(ADM_DIR / "g16-04-pcr11-forecast.py", "g16_04")
g16_pre = _load(ADM_DIR / "g16-precheck.py", "g16_pre")
g16_64 = _load(ADM_DIR / "g16-64-hf-deploy.py", "g16_64")
mk_cf = _load(ADM_DIR / "make_cf_gen16.py", "mk_cf")
mk_tpl = _load(DEP_DIR / "make_gen16_boot_template.py", "mk_tpl")


def _make_fixture(tmp: Path):
    """Build a complete self-consistent temp fixture for g16-precheck and g16-51."""
    files_dir = tmp / "measured_files"
    files_dir.mkdir()
    entries = []
    for i in range(137):
        fp = files_dir / f"f{i:03d}.py"
        data = f"# gen16 measured file {i}\n".encode()
        fp.write_bytes(data)
        entries.append({
            "path": str(fp),
            "workload_digest": "sha256:" + hashlib.sha256(data).hexdigest(),
            "fs_verity_algorithm_id": 1,
            "fs_verity_digest": hashlib.sha256(b"verity:" + data).hexdigest(),
        })
    mid = "measured-16161616161616161616161616161616"
    manifest = {
        "schema_version": "arda.measured_manifest.v1",
        "manifest_id": mid,
        "generation": 16,
        "node_id": "debian",
        "policy_generation": C.POLICY_GENERATION,
        "audience": "arda-ring0",
        "attestation_result_id": "att-16",
        "attestation_evidence_digest": "sha256:" + "a" * 64,
        "issued_at": "2026-12-20T01:00:00+00:00",
        "expires_at": "2026-12-27T01:00:00+00:00",
        "cgroup_id": "/system.slice/arda-ring0.service",
        "cgroup_kernel_id": 3260,
        "mount_namespace_inode": 4026531841,
        "pid_namespace_inode": 4026531836,
        "entries": entries,
    }
    req_raw, plan = g16_40.seal_request(manifest, boot="50e1b035-fd3e-4bc9-bddc-aafbd3495525", scope=3260, now=1797724800)
    pem = b"-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAtesttesttesttesttesttesttesttesttesttesttes=\n-----END PUBLIC KEY-----\n"
    rekor = b'{"rekor":"v1"}'
    enr = b'{"epoch":2}'
    enr_sha = C.sha(enr)

    approval = tmp / "etc_approval"
    approval.mkdir(mode=0o755)
    (approval / "reviewed-request.json").write_bytes(req_raw)
    ctx_raw, ctx_pin, _ = g16_41.build_context(req_raw, pem, rekor, enrollment_sha256=enr_sha)
    (approval / "approved-context.json").write_bytes(ctx_raw)
    (approval / "approved-context.sha256").write_text(ctx_pin + "\n")
    (approval / "enrollment.json").write_bytes(enr)

    proj = tmp / "proj"
    proj.mkdir(mode=0o755)
    (proj / f"{mid}.json").write_bytes(C.canonical(manifest))

    db = proj / "arda_measured_generation.sqlite3"
    conn = sqlite3.connect(db)
    conn.execute("create table arda_measured_staging (manifest_id text, node_id text, generation int, cgroup_id text, manifest_digest text, state text, payload_json text)")
    conn.execute("create table arda_measured_generation (node_id text, generation int)")
    conn.execute(
        "insert into arda_measured_staging values (?,?,?,?,?,?,?)",
        (mid, "debian", 16, "/system.slice/arda-ring0.service", plan["manifest_digest"], "staged", json.dumps({"cgroup_kernel_id": 3260})),
    )
    conn.execute("insert into arda_measured_generation values (?,?)", ("debian", 15))
    conn.commit()
    conn.close()

    review = tmp / "review"
    review.mkdir(mode=0o700)
    rdb = review / "review.sqlite3"
    rdb.write_bytes(b"")
    os.chmod(rdb, 0o600)

    cf_status = tmp / "cf-status.json"
    cf_status.write_text(json.dumps({"next_leaf": 11}))
    return approval, proj, review, cf_status, manifest, mid, enr_sha


class TestGen16Admission(unittest.TestCase):
    def test_pcr11_forecast_reproduces_live_gen15(self):
        res = g16_04.forecast_pcr11(C.G15_MANIFEST_DIGEST, policy_generation=C.POLICY_GENERATION)
        self.assertEqual(res["next_boot_fresh_pcr11"], C.G15_PCR11_LIVE)
        self.assertNotEqual(res["same_boot_double_extend"], res["next_boot_fresh_pcr11"])

    def test_aligned_request_plan_and_context_schema(self):
        with tempfile.TemporaryDirectory() as td:
            approval, _proj, _review, _cf, _manifest, mid, _enr = _make_fixture(Path(td))
            req = json.loads((approval / "reviewed-request.json").read_bytes())
            ctx = json.loads((approval / "approved-context.json").read_bytes())
            plan = req["activation_plan"]
            self.assertEqual(req["schema"], "arda.campaign_d.staging_request.v1")
            self.assertEqual(req["status"], "SEALED_UNSIGNED")
            self.assertIs(req["production_authorized"], False)
            self.assertEqual(req["interlock"], "KEEP_CLOSED")
            self.assertEqual(req["generation"], 16)
            self.assertEqual(req["deployment"]["r13_policy_sha256"], C.G16_R13_POLICY_SHA256)
            self.assertTrue(any(g.get("generation") == 15 for g in req["prior_generations"]))
            self.assertEqual(frozenset(plan.keys()), C.PLAN_FIELDS)
            self.assertEqual(plan["action"], "activate")
            self.assertEqual(plan["generation"], 16)
            self.assertEqual(plan["prior_generation"], 15)
            self.assertEqual(plan["manifest_id"], mid)
            self.assertEqual(ctx["schema"], "arda.gen16.admission_context.v1")
            self.assertEqual(ctx["current_boot_deployment_sha256"], C.G15_DEPLOYMENT_SHA256)

    def test_precheck_passes_clean_fixture_and_catches_all_gen15_lessons(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            approval, proj, review, cf_status, manifest, mid, enr_sha = _make_fixture(tmp)
            orig_enr = g16_pre.EXPECTED_ENROLLMENT_SHA
            g16_pre.EXPECTED_ENROLLMENT_SHA = enr_sha
            try:
                # Top-level next_leaf == 11 -> PASS
                rc, _ = g16_pre.run_precheck(
                    approval_dir=approval, proj_dir=proj, review_dir=review,
                    cf_status_json=cf_status, skip_root_ownership=True, skip_fsverity_ioctl=True,
                )
                self.assertEqual(rc, 0)

                # Nested key.next_leaf == 11 (live /v1/enrollment-status shape) -> PASS
                cf_status.write_text(json.dumps({"status": "ACTIVE", "key": {"next_leaf": 11}}))
                rc, _ = g16_pre.run_precheck(
                    approval_dir=approval, proj_dir=proj, review_dir=review,
                    cf_status_json=cf_status, skip_root_ownership=True, skip_fsverity_ioctl=True,
                )
                self.assertEqual(rc, 0)

                # Nested key.next_leaf != 11 -> FAIL
                cf_status.write_text(json.dumps({"status": "ACTIVE", "key": {"next_leaf": 12}}))
                rc, _ = g16_pre.run_precheck(
                    approval_dir=approval, proj_dir=proj, review_dir=review,
                    cf_status_json=cf_status, skip_root_ownership=True, skip_fsverity_ioctl=True,
                )
                self.assertEqual(rc, 1)
                cf_status.write_text(json.dumps({"next_leaf": 11}))

                # Lesson (a): missing review dir -> FAIL
                os.rename(review, tmp / "review_gone")
                rc, _ = g16_pre.run_precheck(
                    approval_dir=approval, proj_dir=proj, review_dir=review,
                    cf_status_json=cf_status, skip_root_ownership=True, skip_fsverity_ioctl=True,
                )
                self.assertEqual(rc, 1)
                os.rename(tmp / "review_gone", review)

                # Lesson (b): non-empty review.sqlite3 -> FAIL
                (review / "review.sqlite3").write_bytes(b"stale")
                rc, _ = g16_pre.run_precheck(
                    approval_dir=approval, proj_dir=proj, review_dir=review,
                    cf_status_json=cf_status, skip_root_ownership=True, skip_fsverity_ioctl=True,
                )
                self.assertEqual(rc, 1)
                (review / "review.sqlite3").write_bytes(b"")

                # Lesson (c): twin signed file in projection/ -> FAIL
                signed = dict(manifest, signature="sig-123")
                (proj / "measured-critical-v16-twin.json").write_bytes(C.canonical(signed))
                rc, _ = g16_pre.run_precheck(
                    approval_dir=approval, proj_dir=proj, review_dir=review,
                    cf_status_json=cf_status, skip_root_ownership=True, skip_fsverity_ioctl=True,
                )
                self.assertEqual(rc, 1)
                (proj / "measured-critical-v16-twin.json").unlink()
            finally:
                g16_pre.EXPECTED_ENROLLMENT_SHA = orig_enr

    def test_g16_51_unsigns_and_moves_twin(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            approval, proj, _review, _cf, manifest, mid, _enr = _make_fixture(tmp)
            bk = tmp / "builder"
            signed = dict(manifest, signature="sig-abc")
            (proj / f"{mid}.json").write_bytes(C.canonical(signed))
            (proj / "measured-critical-v16-twin.json").write_bytes(C.canonical(signed))

            env = dict(os.environ, G16_PROJ=str(proj), G16_APPROVAL=str(approval), G16_BK=str(bk), APPLY="1")
            r = subprocess.run([sys.executable, str(ADM_DIR / "g16-51-unsign-canonical-manifest.py")], env=env, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertFalse((proj / "measured-critical-v16-twin.json").exists())
            self.assertTrue((bk / "measured-critical-v16-twin.json").exists())
            self.assertEqual(json.loads((proj / f"{mid}.json").read_bytes()), manifest)

    def test_make_cf_gen16_updates_generation_and_enforces_quorum_routes(self):
        with tempfile.TemporaryDirectory() as td:
            b = Path(td)
            (b / "cloudflare").mkdir()
            (b / "providers/cloudflare").mkdir(parents=True)
            (b / "cloudflare/release-config.mjs").write_text("need(c.expected.generation===15&&true,'STAGE');\n")
            (b / "cloudflare/hss-enrollment.mjs").write_text("const r=['/v1/renew-existing-cf'];\n")
            (b / "providers/cloudflare/worker.mjs").write_text("const p=['/v1/renew-existing-cf','/v1/quorum-vote'];\n")
            mk_cf.apply(b, check=False, bundle=True)
            self.assertIn("expected.generation===16&&", (b / "cloudflare/release-config.mjs").read_text())

            # Missing /v1/quorum-vote must refuse
            (b / "providers/cloudflare/worker.mjs").write_text("const p=['/v1/renew-existing-cf'];\n")
            (b / "cloudflare/release-config.mjs").write_text("need(c.expected.generation===15&&true,'STAGE');\n")
            with self.assertRaises(SystemExit):
                mk_cf.apply(b, check=True, bundle=True)

    def test_hf_deploy_check_enforces_quorum_route_preservation(self):
        with tempfile.TemporaryDirectory() as td:
            ro = Path(td)
            pol = json.dumps({"epoch": 2}).encode()
            stage = json.dumps({"generation": 16}).encode()
            hf = {
                "provider": "hf",
                "runtime_identity": {"space_id": "Byron230686/arda-pq-policy-witness"},
                "policy_file_sha256": C.sha(pol),
                "stage_request_sha256": C.sha(stage),
            }
            (ro / "policy.json").write_bytes(pol)
            (ro / "hf.json").write_bytes(json.dumps(hf).encode())
            sp = ro / "hf-space"
            ov = sp / "overlay"
            (sp / "Dockerfile").parent.mkdir(parents=True)
            (sp / "Dockerfile").write_text("FROM scratch\n")
            (sp / "README.md").write_text("# test\n")
            files = {
                "inputs/generation16-staging-request.json": stage,
                "arda_quorum/provider_http.py": b"if path=='/v1/quorum-vote': handle_quorum_vote()\n",
                "arda_quorum/quorum_route.py": b"# route\n",
                "arda_quorum/gen16/witness_core.py": b"# core\n",
                "arda_quorum/gen16/verdict_quorum.py": b"# quorum\n",
                "providers/quorum/pins-routine.json": b"{}\n",
                "providers/quorum/pins-admission.json": b"{}\n",
            }
            sums = []
            for rel, data in sorted(files.items()):
                fp = ov / rel
                fp.parent.mkdir(parents=True, exist_ok=True)
                fp.write_bytes(data)
                sums.append(f"{C.sha(data)}  ./{rel}")
            (ov / "OVERLAY.SHA256SUMS").write_text("\n".join(sums) + "\n")
            g16_64.check(ro)

            # Removing /v1/quorum-vote from provider_http.py must fail
            bad_http = b"if path=='/v1/review-vote': pass\n"
            (ov / "arda_quorum/provider_http.py").write_bytes(bad_http)
            sums2 = [
                f"{C.sha(bad_http)}  ./arda_quorum/provider_http.py" if "provider_http.py" in line else line
                for line in sums
            ]
            (ov / "OVERLAY.SHA256SUMS").write_text("\n".join(sums2) + "\n")
            with self.assertRaises(AssertionError):
                g16_64.check(ro)

    def test_g16_collect_current_and_paths(self):
        r = subprocess.run([sys.executable, str(ADM_DIR / "make_g16_collect.py"), "--check"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("G16_COLLECT_CURRENT", r.stdout)
        txt = (ADM_DIR / "g16_collect.py").read_text()
        self.assertIn('APPROVAL = Path("/etc/arda/gen16-admission")', txt)
        self.assertIn('LAUNCHER = "/usr/local/libexec/arda/gen16-host-bootstrap.py"', txt)
        self.assertIn('"GEN16_HOST_ACTIVATION_COMMITTED"', txt)

    def test_make_gen16_boot_template_roundtrip(self):
        g15 = {
            "schema": "arda.deployment_template.v1",
            "node_id": "debian",
            "manifest_id": C.G15_MANIFEST_ID,
            "manifest_digest": C.G15_MANIFEST_DIGEST,
            "generation": 15,
            "policy_generation": C.POLICY_GENERATION,
            "boot_scope_path": "/sys/fs/cgroup/system.slice/arda-ring0.service",
            "loader_path": "/usr/lib/arda/releases/gen15-foedus-r1/foedus_gen15_loader",
            "bpf_object_path": "/usr/lib/arda/releases/gen15-foedus-r1/arda_physical_lsm.foedus-gen15.o",
            "kernel_path": "/boot/vmlinuz-6.12.111-valinor",
            "initrd_path": "/boot/initrd.img-6.12.111-valinor",
            "artifacts": {
                "/usr/lib/arda/releases/gen15-boot-r1/arda_os/x.py": "sha256:" + "1" * 64,
                "/usr/lib/arda/releases/gen15-foedus-r1/obj": "sha256:" + "2" * 64,
            },
            "minimum_map_capacity": 1024,
            "minimum_free_rows": 64,
            "production_admission_authorized": False,
            "r13_policy_sha256": "073b99a8" + "0" * 56,
            "r13_verifier_spki_sha256": "a" * 64,
            "r13_ak_spki_sha256": "b" * 64,
            "r13_subject_node_id": "debian",
            "subject_machine_id_sha256": "c" * 64,
        }
        raw, pin, zlen = mk_tpl.build_template(
            C.canonical(g15),
            manifest_id="measured-16161616161616161616161616161616",
            manifest_digest="sha256:" + "f" * 64,
            check_pin=False,
        )
        out = json.loads(raw)
        self.assertEqual(out["generation"], 16)
        self.assertIn("/usr/lib/arda/releases/gen16-boot-r1/arda_os/x.py", out["artifacts"])
        self.assertIn("/usr/lib/arda/releases/gen15-foedus-r1/obj", out["artifacts"])
        self.assertLessEqual(zlen, mk_tpl.MAX_ZLIB_B64)
        self.assertEqual(len(pin), 64)


if __name__ == "__main__":
    unittest.main()
