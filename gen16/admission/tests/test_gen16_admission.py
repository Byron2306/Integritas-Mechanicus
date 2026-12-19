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
    ctx_raw, ctx_pin, _ = g16_41.build_context(req_raw, pem, rekor, enrollment_sha256=C.EPOCH2_ENROLLMENT_SHA256)
    # Match enrollment file bytes to EPOCH2_ENROLLMENT_SHA256? In test we override EXPECTED_ENROLLMENT_SHA cleanly:
    ctx_raw, ctx_pin, _ = g16_41.build_context(req_raw, pem, rekor, enrollment_sha256=enr_sha)
    (approval / "approved-context.json").write_bytes(ctx_raw)
    (approval / "approved-context.sha256").write_text(ctx_pin + "\n")
    (approval / "enrollment.json").write_bytes(enr)

    proj = tmp / "proj"
    proj.mkdir(mode=0o755)
    (proj / f"{mid}.json").write_bytes(C.canonical(manifest))

    # Ledger sqlite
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
        # Known live gen15 PCR 11 = dce0368a731a95b811bca89db48318a0557098cd756f31068dd77d54f908a7f3
        res = g16_04.forecast_pcr11(C.G15_MANIFEST_DIGEST, policy_generation=C.POLICY_GENERATION)
        self.assertEqual(res["next_boot_fresh_pcr11"], C.G15_PCR11_LIVE)
        self.assertNotEqual(res["same_boot_double_extend"], res["next_boot_fresh_pcr11"])

    def test_precheck_passes_clean_fixture_and_catches_all_gen15_lessons(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            approval, proj, review, cf_status, manifest, mid, enr_sha = _make_fixture(tmp)
            orig_enr = g16_pre.EXPECTED_ENROLLMENT_SHA
            g16_pre.EXPECTED_ENROLLMENT_SHA = enr_sha
            try:
                rc, _ = g16_pre.run_precheck(
                    approval_dir=approval, proj_dir=proj, review_dir=review,
                    cf_status_json=cf_status, skip_root_ownership=True, skip_fsverity_ioctl=True,
                )
                self.assertEqual(rc, 0)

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

                # Lesson (e): wrong CF next_leaf -> FAIL
                cf_status.write_text(json.dumps({"next_leaf": 12}))
                rc, _ = g16_pre.run_precheck(
                    approval_dir=approval, proj_dir=proj, review_dir=review,
                    cf_status_json=cf_status, skip_root_ownership=True, skip_fsverity_ioctl=True,
                )
                self.assertEqual(rc, 1)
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
