"""GEN16 Phase 4 offline checks: g16-60 provider configs, K+ PCR 11 rebaseline package, gen16 boot-signer copy.
No root, no TPM writes, no network. G16_KPLUS_OUT=<package dir> selects the package (default: the 20261220T031336 build)."""
import hashlib, json, os, re, subprocess, sys, tempfile, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]  # <repo>/gen16/admission/tests/
ADM = ROOT / "gen16/admission"
DEP = ROOT / "gen16/deployment"
PKG = Path(os.environ.get("G16_KPLUS_OUT", Path.home() / "arda-gen16-prep/out/pcr11-rebaseline-gen16-20261220T031336"))
WITNESS = Path(os.environ.get("G16_WITNESS", Path.home() / "arda-gen14-work/gen16-rebind-20261220T023755"))
NEXT11 = "7c4919b6e8951898640fd7ec46fb2726fbeed3d0ef0b341a4cb8603fe3f15863"
NEW_POLICY = "85c6378cebc23241dab51a6ab204b086435d5444e542ca5b27b7b911c361f914"
OLD_POLICY = "073b99a8c8752bafb09985303efa87c4142a4df3124b77525334ce5f3d19f390"
TEMPLATE_NEW = "2213da404bbd5bafc30a3dd6996d8757646063b7c1cf92ae608625998b6d69ec"
sha = lambda b: hashlib.sha256(b).hexdigest()
canon = lambda o: json.dumps(o, sort_keys=True, separators=(",", ":")).encode()


class G1660ConfigTests(unittest.TestCase):
    def test_source_emits_valid_provider_config_schema(self):
        s = (ADM / "g16-60-rebind-witnesses.sh").read_text()
        self.assertIn('schema="arda.pq.provider_config.v1"', s)
        self.assertNotIn("pq_provider_config", s)
        self.assertNotIn("production_authorized", s)
        self.assertNotIn("arda-review-vote.yml", s)
        self.assertIn("arda-pq-review.yml@refs/heads/{br}", s)
        self.assertIn("commit_sha=commit", s)
        self.assertIn("COMMIT=$(git rev-parse HEAD)", s)

    @unittest.skipUnless((Path.home() / "arda-gen16-prep/out/g16-request.json").exists()
                         and (Path.home() / "arda-gen14-work/arda-pq-witnesses").exists(), "gen16 prep inputs missing")
    def test_dry_run_configs(self):
        repo = Path.home() / "arda-gen14-work/arda-pq-witnesses"
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            env = dict(os.environ, G16_OUT=str(td), G16_WORKTREE=str(td / "wt"), G16_STAMP="unittest")
            try:
                r = subprocess.run(["bash", str(ADM / "g16-60-rebind-witnesses.sh"),
                                    str(Path.home() / "arda-gen16-prep/out/g16-request.json"),
                                    str(Path.home() / "arda-gen16-prep/out/enrollment.json"), "--dry-run"],
                                   cwd=ADM, env=env, capture_output=True, text=True, timeout=600)
                self.assertEqual(r.returncode, 0, r.stdout[-2000:] + r.stderr[-2000:])
                out = td / "rebind-unittest"
                commit = subprocess.run(["git", "-C", str(td / "wt"), "rev-parse", "HEAD"],
                                        capture_output=True, text=True, check=True).stdout.strip()
                gh = json.loads((out / "github.json").read_text())
                hf = json.loads((out / "hf.json").read_text())
                for c, prov in ((gh, "github"), (hf, "hf")):
                    self.assertEqual(c["schema"], "arda.pq.provider_config.v1")
                    self.assertEqual(c["provider"], prov)
                    self.assertNotIn("production_authorized", c)
                    self.assertEqual(set(c), {"schema", "provider", "policy_file_sha256", "stage_request_sha256",
                                              "source_manifest_sha256", "image_digest", "runtime_identity"})
                self.assertEqual(set(gh["runtime_identity"]), {"repository", "workflow_ref", "commit_sha"})
                self.assertEqual(gh["runtime_identity"]["commit_sha"], commit)
                self.assertIn("/.github/workflows/arda-pq-review.yml@refs/heads/dryrun/gen16-rebind-unittest",
                              gh["runtime_identity"]["workflow_ref"])
                self.assertEqual(hf["runtime_identity"], {"space_id": "Byron230686/arda-pq-policy-witness"})
            finally:
                subprocess.run(["git", "-C", str(repo), "worktree", "remove", "--force", str(td / "wt")], capture_output=True)
                subprocess.run(["git", "-C", str(repo), "branch", "-D", "dryrun/gen16-rebind-unittest"], capture_output=True)


@unittest.skipUnless(PKG.exists(), "gen16 K+ package not present")
class KplusPackageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.s = json.loads((PKG / "summary.json").read_text())

    def test_forecast_chain(self):
        md = bytes.fromhex(self.s["active_row_digest"].removeprefix("sha256:"))
        pg = hashlib.sha256(self.s["policy_generation"].encode()).digest()
        fresh = hashlib.sha256(hashlib.sha256(bytes(32) + md).digest() + pg).digest().hex()
        self.assertEqual(fresh, NEXT11)
        self.assertEqual(self.s["pcr11_forecast_next_boot"], NEXT11)
        dbl = hashlib.sha256(hashlib.sha256(bytes.fromhex(self.s["pcr11_prior_row_chain"]) + md).digest() + pg).digest().hex()
        self.assertEqual(dbl, self.s["pcr11_live_same_boot_double_extend"])

    def test_files_match_summary(self):
        for n, h in self.s["files"].items():
            self.assertEqual(sha((PKG / n).read_bytes()), h, n)

    def test_approved_set_only_pcr11_changed(self):
        old = json.loads((PKG / "approved-pcrs.OLD.json").read_text())
        new = json.loads((PKG / "approved-pcrs.json").read_text())
        self.assertEqual(sorted(k for k in set(old) | set(new) if old.get(k) != new.get(k)), ["11"])
        self.assertEqual(new["11"], NEXT11)

    @unittest.skipUnless((WITNESS / "r13-source/r13_v2.py").exists(), "witness r13-source missing")
    def test_policy_and_enrollment(self):
        sys.path.insert(0, str(WITNESS / "r13-source"))
        import r13_v2 as r
        from cryptography.hazmat.primitives import serialization
        ak = serialization.load_pem_public_key((WITNESS / "providers/public-r13/ak-public.pem").read_bytes())
        new = json.loads((PKG / "approved-pcrs.json").read_text())
        pn = r.NodePolicy(ak, new)
        self.assertEqual(pn.sha256, NEW_POLICY)
        self.assertEqual((PKG / "policy.sha256").read_text().strip(), NEW_POLICY)
        pj = json.loads((PKG / "r13-policy.json").read_text())
        self.assertEqual(sha(r.canonical(pj)), NEW_POLICY)
        self.assertEqual(pj["pcrs"]["11"], NEXT11)
        self.assertEqual(sha((PKG / "r13-enrollment.json").read_bytes()), self.s["r13_enrollment_new"])

    def test_boot_template_pins_new_policy_only(self):
        old = (PKG / "gen16-boot-template.OLD.json").read_bytes()
        new = (PKG / "gen16-boot-template.json").read_bytes()
        self.assertEqual(sha(new), TEMPLATE_NEW)
        to, tn = json.loads(old), json.loads(new)
        self.assertEqual(canon(tn), new)
        self.assertEqual(sorted(k for k in to if to[k] != tn[k]), ["r13_policy_sha256"])
        self.assertEqual(to["r13_policy_sha256"], OLD_POLICY)
        self.assertEqual(tn["r13_policy_sha256"], NEW_POLICY)
        self.assertEqual(tn["generation"], 16)
        self.assertEqual(tn["manifest_id"], "measured-6524e9b6e6264525a57af8a4636cdda9")
        req = json.loads((PKG / "gen16-boot-request.json").read_text())
        self.assertEqual(req["boot_deployment_fields"], tn)

    def test_baseline_forecasts(self):
        b = json.loads((PKG / "pcr-baseline.FORECAST.json").read_text())
        a = json.loads((PKG / "acer/approved-pcr-baseline.FORECAST.json").read_text())
        self.assertEqual(b["pcrs"]["11"], NEXT11)
        self.assertEqual(a["pcrs"]["11"], NEXT11)
        self.assertEqual(sorted(a["pcrs"], key=int), ["0", "1", "4", "7", "8", "9", "11"])


class Phase4ScriptTests(unittest.TestCase):
    def test_scripts_parse(self):
        for p in (ADM / "g16-04b-pcr11-rebaseline-gen16-forecast.py", ADM / "g16-05-kplus-install-pcr-baselines.py"):
            compile(p.read_text(), str(p), "exec")
        r = subprocess.run(["bash", "-n", str(DEP / "g16-06-acer-pcr11-rebaseline.sh")], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_installer_pins(self):
        s = (ADM / "g16-05-kplus-install-pcr-baselines.py").read_text()
        self.assertIn(NEXT11, s)
        self.assertIn(NEW_POLICY, s)
        self.assertIn("ROLLBACK-STAMP", s)


class SignerCopyTests(unittest.TestCase):
    def test_signer_pins(self):
        s = (DEP / "pq-witnesses/tools/gen16_release_authority.py").read_text()
        self.assertIn(f'TEMPLATE_PIN = "{TEMPLATE_NEW}"', s)
        self.assertIn(f'GEN16_R13_POLICY = "{NEW_POLICY}"', s)
        self.assertIn("measured-6524e9b6e6264525a57af8a4636cdda9", s)
        wf = (DEP / "pq-witnesses/.github/workflows/arda-release-gen16-boot.yml").read_text()
        self.assertIn("ARDA_GEN16_RELEASE_TEMPLATE_ZLIB_B64", wf)
        self.assertNotIn("ARDA_GEN15_RELEASE_TEMPLATE_ZLIB_B64", wf)

    def test_signer_unit_tests(self):
        d = DEP / "pq-witnesses"
        r = subprocess.run([sys.executable, "-m", "unittest", "tests.test_gen16_release_authority"],
                           cwd=d, capture_output=True, text=True, timeout=300)
        self.assertEqual(r.returncode, 0, r.stderr[-3000:])
        self.assertRegex(r.stderr, r"Ran 11 tests")


if __name__ == "__main__":
    unittest.main()
