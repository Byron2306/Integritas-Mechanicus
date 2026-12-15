"""Self-test for the pre-commit secret scan."""
import importlib.util
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("secret_scan", HERE.parent / "tools" / "secret_scan.py")
secret_scan = importlib.util.module_from_spec(spec)
spec.loader.exec_module(secret_scan)


class SecretScanTest(unittest.TestCase):
    def test_flags_private_key_and_tokens(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.txt"
            bad.write_text("-----BEGIN " + "PRIVATE KEY-----\n" + "tok=" + "ghp_" + "A" * 36 + "\n")
            findings = secret_scan.scan([str(bad)])
            self.assertTrue(any("pem_private_key" in f for f in findings))
            self.assertTrue(any("github_token" in f for f in findings))

    def test_clean_file_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            ok = Path(tmp) / "ok.py"
            ok.write_text("ARDA_VERIFIER_KEY_ID = 'arda-acer-r15-20261016'\n")
            self.assertEqual(secret_scan.scan([str(ok)]), [])

    def test_repo_tree_is_clean(self):
        root = HERE.parent
        files = [str(p) for p in root.rglob("*") if p.is_file() and "__pycache__" not in p.parts]
        self.assertEqual(secret_scan.scan(files), [])


if __name__ == "__main__":
    unittest.main()
