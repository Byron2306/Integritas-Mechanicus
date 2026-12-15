"""Piece 1b: predict-and-pre-approve for kernel/grub updates (synthetic PE images and event logs)."""
import hashlib
import importlib.util
import json
import struct
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

import _harness as H

spec = importlib.util.spec_from_file_location("pcr_predict", H.ROOT / "tools" / "pcr_predict.py")
PP = importlib.util.module_from_spec(spec)
spec.loader.exec_module(PP)
P = H.pcr_policy()
NOW = datetime(2026, 12, 15, 12, 0, tzinfo=timezone.utc)


def make_pe(payload: bytes, *, cert: bytes = b"", trailing: bytes = b"") -> bytes:
    """Minimal PE32+ image: headers (0x200), two sections, optional trailing data and attribute certificate."""
    hdr = bytearray(0x200)
    hdr[0:2] = b"MZ"
    struct.pack_into("<I", hdr, 0x3C, 0x80)
    hdr[0x80:0x84] = b"PE\0\0"
    coff = 0x84
    struct.pack_into("<HHIIIHH", hdr, coff, 0x8664, 2, 0, 0, 0, 240, 0x22)
    opt = coff + 20
    struct.pack_into("<H", hdr, opt, 0x20B)
    struct.pack_into("<I", hdr, opt + 60, 0x200)        # SizeOfHeaders
    struct.pack_into("<I", hdr, opt + 64, 0xDEADBEEF)   # CheckSum (excluded)
    struct.pack_into("<I", hdr, opt + 108, 16)          # NumberOfRvaAndSizes
    s1 = payload[: len(payload) // 2].ljust(0x200, b"\0")
    s2 = payload[len(payload) // 2:].ljust(0x200, b"\0")
    sec = opt + 240
    # section 2 is placed BEFORE section 1 in the table to check sorting by PointerToRawData
    struct.pack_into("<8sIIIIIIHHI", hdr, sec, b".data", 0x200, 0x2000, 0x200, 0x400, 0, 0, 0, 0, 0)
    struct.pack_into("<8sIIIIIIHHI", hdr, sec + 40, b".text", 0x200, 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0)
    body = bytes(hdr) + s1 + s2 + trailing
    if cert:
        struct.pack_into("<II", hdr, opt + 112 + 32, len(body), len(cert))
        body = bytes(hdr) + s1 + s2 + trailing + cert
    return body


def reference_hash(image: bytes, trailing_len: int) -> str:
    opt = 0x84 + 20
    h = hashlib.sha256()
    h.update(image[: opt + 64])
    h.update(image[opt + 68: opt + 112 + 32])
    h.update(image[opt + 112 + 40: 0x200])
    h.update(image[0x200:0x400])
    h.update(image[0x400:0x600])
    h.update(image[0x600:0x600 + trailing_len])
    return h.hexdigest()


def ev(num, pcr, etype, digest_hex, string=None):
    event = {"EventNum": num, "PCRIndex": pcr, "EventType": etype,
             "Digests": [{"AlgorithmId": "sha1", "Digest": "00" * 20}, {"AlgorithmId": "sha256", "Digest": digest_hex}]}
    if string is not None:
        event["Event"] = {"String": string}
    return event


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class Authenticode(unittest.TestCase):
    def test_matches_reference_with_cert_and_trailing(self):
        image = make_pe(b"K" * 600, cert=b"C" * 64, trailing=b"T" * 24)
        self.assertEqual(PP.pe_authenticode_sha256(image), reference_hash(image, 24))

    def test_signature_and_checksum_do_not_change_hash(self):
        a = make_pe(b"K" * 600, cert=b"C" * 64)
        b = bytearray(make_pe(b"K" * 600, cert=b"D" * 64))
        struct.pack_into("<I", b, 0x84 + 20 + 64, 0x12345678)
        self.assertEqual(PP.pe_authenticode_sha256(a), PP.pe_authenticode_sha256(bytes(b)))
        self.assertNotEqual(PP.pe_authenticode_sha256(a), PP.pe_authenticode_sha256(make_pe(b"X" * 600)))

    def test_rejects_non_pe(self):
        with self.assertRaises(PP.PredictError):
            PP.pe_authenticode_sha256(b"\x7fELF" + b"\0" * 100)


class Prediction(unittest.TestCase):
    def setUp(self):
        self.old_kernel = make_pe(b"old-kernel" * 50, cert=b"S" * 32)
        self.new_kernel = make_pe(b"new-kernel" * 50, cert=b"S" * 32)
        self.old_initrd, self.new_initrd = b"initrd-old" * 100, b"initrd-new" * 100
        self.old_cfg, self.new_cfg = b"menuentry old", b"menuentry new"
        self.cmd_linux_old = "grub_cmd: linux /vmlinuz-6.12.57+deb13-amd64 root=UUID=x ro quiet"
        self.cmdline_old = "kernel_cmdline: /vmlinuz-6.12.57+deb13-amd64 root=UUID=x ro quiet"
        self.events = [
            {"EventNum": 0, "PCRIndex": 0, "EventType": "EV_NO_ACTION", "Digests": []},
            ev(1, 4, "EV_EFI_ACTION", sha(b"Calling EFI Application from Boot Option")),
            ev(2, 4, "EV_SEPARATOR", sha(b"\0\0\0\0")),
            ev(3, 4, "EV_EFI_BOOT_SERVICES_APPLICATION", PP.pe_authenticode_sha256(make_pe(b"shim" * 60))),
            ev(4, 4, "EV_EFI_BOOT_SERVICES_APPLICATION", PP.pe_authenticode_sha256(self.old_kernel)),
            ev(5, 8, "EV_IPL", sha(b"grub_cmd: set root=hd0,gpt2"), "grub_cmd: set root=hd0,gpt2"),
            ev(6, 8, "EV_IPL", sha(self.cmd_linux_old.encode()), self.cmd_linux_old),
            ev(7, 8, "EV_IPL", sha(self.cmdline_old.encode()), self.cmdline_old),
            ev(8, 9, "EV_IPL", sha(self.old_cfg), "/boot/grub/grub.cfg"),
            ev(9, 9, "EV_IPL", sha(self.old_kernel), "/vmlinuz-6.12.57+deb13-amd64"),
            ev(10, 9, "EV_IPL", sha(self.old_initrd), "/initrd.img-6.12.57+deb13-amd64"),
        ]
        self.current = PP.replay(self.events, [4, 8, 9])

    def run_predict(self, **kw):
        return PP.predict(self.events, self.current, pcrs=[4, 8, 9],
                          pe=[(self.old_kernel, self.new_kernel)],
                          files=[(self.old_kernel, self.new_kernel), (self.old_initrd, self.new_initrd), (self.old_cfg, self.new_cfg)],
                          subs=[("6.12.57+deb13-amd64", "6.12.63+deb13-amd64")], **kw)

    def expected_after_update(self):
        new = json.loads(json.dumps(self.events))
        new[4]["Digests"][1]["Digest"] = PP.pe_authenticode_sha256(self.new_kernel)
        for i, old, newtext in ((6, self.cmd_linux_old, None), (7, self.cmdline_old, None)):
            text = old.replace("6.12.57+deb13-amd64", "6.12.63+deb13-amd64")
            new[i]["Digests"][1]["Digest"] = sha(text.encode())
        new[8]["Digests"][1]["Digest"] = sha(self.new_cfg)
        new[9]["Digests"][1]["Digest"] = sha(self.new_kernel)
        new[10]["Digests"][1]["Digest"] = sha(self.new_initrd)
        return PP.replay(new, [4, 8, 9])

    def test_predicts_what_the_next_boot_would_measure(self):
        result = self.run_predict()
        self.assertEqual(result["predicted"], self.expected_after_update())
        self.assertEqual(result["changed_pcrs"], ["4", "8", "9"])
        self.assertEqual(result["string_convention"], "plain")

    def test_refuses_when_replay_does_not_match_live(self):
        self.current = dict(self.current, **{"8": "ab" * 32})
        with self.assertRaises(PP.PredictError):
            self.run_predict()

    def test_refuses_noop_substitution(self):
        with self.assertRaises(PP.PredictError):
            PP.predict(self.events, self.current, pcrs=[4, 8, 9], pe=[(make_pe(b"unknown" * 70), self.new_kernel)])
        with self.assertRaises(PP.PredictError):
            PP.predict(self.events, self.current, pcrs=[4, 8, 9], subs=[("6.99", "7.0")])

    def test_refuses_unexplained_string_digest(self):
        self.events[5]["Digests"][1]["Digest"] = sha(b"something else")
        self.current = PP.replay(self.events, [4, 8, 9])
        with self.assertRaises(PP.PredictError):
            self.run_predict()

    def test_nul_terminated_convention(self):
        for e in self.events:
            if e["PCRIndex"] == 8:
                e["Digests"][1]["Digest"] = sha(e["Event"]["String"].encode() + b"\0")
        self.current = PP.replay(self.events, [4, 8, 9])
        self.assertEqual(self.run_predict()["string_convention"], "nul")

    def test_end_to_end_cli_candidate_approve_and_gate_accepts(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            (t / "log.json").write_text(json.dumps({"events": self.events}))
            (t / "pcrread.txt").write_text("sha256:\n" + "".join(f"  {k} : 0x{v.upper()}\n" for k, v in self.current.items()))
            for name, data in (("k-old", self.old_kernel), ("k-new", self.new_kernel), ("i-old", self.old_initrd),
                               ("i-new", self.new_initrd), ("c-old", self.old_cfg), ("c-new", self.new_cfg)):
                (t / name).write_bytes(data)
            rc = PP.main(["predict", "--eventlog", str(t / "log.json"), "--current-pcrs", str(t / "pcrread.txt"),
                          "--candidate-id", "kernel-6.12.63", "--reason", "debian kernel update",
                          "--pe", f"{t/'k-old'}={t/'k-new'}", "--file", f"{t/'k-old'}={t/'k-new'}",
                          "--file", f"{t/'i-old'}={t/'i-new'}", "--file", f"{t/'c-old'}={t/'c-new'}",
                          "--sub", "6.12.57+deb13-amd64=6.12.63+deb13-amd64", "--out", str(t / "cand.json")])
            self.assertEqual(rc, 0)
            (t / "policy.json").write_text(json.dumps(H.gen16_policy_dict()))
            rc = PP.main(["approve", "--policy", str(t / "policy.json"), "--candidate", str(t / "cand.json"),
                          "--approved-by", "byron", "--out", str(t / "policy-new.json")])
            self.assertEqual(rc, 0)
            policy = P.load_pcr_policy(str(t / "policy-new.json"))
            baseline = {"pcrs": dict(H.GEN16_PCRS, **self.current)}
            after = dict(baseline["pcrs"], **self.expected_after_update())
            self.assertEqual(P.evaluate_pcrs(policy, after, baseline)["matched"], "pre_approved:kernel-6.12.63")
            # the un-updated machine still matches the baseline itself
            self.assertEqual(P.evaluate_pcrs(policy, baseline["pcrs"], baseline)["matched"], "baseline")


if __name__ == "__main__":
    unittest.main()
