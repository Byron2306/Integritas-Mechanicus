#!/usr/bin/env python3
"""Pre-commit secret scan for gen16 work (no network, no deps).

Usage:  python3 gen16/qualification/secret_scan.py                   # scans staged files (git diff --cached)
        python3 gen16/attestation/tools/secret_scan.py FILE...    # scans given files
Exit 1 on any finding. Prints file:line and the rule, never the matched value.
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

RULES = [
    ("pem_private_key", re.compile(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----")),
    ("openssh_private_key", re.compile(r"-----BEGIN OPENSSH PRIVATE KEY-----")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{40,}\b")),
    ("huggingface_token", re.compile(r"\bhf_[A-Za-z0-9]{30,}\b")),
    ("xai_key", re.compile(r"\bxai-[A-Za-z0-9]{30,}\b")),
    ("openai_style_key", re.compile(r"\bsk-[A-Za-z0-9_-]{32,}\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("tailscale_key", re.compile(r"\btskey-[A-Za-z0-9-]{20,}\b")),
    ("cloudflare_token_assignment", re.compile(r"(?i)\b(?:cf|cloudflare)_?api_?token\s*[=:]\s*['\"]?[A-Za-z0-9_-]{30,}")),
    ("ed25519_seed_hex_assignment", re.compile(r"(?i)\b(?:private|secret|seed)[_-]?key\w*\s*[=:]\s*['\"]?[0-9a-f]{64}\b")),
    ("generic_bearer", re.compile(r"(?i)authorization:\s*bearer\s+[A-Za-z0-9._-]{30,}")),
]
SKIP_SUFFIXES = {".der", ".bin", ".tpm2b", ".png", ".jpg"}


def staged_files() -> list[str]:
    out = subprocess.run(["git", "diff", "--cached", "--name-only", "--diff-filter=ACMR"],
                         capture_output=True, text=True, check=True).stdout
    return [line for line in out.splitlines() if line.strip()]


def scan(paths: list[str]) -> list[str]:
    findings = []
    for name in paths:
        path = Path(name)
        if path.name == "secret_scan.py" or path.suffix in SKIP_SUFFIXES or not path.is_file():
            continue
        if path.suffix in {".key", ".pem"} and "public" not in path.name and "spki" not in path.name:
            # .pem files holding only certificates or public keys are public material; anything else is flagged
            raw = path.read_bytes()
            labels = re.findall(rb"-----BEGIN ([A-Z0-9 ]+)-----", raw)
            if path.suffix == ".pem" and labels and all(l in (b"CERTIFICATE", b"PUBLIC KEY") for l in labels):
                pass
            else:
                findings.append(f"{name}: key_file_extension")
                continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as error:
            findings.append(f"{name}: unreadable ({error})")
            continue
        for lineno, line in enumerate(text.splitlines(), 1):
            for rule, pattern in RULES:
                if pattern.search(line):
                    findings.append(f"{name}:{lineno}: {rule}")
    return findings


def expand(paths: list[str]) -> list[str]:
    out = []
    for p in paths:
        if os.path.isdir(p):
            for root, dirs, files in os.walk(p):
                dirs[:] = [d for d in dirs if d not in ("__pycache__", ".git")]
                out += [os.path.join(root, f) for f in sorted(files)]
        else:
            out.append(p)
    return out


def main(argv: list[str]) -> int:
    paths = expand(argv[1:]) if argv[1:] else staged_files()
    findings = scan(paths)
    for finding in findings:
        print("SECRET-SCAN FINDING " + finding)
    print(f"secret_scan: {len(paths)} file(s), {len(findings)} finding(s)")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
