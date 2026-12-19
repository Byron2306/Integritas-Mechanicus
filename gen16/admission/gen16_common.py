"""Shared pins and offline-safe helpers for the ARDA FOEDUS gen16 admission chain.

All non-root helpers are read-only with respect to ARDA system state: nothing here writes
/etc/arda, /var/lib/arda, /usr/lib/arda, /sys/fs/bpf, or /run/arda. Outputs go to OUT
(~/arda-gen16-prep/out by default, override with G16_OUT).
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
HOME = Path(os.environ.get("HOME", "/home/byron"))
OUT = Path(os.environ.get("G16_OUT", str(HOME / "arda-gen16-prep/out")))

APPROVAL_G15 = Path("/etc/arda/gen15-admission")
APPROVAL = Path("/etc/arda/gen16-admission")
REVIEW_DIR = Path("/var/lib/arda/gen16-admission")
BUILDER_DIR = Path("/var/lib/arda/gen16-builder")
PROJ = Path("/var/lib/arda/projection")
RING = "/sys/fs/cgroup/system.slice/arda-ring0.service"
RESTORE = Path("/run/arda/ring0-restore.json")

# Live gen15 prior pins (verified on Lenovo 20 Dec 2026)
GEN = dict(target=16, prior=15, boot_generation=15, entries=137)
G15_MANIFEST_ID = "measured-8cd67a5bd32a47cc9cfe98f2e705c399"
G15_MANIFEST_DIGEST = "sha256:9db1fea539da9c98ff9143bb7bcd1a974427000f8f5fea194aa0e9ee53efb8d1"
G15_DEPLOYMENT_SHA256 = "22403d6a4dd3e812672dda4f4d4f132d9548bcdad2825e79ce87da3a68b4264a"
G15_BOOT_REL = "/usr/lib/arda/releases/gen15-boot-r1"
G15_BOOT_TEMPLATE_PIN = "53bf17d5ae5029c4f28396065cee2195c3ad5265bb6ace1cb0532f9dd3bc5950"
G15_PCR11_LIVE = "dce0368a731a95b811bca89db48318a0557098cd756f31068dd77d54f908a7f3"
POLICY_GENERATION = "ARDA-POLICY-V1@1.1.0"

# Epoch-2 witness enrollment (expires 13 Jan 2027 17:55 SAST) and CF HSS leaf
EPOCH2_ENROLLMENT_SHA256 = "607934f23fc0e031bfe4dffff9b4a0c6ad209164e1f16631d7604e9e8c31db84"
CF_EXPECTED_NEXT_LEAF = 11

# The 2 measured Python files updated by g16-20
GEN16_MEASURED_TARGETS = {
    "/usr/lib/arda/src/arda_os/backend/services/attestation_service.py": {
        "pre_sha256": "04414980882ab2a0a2989b92bd36694b1300357189c0e73d499676ac3d0395f0",
        "post_sha256": "f072c76ceceae394cbc4151608cafb48bcee6490576e84388d22f1f2a85cb905",
        "pre_fsverity": "0d602b4ae2d3bfff430ceb45ff41a3a761f3c5449b63298ed19d407190c24ed7",
    },
    "/usr/lib/arda/src/arda_os/backend/services/phase4_attestation_gate.py": {
        "pre_sha256": "2755c719329742ccdc8d694d6e53d5ddb3fefc7016578a6ea37f2dd9ecf8cf6e",
        "post_sha256": "f69b899a686587460aa31575ddac774f21e9a674a8abfd575ad225edaf09a806",
        "pre_fsverity": "e2e14c3e49bf639a0aaf0d2b3a82d2e66e4c1f5fe2afb4a94bd788770512e73d",
    },
}

MANIFEST_DIGEST_FIELDS = (
    "schema_version", "manifest_id", "generation", "node_id", "policy_generation",
    "audience", "attestation_result_id", "attestation_evidence_digest",
    "issued_at", "expires_at", "entries",
)

FORBIDDEN_WRITE_ROOTS = (
    "/etc", "/var/lib/arda", "/usr/lib/arda", "/usr/local",
    "/sys", "/run/arda", "/boot", "/proc",
)


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha_file(path: Path | str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def canonical(obj: object) -> bytes:
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("ascii")


def manifest_digest(manifest: dict) -> str:
    subset = {k: manifest.get(k) for k in MANIFEST_DIGEST_FIELDS}
    return "sha256:" + sha(canonical(subset))


def boot_id() -> str:
    return Path("/proc/sys/kernel/random/boot_id").read_text(encoding="utf-8").strip()


def ring_scope() -> int:
    return os.stat(RING).st_ino


def restore_receipt() -> dict:
    return json.loads(RESTORE.read_bytes())


def write_out(name: str, data: bytes, mode: int = 0o600, out: Path | None = None) -> Path:
    dest_dir = Path(out or OUT)
    dest_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    target = dest_dir / name
    if target.exists():
        bak = dest_dir / f"{name}.bak-{os.getpid()}"
        target.rename(bak)
    fd = os.open(str(target), os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    return target


def install_offline_guard(allowed_write_root: Path | None = None) -> None:
    """Audit hook refusing network sockets and writes to protected system roots."""
    allowed = str(allowed_write_root.resolve()) if allowed_write_root else None

    def _hook(event: str, args: tuple) -> None:
        if event in ("socket.connect", "socket.getaddrinfo"):
            raise PermissionError(f"offline_guard blocked network event: {event}")
        if event == "open" and len(args) >= 2:
            path_arg, mode_arg = args[0], args[1]
            writing = (isinstance(mode_arg, str) and any(c in mode_arg for c in "wax+")) or (
                isinstance(mode_arg, int) and bool(mode_arg & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC))
            )
            if writing and isinstance(path_arg, (str, os.PathLike)):
                resolved = str(Path(path_arg).resolve())
                if allowed and resolved.startswith(allowed):
                    return
                for root in FORBIDDEN_WRITE_ROOTS:
                    if resolved == root or resolved.startswith(root + "/"):
                        raise PermissionError(f"offline_guard blocked write to {resolved}")

    sys.addaudithook(_hook)
