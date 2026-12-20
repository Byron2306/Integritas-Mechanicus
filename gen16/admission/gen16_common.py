"""Shared pins and offline-safe helpers for the ARDA FOEDUS gen16 admission chain.

All non-root helpers are read-only with respect to ARDA system state: nothing here writes
/etc/arda, /var/lib/arda, /usr/lib/arda, /sys/fs/bpf, or /run/arda. Outputs go to OUT
(~/arda-gen16-prep/out by default, override with G16_OUT).
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
HOME = Path(os.environ.get("HOME", "/home/byron"))
OUT = Path(os.environ.get("G16_OUT", str(HOME / "arda-gen16-prep/out")))

WITNESS_SRC = Path(os.environ.get("G16_WITNESS_SRC", str(HOME / "arda-gen14-work/arda-pq-witnesses")))
WITNESS_BRANCH = "arda/gen14-merged-main-20261206"
WITNESS_HEAD_PREFIX = "5995b0e"

APPROVAL_G15 = Path("/etc/arda/gen15-admission")
APPROVAL = Path("/etc/arda/gen16-admission")
REVIEW_DIR = Path("/var/lib/arda/gen16-admission")
BUILDER_DIR = Path("/var/lib/arda/gen16-builder")
PROJ = Path("/var/lib/arda/projection")
RING = "/sys/fs/cgroup/system.slice/arda-ring0.service"
RESTORE = Path("/run/arda/ring0-restore.json")

# Live gen15 prior pins (verified on Lenovo 20 Dec 2026)
GEN = dict(target=16, prior=15, boot_generation=15, artifacts=574, entries=137)
G15_MANIFEST_ID = "measured-8cd67a5bd32a47cc9cfe98f2e705c399"
G15_MANIFEST_DIGEST = "sha256:9db1fea539da9c98ff9143bb7bcd1a974427000f8f5fea194aa0e9ee53efb8d1"
G15_DEPLOYMENT_SHA256 = "22403d6a4dd3e812672dda4f4d4f132d9548bcdad2825e79ce87da3a68b4264a"
G15_BOOT_REL = "/usr/lib/arda/releases/gen15-boot-r1"
G15_BOOT_TEMPLATE_PIN = "53bf17d5ae5029c4f28396065cee2195c3ad5265bb6ace1cb0532f9dd3bc5950"
G15_PCR11_LIVE = "dce0368a731a95b811bca89db48318a0557098cd756f31068dd77d54f908a7f3"
G16_R13_POLICY_SHA256 = "073b99a8c8752bafb09985303efa87c4142a4df3124b77525334ce5f3d19f390"
G16_APPROVED_PCRS_SHA256 = "420aa9d1716078125103f50834bd35bc36603a1e59168fb4f020c4b98501ef5c"
G16_APPROVED_PCRS_DEFAULT = HOME / "arda-gen15-prep/out/pcr11-rebaseline-gen15-20261214T214604/approved-pcrs.json"
G16_BPF_OBJECT_SHA256 = "ca9aac7a64092d7555a4ca40d09df798b2c1824d463af14c8290fe4490e035fe"
POLICY_GENERATION = "ARDA-POLICY-V1@1.1.0"

# Epoch-2 witness enrollment (expires 13 Jan 2027 17:55 SAST) and CF HSS leaf
EPOCH2_ENROLLMENT_SHA256 = "607934f23fc0e031bfe4dffff9b4a0c6ad209164e1f16631d7604e9e8c31db84"
CF_EXPECTED_NEXT_LEAF = 11

# Shared gen15 draft template and authority overlay (BPF object & overlay unchanged in gen16)
GEN15_DRAFT = REPO / "gen15/admission/gen15-request.DRAFT.json"
OVERLAY_FILE = REPO / "gen15/release-overlay/arda_os/backend/services/arda_bpf_authority.py"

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

MANIFEST_UNSIGNED_FIELDS = (
    "attestation_evidence_digest", "attestation_result_id", "audience",
    "cgroup_id", "cgroup_kernel_id", "entries", "expires_at", "generation",
    "issued_at", "manifest_id", "mount_namespace_inode", "node_id",
    "pid_namespace_inode", "policy_generation", "schema_version",
)

PLAN_FIELDS = frozenset({
    "action", "scope_id", "scope_path", "generation", "prior_generation",
    "node_id", "manifest_id", "manifest_digest",
})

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
    dest = Path(out or OUT)
    resolved = str(dest.resolve())
    for bad in FORBIDDEN_WRITE_ROOTS:
        if resolved == bad or resolved.startswith(bad + "/"):
            raise PermissionError(f"G16_COMMON: refusing write under forbidden root {resolved}")
    dest.mkdir(mode=0o700, parents=True, exist_ok=True)
    p = dest / name
    if p.exists():
        bak = p.with_name(f"{p.name}.bak-{int(os.path.getmtime(p))}")
        p.rename(bak)
        print(f"  (previous {p.name} kept as {bak.name})", file=sys.stderr)
    with os.fdopen(os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode), "wb") as f:
        f.write(data)
    return p


def load_maker():
    spec = importlib.util.spec_from_file_location(
        "make_witness_gen16", HERE / "witness-gen16/make_witness_gen16.py"
    )
    mk = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mk)
    return mk


def patched_witness(dest_parent: str | Path | None = None) -> Path:
    """Private gen16 copy of the reviewed gen14 witness tree. Refuses a dirty or moved checkout."""
    head = subprocess.run(
        ["git", "-C", str(WITNESS_SRC), "rev-parse", "--abbrev-ref", "HEAD"],
        capture_output=True, text=True, check=True,
    ).stdout.strip()
    full = subprocess.run(
        ["git", "-C", str(WITNESS_SRC), "rev-parse", "HEAD"],
        capture_output=True, text=True, check=True,
    ).stdout.strip()
    assert head == WITNESS_BRANCH and full.startswith(WITNESS_HEAD_PREFIX), (
        f"{WITNESS_SRC} must be {WITNESS_BRANCH}@{WITNESS_HEAD_PREFIX} (is {head}@{full[:7]})"
    )
    dirty = subprocess.run(
        ["git", "-C", str(WITNESS_SRC), "diff", "--quiet", "HEAD", "--"],
        capture_output=True,
    ).returncode
    assert dirty == 0 or os.environ.get("G16_ALLOW_DIRTY_WITNESS") == "1", (
        "witness checkout has tracked modifications"
    )
    d = Path(tempfile.mkdtemp(prefix="g16-witness-", dir=dest_parent)) / "wit"
    shutil.copytree(WITNESS_SRC, d, symlinks=True, ignore=shutil.ignore_patterns(".git", "__pycache__", "*.pyc"))
    mk = load_maker()
    mk.apply(d)
    return d


def gen16_code(dest_parent: str | Path | None = None):
    d = patched_witness(dest_parent)
    for p in (str(d / "reviewed-runtime"), str(d)):
        if p not in sys.path:
            sys.path.insert(0, p)
    for m in [m for m in sys.modules if m == "arda_quorum" or m.startswith(("arda_quorum.", "tools.")) or m == "tools"]:
        del sys.modules[m]
    from arda_quorum import generation, proposal
    from tools import production_admission
    assert generation.TARGET == GEN["target"] and generation.PRIOR == GEN["prior"], "generation profile drift"
    assert generation.TARGET_OBJECT_SHA256 == G16_BPF_OBJECT_SHA256, "object pin drift"
    return proposal, production_admission, d


def permit_tool(code_dir: Path | str):
    spec = importlib.util.spec_from_file_location(
        "gen16_permit_authority", Path(code_dir) / "tools/gen14_permit_authority.py"
    )
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    assert m.TARGET_GENERATION == GEN["target"] and m.PRIOR_GENERATION == GEN["prior"]
    return m
