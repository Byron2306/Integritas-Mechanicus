#!/usr/bin/python3
"""Derive the gen16 FOEDUS admission runtime from the gen14 witness/admission code.

    python3 make_witness_gen16.py <copy-of-arda-pq-witnesses> [--check] [--provider-tree]

--provider-tree: the copy is the DEPLOYED provider lineage (the gen14 rebind branch
arda/gen14-quorum-rebind-20261207T011753-r2, which g16-60 branches from). That branch has no host
admission tools, and its proposal.py / test_proposal.py carry the gen14 rebind pins (request 6d05c168...,
its manifest digest) instead of the reviewed tree's. In this mode those two pins are normalised in
memory before the exact-count edits, and files absent from the tree are skipped (listed); the
provider-critical files must exist.

Edits ONLY the given directory, which must be a scratch copy (git archive / worktree), never
Byron's checkout. Every substitution is an exact string with an exact expected match count;
any drift in the upstream file aborts with no partial write.

What changes (gen14 -> gen16):
  * new arda_quorum/generation.py is the single place for the generation profile
    (target 16, prior/live selector 15, boot deployment 15, 574 artifacts, 137 entries,
    sealed request pin, gen15 FOEDUS BPF object pin ca9aac7a..., staging-input filename);
  * proposal / production_admission / preflight / permit authority read it instead of literals;
  * host-side schemas and signing domains move arda.gen14.* -> arda.gen16.* and
    ARDA/GEN14/ -> ARDA/GEN16/ so a gen14/gen15 permit or context can never be replayed for gen16;
  * host paths move /etc/arda/gen14-admission -> /etc/arda/gen16-admission (and the
    /usr/lib, /var/lib, launcher equivalents); the gen14 and gen15 trees are left untouched;
  * because gen15-boot-r1 ALREADY booted the gen15 FOEDUS BPF object (ca9aac7a...), the
    preflight native check p["artifacts"][p["bpf_object_path"]] == target["artifacts"][target["bpf_object_path"]]
    and authority_link check hold natively against generation 15 boot deployment 22403d6a...;
  * GitHub workflow / environment / secret names are NOT renamed (infrastructure identities);
    module file names (tools/gen14_*.py) are kept so imports and the package layout stay stable.
"""
import re
import sys
from pathlib import Path

PROVIDER_INPUT_FILES = ("tools/prepare_cf_review.py", "tests/test_r13_bridge.py", "tests/test_cf_review_prepare.py")
PROVIDER_REQUIRED = (
    "arda_quorum/proposal.py", "arda_quorum/provider_runtime.py", "tests/test_proposal.py",
    "tests/provider_fixtures.py", "tests/test_provider_runtime.py",
)
REVIEWED_PIN = "REVIEWED_REQUEST_SHA256='2965b8eae264b3026d8c35c0af980187b3dbb98e1a39835aaf4b166ba3360c3f'"
REVIEWED_DIGEST = "sha256:381d6ac72a53bf04de639c7d73e75fb11760c94f922b955b63d5ec3ea54924e0"


def _load(root, rel, provider):
    t = (root / rel).read_text()
    if provider and rel == "arda_quorum/proposal.py":
        t, n = re.subn(r"^REVIEWED_REQUEST_SHA256='[0-9a-f]{64}'$", REVIEWED_PIN, t, flags=re.M)
        if n != 1:
            raise SystemExit("provider tree: REVIEWED_REQUEST_SHA256 pin not found exactly once")
    if provider and rel == "tests/test_proposal.py":
        t, n = re.subn(
            r"(result\['manifest_digest'\],')sha256:[0-9a-f]{64}('\))",
            lambda m: m.group(1) + REVIEWED_DIGEST + m.group(2),
            t,
        )
        if n != 1:
            raise SystemExit("provider tree: test_proposal manifest digest pin not found exactly once")
    return t


GENERATION_PY = '''"""Generation profile for the gen16 FOEDUS admission runtime (derived from gen14 by
gen16/admission/witness-gen16/make_witness_gen16.py). The only place generation literals live."""
TARGET = 16
PRIOR = 15            # live ring0 selector after the signed gen15-boot-r1 restore
BOOT_GENERATION = 15  # generation of the signed boot deployment (22403d6a...) / ring0 restore receipt
ARTIFACTS = 574
ENTRIES = 137
STAGE_INPUT = "inputs/generation16-staging-request.json"
# Set to sha256 of the sealed g16-40 request before the runtime package is built; fails closed until then.
REVIEWED_REQUEST_SHA256 = "PENDING_SEALED_GEN16_REQUEST_SHA256"
TARGET_OBJECT_SHA256 = "ca9aac7a64092d7555a4ca40d09df798b2c1824d463af14c8290fe4490e035fe"
# Reviewed Python source closure (REVIEWED_SOURCE_FILES.json): 26 gen14 reviewed-runtime files + gen15 authority overlay.
SOURCE_FILES = 27
'''

EDITS = {
    "arda_quorum/provider_witness.py": [
        ("from .proposal import validate_request\n", "from .proposal import validate_request\nfrom . import generation as GEN\n", 1),
        ("len(self.sources['files'])==26,'provider_source_count'", "len(self.sources['files'])==GEN.SOURCE_FILES,'provider_source_count'", 1),
    ],
    "arda_quorum/proposal.py": [
        (
            '"""Bind unsigned review proposals to the reviewed generation-14 checkpoint."""\nimport secrets\n',
            '"""Bind unsigned review proposals to the reviewed generation checkpoint (arda_quorum.generation)."""\nimport secrets\nfrom . import generation as GEN\n',
            1,
        ),
        (
            "REVIEWED_REQUEST_SHA256='2965b8eae264b3026d8c35c0af980187b3dbb98e1a39835aaf4b166ba3360c3f'",
            "REVIEWED_REQUEST_SHA256=GEN.REVIEWED_REQUEST_SHA256",
            1,
        ),
        ("request['generation']==14", "request['generation']==GEN.TARGET", 1),
        ("request['staged_artifact_count']==569", "request['staged_artifact_count']==GEN.ARTIFACTS", 1),
        ("request['measured_entry_count']==137", "request['measured_entry_count']==GEN.ENTRIES", 1),
        ("return dict(generation=14,", "return dict(generation=GEN.TARGET,", 1),
    ],
    "tools/production_admission.py": [
        (
            '"""Gen12-to-Gen14 admission candidate. No CLI, signing, or live configuration."""',
            '"""Gen15-to-Gen16 admission candidate (profile: arda_quorum.generation). No CLI, signing, or live configuration."""\nfrom arda_quorum import generation as GEN',
            1,
        ),
        ('"arda.gen14.', '"arda.gen16.', 3),
        ('b"ARDA/GEN14/', 'b"ARDA/GEN16/', 2),
        ('plan["generation"] == 14\n', 'plan["generation"] == GEN.TARGET\n', 1),
        ('plan["prior_generation"] == 12 and', 'plan["prior_generation"] == GEN.PRIOR and', 1),
        ("live_selector=12)", "live_selector=GEN.PRIOR)", 1),
        ('active(plan["scope_id"]) == 12,', 'active(plan["scope_id"]) == GEN.PRIOR,', 1),
        ('active(plan["scope_id"]) == 14,', 'active(plan["scope_id"]) == GEN.TARGET,', 1),
    ],
    "tools/gen14_host_preflight.py": [
        (
            '"""Read-only host checkpoint for a future measured Gen14 entry point.',
            '"""Read-only host checkpoint for the measured Gen16 (FOEDUS) entry point.',
            1,
        ),
        (
            "from arda_quorum.quorum import hex64, need, sha, strict_load\n",
            "from arda_quorum import generation as GEN\nfrom arda_quorum.quorum import hex64, need, sha, strict_load\n",
            1,
        ),
        ('APPROVAL = Path("/etc/arda/gen14-admission")', 'APPROVAL = Path("/etc/arda/gen16-admission")', 1),
        ('p["generation"] == 12 and', 'p["generation"] == GEN.BOOT_GENERATION and', 1),
        ('plan["generation"] == 14\n', 'plan["generation"] == GEN.TARGET\n', 1),
        ('plan["prior_generation"] == 12,', 'plan["prior_generation"] == GEN.PRIOR,', 1),
        ('live["selector"] == 12 and', 'live["selector"] == GEN.PRIOR and', 1),
        ('restore["generation"] == 12\n', 'restore["generation"] == GEN.BOOT_GENERATION\n', 1),
        ('"generation": 12}', '"generation": GEN.BOOT_GENERATION}', 1),
        ("prior_generation=None, generation=12,", "prior_generation=None, generation=GEN.BOOT_GENERATION,", 1),
        ("free + 137,", "free + GEN.ENTRIES,", 1),
        ("live_selector=12)", "live_selector=GEN.PRIOR)", 1),
    ],
    "tools/gen14_permit_authority.py": [
        (
            "import re\n",
            "import re\n\nTARGET_GENERATION = 16  # must equal arda_quorum.generation.TARGET\nPRIOR_GENERATION = 15   # must equal arda_quorum.generation.PRIOR\n",
            1,
        ),
        ('plan["generation"] == 14\n', 'plan["generation"] == TARGET_GENERATION\n', 1),
        ('plan["prior_generation"] == 12\n', 'plan["prior_generation"] == PRIOR_GENERATION\n', 1),
        ('"plan_not_gen12_to_gen14")', '"plan_not_gen15_to_gen16")', 1),
    ],
    "tools/gen14_host_bootstrap.py": [
        ('SCHEMA = "arda.gen14.host_runtime.v1"', 'SCHEMA = "arda.gen16.host_runtime.v1"', 1),
        ('APPROVAL = Path("/etc/arda/gen14-admission")', 'APPROVAL = Path("/etc/arda/gen16-admission")', 1),
        ('RELEASES = Path("/usr/lib/arda/gen14-admission/releases")', 'RELEASES = Path("/usr/lib/arda/gen16-admission/releases")', 1),
        ('LAUNCHER = Path("/usr/local/libexec/arda/gen14-host-bootstrap.py")', 'LAUNCHER = Path("/usr/local/libexec/arda/gen16-host-bootstrap.py")', 1),
        ('"GEN14_HOST_ACTIVATION_COMMITTED"', '"GEN16_HOST_ACTIVATION_COMMITTED"', 1),
        ('"GEN14_HOST_CHECKPOINT_PASS"', '"GEN16_HOST_CHECKPOINT_PASS"', 1),
        ('"GEN14_RUNTIME_STAGE_SMOKE_PASS"', '"GEN16_RUNTIME_STAGE_SMOKE_PASS"', 1),
        ('"GEN14_HOST_ACTIVATION_NOT_CONFIRMED"', '"GEN16_HOST_ACTIVATION_NOT_CONFIRMED"', 1),
    ],
    "tools/gen14_host_activation.py": [
        ('REVIEW_DB = Path("/var/lib/arda/gen14-admission/review.sqlite3")', 'REVIEW_DB = Path("/var/lib/arda/gen16-admission/review.sqlite3")', 1),
    ],
    "tools/build_gen14_host_package.py": [
        (
            '"arda_quorum/__init__.py", "arda_quorum/crypto.py", "arda_quorum/journal.py",',
            '"arda_quorum/__init__.py", "arda_quorum/crypto.py", "arda_quorum/generation.py", "arda_quorum/journal.py",',
            1,
        ),
        ('prefix="arda-gen14-runtime-"', 'prefix="arda-gen16-runtime-"', 1),
        ('"GEN14_RUNTIME_STAGE="', '"GEN16_RUNTIME_STAGE="', 1),
        ('"GEN14_RUNTIME_MANIFEST_SHA256="', '"GEN16_RUNTIME_MANIFEST_SHA256="', 1),
        ('"GEN14_RUNTIME_BOOTSTRAP_SHA256="', '"GEN16_RUNTIME_BOOTSTRAP_SHA256="', 1),
    ],
    "arda_quorum/provider_runtime.py": [
        ("(root/'inputs/generation14-staging-request.json')", "(root/GEN.STAGE_INPUT)", 1),
    ],
    "tools/finalize_enrollment.py": [
        ("(ROOT/'inputs/generation14-staging-request.json')", "(ROOT/STAGE_INPUT)", 1),
        ("from arda_quorum.proposal import validate_request\n", "from arda_quorum.proposal import validate_request\nfrom arda_quorum.generation import STAGE_INPUT\n", 1),
    ],
}

TEST_EDITS = {
    "tests/test_gen14_permit_authority.py": [
        ('"generation": 14,', '"generation": 16,', 1),
        ('"prior_generation": 12,', '"prior_generation": 15,', 1),
        ('"plan_not_gen12_to_gen14"', '"plan_not_gen15_to_gen16"', 1),
    ],
    "tests/test_gen14_host_package.py": [
        ('schema="arda.gen14.host_runtime.v1"', 'schema="arda.gen16.host_runtime.v1"', 1),
    ],
    "tests/test_production_admission.py": [
        ('b"ARDA/GEN14/', 'b"ARDA/GEN16/', None),
        ('"arda.gen14.', '"arda.gen16.', None),
        ("prior_generation=12,", "prior_generation=15,", 1),
        ("live_selector=12)", "live_selector=15)", 1),
        ("initial_generation=12,", "initial_generation=15,", 1),
        ("self.assertEqual(self.guest.active_generation(), 12)", "self.assertEqual(self.guest.active_generation(), 15)", None),
        ("self.assertEqual(self.guest.active_generation(), 14)", "self.assertEqual(self.guest.active_generation(), 16)", 2),
        ("self.assertEqual(calls, [14])", "self.assertEqual(calls, [16])", 1),
    ],
    "tests/test_manifest_dag.py": [
        ("self.assertEqual(v2['artifact_count'], 569)", "self.assertEqual(v2['artifact_count'], 574)", 1),
    ],
    "tests/test_proposal.py": [
        ("self.assertEqual(result['generation'],14)", "self.assertEqual(result['generation'],16)", 1),
        (
            "self.assertEqual(result['manifest_digest'],'sha256:381d6ac72a53bf04de639c7d73e75fb11760c94f922b955b63d5ec3ea54924e0')",
            "self.assertEqual(result['manifest_digest'],json.loads(self.raw)['manifest_digest'])",
            1,
        ),
        ("data['manifest']['generation']=15", "data['manifest']['generation']=17", 1),
        (
            "path=data['added_measured_paths'][0]",
            "path=next(e['path'] for e in data['manifest']['entries'] if e['path'] in data['deployment']['artifacts'])",
            1,
        ),
    ],
    "tests/test_provider_witness.py": [
        ("15 if field=='generation' else", "17 if field=='generation' else", 1),
    ],
    "tests/test_gen14_host_preflight.py": [
        ('self.target = dict(self.boot_payload, generation=14, manifest_id="fixture-14")', 'self.target = dict(self.boot_payload, generation=16, manifest_id="fixture-16")', 1),
        (
            'scope_path=self.ring, generation=14,\n                         prior_generation=12, node_id="debian", manifest_id="fixture-14",',
            'scope_path=self.ring, generation=16,\n                         prior_generation=15, node_id="debian", manifest_id="fixture-16",',
            1,
        ),
        ('generation=12, manifest_id="fixture-12"', 'generation=15, manifest_id="fixture-15"', 1),
        ('manifest_id="fixture-12"', 'manifest_id="fixture-15"', None),
        ("generation=12,", "generation=15,", None),
        ('"generation": 12', '"generation": 15', None),
        ("selector=12,", "selector=15,", None),
    ],
}

PERMIT_RENAMES = [('"arda.gen14.', '"arda.gen16.'), ('b"ARDA/GEN14/', 'b"ARDA/GEN16/')]
INPUT_RENAME = ("generation14-staging-request.json", "generation16-staging-request.json")
INPUT_FILES = (
    "tools/inspect_r13_configuration.py", "tools/postboot_r13.py", "tests/test_proposal.py",
    "tests/test_production_admission.py", "tests/provider_fixtures.py", "tests/test_provider_runtime.py",
    "tests/test_manifest_dag.py", "tests/test_shadow_admission.py", "tests/test_canary_admission.py",
)
RENAME_ALL = ("tools/gen14_permit_authority.py", "tools/gen14_inbox.py")
IMPORT_AFTER = {
    "arda_quorum/provider_runtime.py": (None, "from . import generation as GEN\n"),
}

OVERLAY_REL = "reviewed-runtime/backend/services/arda_bpf_authority.py"
OVERLAY_ART = "/arda_os/backend/services/arda_bpf_authority.py"


def regenerate_sources(root, request_raw, overlay, strict=True):
    """Regenerate REVIEWED_SOURCE_FILES.json of a patched tree for a gen16 staging request."""
    import hashlib
    import json
    import shutil

    H = lambda b: hashlib.sha256(b).hexdigest()
    canon = lambda o: json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode()
    root = Path(root)
    req = json.loads(request_raw)
    arts = dict(req["deployment"]["artifacts"])
    src = json.loads((root / "REVIEWED_SOURCE_FILES.json").read_bytes())
    dst = root / OVERLAY_REL
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(overlay, dst)
    files = [e for e in src["files"] if e["path"] != OVERLAY_REL]
    files.append(dict(artifact_path=req["release_directory"] + OVERLAY_ART, path=OVERLAY_REL, sha256=H(dst.read_bytes())))
    bad = [e["path"] for e in files if not (H((root / e["path"]).read_bytes()) == e["sha256"] == arts.get(e["artifact_path"]))]
    if strict and bad:
        raise SystemExit("reviewed-runtime hash mismatch vs the request: %s" % bad)
    if len(files) != 27:
        raise SystemExit(f"source closure has {len(files)} files, generation.SOURCE_FILES is 27")
    src["files"] = files
    src["request_sha256"] = H(request_raw)
    raw = canon(src)
    (root / "REVIEWED_SOURCE_FILES.json").write_bytes(raw)
    return raw, bad


def apply(root, check=False, provider=False):
    root = Path(root)
    out = {}
    skipped = []
    if provider:
        miss = [r for r in PROVIDER_REQUIRED if not (root / r).exists()]
        if miss:
            raise SystemExit(f"provider tree missing {miss}")

    def absent(rel):
        if (root / rel).exists():
            return False
        if provider:
            skipped.append(rel)
            return True
        raise SystemExit(f"missing {rel}")

    for rel, edits in EDITS.items():
        if absent(rel):
            continue
        text = _load(root, rel, provider)
        for old, new, count in edits:
            n = text.count(old)
            if (count is None and n < 1) or (count is not None and n != count):
                raise SystemExit(f"{rel}: expected {count} x {old[:60]!r}, found {n}")
            text = text.replace(old, new)
        out[rel] = text
    for rel, edits in TEST_EDITS.items():
        if absent(rel):
            continue
        text = _load(root, rel, provider)
        for old, new, count in edits:
            n = text.count(old)
            if (count is None and n < 1) or (count is not None and n != count):
                raise SystemExit(f"{rel}: expected {count} x {old[:60]!r}, found {n}")
            text = text.replace(old, new)
        out[rel] = text
    for rel in INPUT_FILES:
        if rel not in out and absent(rel):
            continue
        t = out.get(rel) or _load(root, rel, provider)
        if INPUT_RENAME[0] not in t:
            raise SystemExit(f"{rel}: no {INPUT_RENAME[0]} reference")
        out[rel] = t.replace(*INPUT_RENAME)
    for rel in RENAME_ALL:
        if rel not in out and absent(rel):
            continue
        t = out.get(rel) or _load(root, rel, provider)
        for old, new in PERMIT_RENAMES:
            t = t.replace(old, new)
        out[rel] = t
    for rel, (anchor, line) in IMPORT_AFTER.items():
        if rel not in out:
            if absent(rel):
                continue
            out[rel] = _load(root, rel, provider)
        t = out[rel]
        if anchor is None:
            i = t.index("\nimport ") + 1 if "\nimport " in t else 0
            j = t.index("\nfrom ") + 1 if "\nfrom " in t else len(t)
            k = min(i, j) if i else j
            t = t[:k] + line + t[k:]
        else:
            if t.count(anchor) < 1:
                raise SystemExit(f"{rel}: import anchor {anchor!r} not found")
            t = t.replace(anchor, line, 1)
        out[rel] = t
    for rel, t in out.items():
        if "generation as GEN" in t or "GEN." not in t.replace("ARDA/GEN1", ""):
            continue
        raise SystemExit(f"{rel}: uses GEN but has no import")
    if provider:
        for rel in PROVIDER_INPUT_FILES:
            if (root / rel).exists():
                tt = out.get(rel) or _load(root, rel, provider)
                if INPUT_RENAME[0] in tt:
                    out[rel] = tt.replace(*INPUT_RENAME)
    if skipped:
        print("PROVIDER_TREE_SKIPPED", len(sorted(set(skipped))), " ".join(sorted(set(skipped))))
    if check:
        print("CHECK_OK", len(out), "files")
        return
    (root / "arda_quorum/generation.py").write_text(GENERATION_PY)
    for rel, t in out.items():
        (root / rel).write_text(t)
    print("WITNESS_GEN16_APPLIED", len(out) + 1, "files")


if __name__ == "__main__":
    apply(sys.argv[1], check="--check" in sys.argv[2:], provider="--provider-tree" in sys.argv[2:])
