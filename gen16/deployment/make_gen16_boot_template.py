#!/usr/bin/python3
"""Build gen16-boot-template.json from the gen15 boot template (pin 53bf17d5...).

Updates ONLY generation (15 -> 16), manifest_id, manifest_digest, and artifact paths
(/usr/lib/arda/releases/gen15-boot-r1 -> /usr/lib/arda/releases/gen16-boot-r1).
Keeps kernel, initrd, policy bundle, projection plan, R13 pins, machine/scope, and
BPF object/loader (gen15-foedus-r1) identical. Checks zlib+b64 size <= 48000 bytes.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
import zlib
from pathlib import Path

G15_TEMPLATE_PIN = "53bf17d5ae5029c4f28396065cee2195c3ad5265bb6ace1cb0532f9dd3bc5950"
GEN15_REL = "/usr/lib/arda/releases/gen15-boot-r1/"
GEN16_REL = "/usr/lib/arda/releases/gen16-boot-r1/"
MAX_ZLIB_B64 = 48000

FIELDS = frozenset({
    "schema", "node_id", "manifest_id", "manifest_digest", "generation", "policy_generation",
    "boot_scope_path", "loader_path", "bpf_object_path", "kernel_path", "initrd_path", "artifacts",
    "minimum_map_capacity", "minimum_free_rows", "production_admission_authorized", "r13_policy_sha256",
    "r13_verifier_spki_sha256", "r13_ak_spki_sha256", "r13_subject_node_id", "subject_machine_id_sha256",
})


def canonical(obj: object) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def build_template(
    g15_raw: bytes,
    *,
    manifest_id: str,
    manifest_digest: str,
    r13_policy_sha256: str | None = None,
    check_pin: bool = True,
) -> tuple[bytes, str, int]:
    if check_pin and sha(g15_raw) != G15_TEMPLATE_PIN:
        raise ValueError(f"g15 template pin mismatch: {sha(g15_raw)} != {G15_TEMPLATE_PIN}")
    t = json.loads(g15_raw)
    if set(t) != FIELDS:
        raise ValueError(f"unexpected template keys: {sorted(set(t) ^ FIELDS)}")
    if t["generation"] != 15 or t["production_admission_authorized"] is not False:
        raise ValueError("source template is not a gen15 boot template")
    if not manifest_id.startswith("measured-") or not manifest_digest.startswith("sha256:"):
        raise ValueError("invalid manifest_id or manifest_digest")

    new_artifacts = {}
    for k, v in t["artifacts"].items():
        nk = GEN16_REL + k[len(GEN15_REL):] if k.startswith(GEN15_REL) else k
        new_artifacts[nk] = v

    out = dict(t)
    out["generation"] = 16
    out["manifest_id"] = manifest_id
    out["manifest_digest"] = manifest_digest
    out["artifacts"] = new_artifacts
    if r13_policy_sha256:
        out["r13_policy_sha256"] = r13_policy_sha256

    raw = canonical(out)
    z_b64 = base64.b64encode(zlib.compress(raw, level=9))
    if len(z_b64) > MAX_ZLIB_B64:
        raise ValueError(f"zlib+b64 size {len(z_b64)} exceeds limit {MAX_ZLIB_B64}")
    return raw, sha(raw), len(z_b64)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--g15-template", type=Path, required=True)
    ap.add_argument("--manifest-id", required=True)
    ap.add_argument("--manifest-digest", required=True)
    ap.add_argument("--r13-policy-sha256", default=None)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--no-pin-check", action="store_true")
    a = ap.parse_args()

    raw, digest, zlen = build_template(
        a.g15_template.read_bytes(),
        manifest_id=a.manifest_id,
        manifest_digest=a.manifest_digest,
        r13_policy_sha256=a.r13_policy_sha256,
        check_pin=not a.no_pin_check,
    )
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_bytes(raw)
    print(json.dumps({
        "template": str(a.out),
        "template_pin": digest,
        "zlib_b64_bytes": zlen,
        "generation": 16,
        "manifest_id": a.manifest_id,
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
