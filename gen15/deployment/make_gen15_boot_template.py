#!/usr/bin/env python3
"""GEN15 boot deployment: build the reviewed, UNSIGNED gen15 boot template from the reviewed r12c gen12 template.

OFFLINE. Reads only byron-readable inputs, writes only under --out. Signs nothing.

The gen15 boot deployment keeps everything the r12c deployment binds (kernel, initrd, policy bundle, projection plan,
R13 pins, subject machine, scope, capacities) and changes only:
  * generation 12 -> 15, manifest_id/manifest_digest -> the active gen15 ledger row (measured-8cd67a5b...);
  * loader_path / bpf_object_path -> the gen15 FOEDUS loader and object in /usr/lib/arda/releases/gen15-foedus-r1;
  * the 564 python-tree artifacts move from .../campaign-d-...-gen12-link-r1/arda_os/ to a NEW root-only tree
    /usr/lib/arda/releases/gen15-boot-r1/arda_os/ that is a byte copy of gen12-link-r1 except arda_bpf_authority.py,
    which is the gen15 overlay (accepts the 14-map gen15 bprm program and still the 8-map gen12/14 one);
  * the 4 gen15 loader/object files (loader, object, and their .c sources) are added: 569 + 4 = 573 artifacts.
"""
import argparse
import base64
import hashlib
import json
import sqlite3
import sys
import zlib
from pathlib import Path

R12C_TEMPLATE_PIN = "a7f2b415a4a23e94ab05e82820548d29e25704ce0a2a417d11898b41d2c2cf93"
GEN12_REL = "/usr/lib/arda/releases/campaign-d-6e3159ece165402e-gen12-link-r1/arda_os/"
GEN15_BOOT_REL = "/usr/lib/arda/releases/gen15-boot-r1/arda_os/"
FOEDUS_REL = "/usr/lib/arda/releases/gen15-foedus-r1/arda_os/backend/services/"
AUTHORITY = "backend/services/arda_bpf_authority.py"
GEN12_AUTHORITY_SHA = "466c383526192856cf8d6abee33cde3d881b51c16213f787b22d821e89dcc6ab"
GEN15_AUTHORITY_SHA = "c3bad77aaac3ec3cef9279b82dea6c791d025c7a1e5e4b8c8cf9ce36794549d9"
FOEDUS_FILES = {
    "bpf/foedus_gen15_loader": "797af04879e61e46b9bebd40d741377c44ae246a9bd7ec928485a1d73e9cd2e3",
    "bpf/arda_physical_lsm.foedus-gen15.o": "ca9aac7a64092d7555a4ca40d09df798b2c1824d463af14c8290fe4490e035fe",
    "bpf/foedus_gen15_loader.c": "441fd6b7574d2130e05d02381df74bb74260cdf686179402ff1bbb9560012a3a",
    "bpf/arda_physical_lsm.foedus-gen15.c": "fa0fb46480c0618812625436c708da195f955fa2ebec218d443a29e8e415e342",
}
GEN15_LOADER = FOEDUS_REL + "bpf/foedus_gen15_loader"
GEN15_OBJECT = FOEDUS_REL + "bpf/arda_physical_lsm.foedus-gen15.o"
GEN15_MANIFEST_ID = "measured-8cd67a5bd32a47cc9cfe98f2e705c399"
GEN15_MANIFEST_DIGEST = "sha256:9db1fea539da9c98ff9143bb7bcd1a974427000f8f5fea194aa0e9ee53efb8d1"
POLICY_GENERATION = "ARDA-POLICY-V1@1.1.0"
EXPECTED_ARTIFACTS = 573
FIELDS = frozenset({"schema", "node_id", "manifest_id", "manifest_digest", "generation", "policy_generation",
    "boot_scope_path", "loader_path", "bpf_object_path", "kernel_path", "initrd_path", "artifacts",
    "minimum_map_capacity", "minimum_free_rows", "production_admission_authorized", "r13_policy_sha256",
    "r13_verifier_spki_sha256", "r13_ak_spki_sha256", "r13_subject_node_id", "subject_machine_id_sha256"})
# deployment_profile.FIELDS minus the 3 dynamic fields (deployment_id, issued_at, expires_at) the signer adds.


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def file_sha(path):
    return sha(Path(path).read_bytes())


def build(r12c_raw, *, check_files=True, foedus_root=FOEDUS_REL, authority_src=None):
    require(sha(r12c_raw) == R12C_TEMPLATE_PIN, "r12c_template_pin")
    t = json.loads(r12c_raw)
    require(canonical(t) == r12c_raw and set(t) == FIELDS, "r12c_template_shape")
    require(t["generation"] == 12 and t["production_admission_authorized"] is False, "r12c_not_gen12")
    require(len(t["artifacts"]) == 569, "r12c_artifact_count")
    require(t["artifacts"].get(GEN12_REL + AUTHORITY) == GEN12_AUTHORITY_SHA, "r12c_authority_hash")
    if check_files:
        for rel, want in FOEDUS_FILES.items():
            require(file_sha(Path(foedus_root) / rel) == want, "foedus_file_hash:" + rel)
        require(file_sha(authority_src or (FOEDUS_REL + "arda_bpf_authority.py")) == GEN15_AUTHORITY_SHA,
                "gen15_authority_hash")
    artifacts = {}
    moved = 0
    for name, digest in t["artifacts"].items():
        if name.startswith(GEN12_REL):
            name = GEN15_BOOT_REL + name[len(GEN12_REL):]
            moved += 1
        artifacts[name] = digest
    require(moved == 564, "moved_count")
    artifacts[GEN15_BOOT_REL + AUTHORITY] = GEN15_AUTHORITY_SHA
    for rel, digest in FOEDUS_FILES.items():
        artifacts[FOEDUS_REL + rel] = digest
    require(len(artifacts) == EXPECTED_ARTIFACTS, "gen15_artifact_count")
    require(not any(k.startswith(GEN12_REL) for k in artifacts), "gen12_tree_left_in_gen15_template")
    p = dict(t)
    p.update(artifacts=artifacts, generation=15, manifest_id=GEN15_MANIFEST_ID, manifest_digest=GEN15_MANIFEST_DIGEST,
             loader_path=GEN15_LOADER, bpf_object_path=GEN15_OBJECT)
    require(p["policy_generation"] == POLICY_GENERATION, "policy_generation")
    for field in ("loader_path", "bpf_object_path", "kernel_path", "initrd_path"):
        require(p[field] in artifacts, "missing_critical_artifact:" + field)
    return p


def check_ledger(path, p):
    c = sqlite3.connect("file:%s?mode=ro" % path, uri=True)
    row = c.execute("select generation,state,manifest_digest,node_id,enforcement_mode,payload_json from arda_measured_staging"
                    " where manifest_id=?", (p["manifest_id"],)).fetchone()
    require(row is not None, "ledger_row_missing")
    gen, state, digest, node, mode, payload = row
    require(gen == p["generation"] and digest == p["manifest_digest"] and node == p["node_id"]
            and mode == "fsverity_strict" and state in ("staged", "active", "deactivated"), "ledger_row_binding")
    require(json.loads(payload).get("policy_generation") == p["policy_generation"], "ledger_policy_generation")
    return state


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--r12c-template", required=True, type=Path)
    ap.add_argument("--ledger", type=Path, help="copy of arda_measured_generation.sqlite3 (read-only check)")
    ap.add_argument("--out", required=True, type=Path)
    a = ap.parse_args()
    p = build(a.r12c_template.read_bytes())
    state = check_ledger(a.ledger, p) if a.ledger else "not-checked"
    raw = canonical(p)
    encoded = base64.b64encode(zlib.compress(raw, 9))
    require(len(raw) <= 128 * 1024 and len(encoded) <= 48000, "template_size")
    a.out.mkdir(parents=True, exist_ok=True)
    (a.out / "gen15-boot-template.json").write_bytes(raw)
    request = {"boot_deployment_fields": p}
    (a.out / "gen15-request.json").write_bytes(canonical(request) + b"\n")
    summary = {"template_sha256": sha(raw), "artifacts": len(p["artifacts"]), "raw_bytes": len(raw),
               "zlib_b64_bytes": len(encoded), "generation": p["generation"], "manifest_id": p["manifest_id"],
               "manifest_digest": p["manifest_digest"], "loader_path": p["loader_path"],
               "bpf_object_path": p["bpf_object_path"], "r13_policy_sha256": p["r13_policy_sha256"],
               "ledger_row_state": state, "r12c_template_sha256": R12C_TEMPLATE_PIN}
    (a.out / "gen15-boot-template.summary.json").write_text(json.dumps(summary, indent=1, sort_keys=True) + "\n")
    print("GEN15_BOOT_TEMPLATE", summary["template_sha256"], "artifacts", summary["artifacts"],
          "zlib_b64", summary["zlib_b64_bytes"], "ledger", state)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, KeyError, sqlite3.Error) as exc:
        print("GEN15_BOOT_TEMPLATE_REFUSED", exc, file=sys.stderr)
        sys.exit(1)
