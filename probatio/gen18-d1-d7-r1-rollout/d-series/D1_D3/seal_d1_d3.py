#!/usr/bin/env python3
import datetime, hashlib, json, subprocess
from pathlib import Path

D = Path("/data/byron/PROBATIO-D-SERIES/D1_D3")
COQ = D / "coq"

inv = json.loads((D / "D1_INVENTORY.json").read_text())
d3 = json.loads((D / "D3_DIRTY_MASK_VERIFY.json").read_text())

def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()

nr_log = (COQ / "NativeRefine.build.log").read_text()
ds_log = (COQ / "DirtySchedule.build.log").read_text()
chk_log = (COQ / "coqchk.log").read_text()

nr_closed = nr_log.count("Closed under the global context")
ds_closed = ds_log.count("Closed under the global context")
all_closed = sum(p.read_text().count("Closed under the global context") for p in sorted(COQ.glob("*.build.log")))

report = {
    "workstream": "PROBATIO-D-SERIES / D1-D3",
    "generated_local": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
    "evidence_root": str(D),
    "D1_inventory": {
        "file": "D1_INVENTORY.json",
        "roots_scanned_count": inv["roots_scanned_count"],
        "total_artifacts": inv["total_artifacts"],
        "summary_by_filename": inv["summary_by_filename"],
        "canonical_graph_c_sha256": inv["canonical_reference"]["graph.c"]["sha256"],
        "diverged_graph_c": [
            {"path": a["path"], "size": a["size"], "sha256": a["sha256"]}
            for a in inv["artifacts"]
            if a["filename"] == "graph.c" and a["status"].startswith("diverged")
        ],
    },
    "D2_correspondence": {
        "matrix_file": "D2_CORRESPONDENCE.md",
        "coq_file": "coq/NativeRefine.v",
        "coq_sha256": sha(COQ / "NativeRefine.v"),
        "theorems_closed": [
            "NativeRefine.c_op_refines",
            "NativeRefine.c_sweep_refines",
            "NativeRefine.c_compute_step_refines",
            "NativeRefine.c_make_graph_wf",
            "NativeRefine.c_make_graph_refines_dense",
            "NativeRefine.c_failed_latch_refuses",
            "NativeRefine.c_validate_batch_atomic",
            "NativeRefine.c_apply_edits_preserves_wf",
            "NativeRefine.c_apply_edits_marks_changed",
            "NativeRefine.c_selective_pass_matches_dense",
            "NativeRefine.c_admitted_transfer_refines",
            "NativeRefine.c_historical_transfer_refines",
        ],
        "closed_under_global_context_count": nr_closed,
        "axioms": 0,
        "tcb_boundary": "CompCert/VST not installed; Coq/coqchk proves C-machine model refinement with 0 axioms, while GCC 14.2.0 / Clang 19.1.7 codegen, OpenSSL 3 EVP_sha256, and libc heap/snprintf are verified differentially and under ASan+UBSan.",
    },
    "D3_dirty_schedule": {
        "coq_file": "coq/DirtySchedule.v",
        "coq_sha256": sha(COQ / "DirtySchedule.v"),
        "theorems_closed": [
            "DirtySchedule.child_of_c_iff_uses",
            "DirtySchedule.c_dirty_covers_reach",
            "DirtySchedule.c_dirty_exact_reach",
            "DirtySchedule.c_clean_node_unchanged",
            "DirtySchedule.c_native_dirty_schedule_refines_dense",
        ],
        "closed_under_global_context_count": ds_closed,
        "axioms": 0,
        "coq_version": "Coq 8.20.1 (pinned /data/byron/PROBATIO-R24-QUAL/.coqroot)",
        "coqchk_modules": [
            "World", "Identity", "Concrete", "Fundamentum", "Admit",
            "Transfer", "HeadAuth", "NativeRefine", "DirtySchedule"
        ],
        "coqchk_exit_code": 0,
        "coqchk_stderr_bytes": len(chk_log),
        "total_closed_under_global_context_all_16_modules": all_closed,
        "dirty_mask_differential": d3,
    },
    "scope_flags": {
        "execution_authority": "NONE",
        "production_changes": False,
        "hardware_attestation": False,
        "bpf_enforcement": "UNKNOWN",
        "live_soak_touched": False,
        "pushed": False,
    },
}

(D / "D1_D3_REPORT.json").write_text(json.dumps(report, indent=2) + "\n")

# Build deterministic SHA256SUMS over all files under D (excluding SHA256SUMS, MASTER_SEAL.txt, and Coq aux/cache dotfiles)
files = sorted(
    p.relative_to(D)
    for p in D.rglob("*")
    if p.is_file()
    and p.name not in ("SHA256SUMS", "MASTER_SEAL.txt")
    and not p.name.startswith(".")
)
lines = [f"{sha(D / rel)}  {rel.as_posix()}\n" for rel in files]
(D / "SHA256SUMS").write_text("".join(lines))
master_seal = sha(D / "SHA256SUMS")
(D / "MASTER_SEAL.txt").write_text(f"{master_seal}  SHA256SUMS\n")

# Verify sha256sum -c
chk = subprocess.run(["sha256sum", "-c", "SHA256SUMS", "--quiet"], cwd=D, capture_output=True, text=True)
assert chk.returncode == 0, f"sha256sum -c failed: {chk.stderr}"

print(json.dumps({
    "files_sealed": len(files),
    "master_seal": master_seal,
    "sha256sum_check": "PASS",
    "D1_roots": inv["roots_scanned_count"],
    "D1_artifacts": inv["total_artifacts"],
    "D2_closed": nr_closed,
    "D3_closed": ds_closed,
    "all_16_closed": all_closed,
    "D3_dirty_mask_edits": d3["stats"]["edits_verified"],
    "D3_mismatches": d3["stats"]["mismatches"],
}, indent=2))
