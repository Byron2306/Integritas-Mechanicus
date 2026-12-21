# D2 — Line-by-Line Correspondence Matrix: \`graph.c\` ↔ \`NativeRefine.v\` / \`DirtySchedule.v\`

- **C Source:** \`graph.c\` (208 lines, 7,431 bytes, SHA-256 \`d11ac133ef57e19a849f857d4faee2163efeb4ac09ea3aa9b1195aedd6c7aa08\`)
- **Coq Modules:** \`NativeRefine.v\` (12 closed theorems) + \`DirtySchedule.v\` (5 closed theorems)
- **Checker:** Pinned Coq 8.20.1 (\`/data/byron/PROBATIO-R24-QUAL/.coqroot\`), \`coqchk -silent World Identity Concrete Fundamentum Admit Transfer HeadAuth NativeRefine DirtySchedule\` → **exit 0, 0 axioms**.

## 1. Structs & State Invariants

| \`graph.c\` Lines | C Construct | Coq Model (\`NativeRefine.v\`) | Invariants / Theorems |
|---|---|---|---|
| 18–22 | \`typedef unsigned char Byte;\` \`typedef struct { int p[2], head, next[2], prev[2], value; Byte on, dirty, defined, def[32], id[32]; } Node;\` | \`Record c_node { cp0; cp1; con; cval; cdirty; cdefined }\` | \`R_val\` (\`-1 <-> None\`, \`0..255 <-> Some x\`); \`c_graph_wf\` enforces \`cval = -1 \/ byte_z cval\` and \`-1 <= cp0, cp1 < i\` for \`i >= 3\`. Reverse-edge intrusive list (\`head\`, \`next[2]\`, \`prev[2]\`) abstracted by \`child_of_c\` in \`DirtySchedule.v\` and verified by \`child_of_c_iff_uses\`. \`def[32]\`, \`id[32]\` live in the OpenSSL SHA-256 TCB (verified differentially against Python/C \`NXSTATE1\` oracles). |
| 23–29 | \`typedef struct { int n, select, mode, inputs[3], failed; Byte table[512]; EVP_MD_CTX *ctx; const EVP_MD *md; Node nodes[]; } Graph;\` | \`Record c_graph { cn; cselect; cmode; cinputs; cfailed; ctable; cnodes }\` | \`c_graph_wf\` enforces \`3 <= cn <= 1000000\`, \`0 <= cmode <= 2\`, \`cfailed = false\`, \`byte_z (cinputs j)\` for \`j < 3\`, \`ctable = table\`, and \`c_graph_wf_implies_dag\`. |

## 2. Function-by-Function Correspondence

| \`graph.c\` Lines | C Function & Branch Semantics | Coq Definition | Coq Theorem(s) (all \`Closed under the global context\`) |
|---|---|---|---|
| 30–38 | \`hash(g, msg, n, out)\`, \`le(buf, x)\` | Outside Coq (TCB: Debian OpenSSL 3 \`EVP_sha256\`) | Verified differentially via Python & C \`NXSTATE1\` SHA-256 oracles (Track A + D3). |
| 39–58 | \`identify(g, i)\` (\`TRUTH3/NAND/v1\`, \`!q->defined \|\| g->mode == 0\`, \`NXSTATE1\` 43/107-byte framing) | \`cdefined\` flag cleared on \`k == 2\` parent rewire in \`c_apply_edit\`; failure path sets \`cfailed = true\` | \`c_failed_latch_refuses\` models the latched \`failed = 1\` state; hash bytes verified differentially. |
| 59–73 | \`edge(g, i, k, attach)\` (doubly-linked reverse-edge list per port \`2*i+k\`, active when \`select && p[k] >= 0 && i >= 3\`) | \`child_of_c\` in \`DirtySchedule.v\` | \`child_of_c_iff_uses\`, \`child_of_c_dag\`; runtime reverse-edge integrity verified by 2,000-edit dirty-mask parity (\`D3_DIRTY_MASK_VERIFY.json\`) & 100k fuzz sweep. |
| 74–76 | \`op(mode, t, a, b)\`: \`mode == 2\` split-table lookup vs \`255 ^ (a & b)\` | \`c_op\` | \`c_op_refines\` (both branches produce \`byte_z\` and equal \`packedOp = nand 8\`). |
| 77–81 | \`sweep(mode, table, out)\`: rejects \`mode < 0 \|\| mode > 2 \|\| !table \|\| !out\` with \`-1\`, else fills 65,536 bytes and returns \`0\` | \`c_sweep_rc\`, \`c_sweep_entry\` | \`c_sweep_refines\` (valid modes \`0..2\` return \`0\` and refine \`packedOp\` on all byte pairs; invalid modes return \`-1\`). |
| 82–92 | \`compute(g, i)\`: if \`!on\` → \`-1\`; if \`i < 3\` → \`inputs[i]\`; else if \`p[0]>=0 && p[1]>=0 && a>=0 && b>=0\` → \`op(...)\` else \`-1\` | \`c_compute_val\` | \`c_compute_step_refines\` (\`R_val (c_compute_val ...) (Propagate.compute packedOp ...)\`). |
| 93–95 | \`release_graph(g)\`: \`EVP_MD_CTX_free\`, \`free\` | Outside Coq (TCB: libc heap) | Verified leak-free & UAF-free by 5,000-transition ASan+UBSan sweep (\`detect_leaks=1\`). |
| 96–121 | \`make_graph(n, sel, mode, p, enabled, inputs, table)\`: bounds checks, initial dense \`compute(g, i)\` for \`0..n-1\` | \`c_make_graph_valid\`, \`c_make_graph_raw\`, \`c_make_graph\` | \`c_make_graph_wf\`, \`c_make_graph_refines_dense\`. |
| 122–125 | \`now()\`: \`clock_gettime(CLOCK_MONOTONIC)\` | Non-functional timing telemetry (does not affect graph state) | N/A (read-only measurement). |
| 127–136 | \`apply_batch\` pre-checks: \`!g \|\| g->failed \|\| m < 0 \|\| m > 1000000 \|\| !edits\` → \`-1\`; edit bounds → \`-2\` / \`-3\` before any mutation | \`c_validate_edit_rc\`, \`c_validate_edits_rc\`, \`c_validate_batch_rc\`, \`c_apply_batch_edits_checked\` | \`c_failed_latch_refuses\`, \`c_validate_batch_atomic\` (any invalid edit leaves \`cg\` untouched). |
| 137–150 | \`apply_batch\` edit loop: \`k=0\` input edit, \`k=1\` toggle \`on\`, \`k=2\` rewire \`p[0..1]\` + \`defined=0\`, no-op \`continue\`, else \`dirty=1\` | \`c_apply_edit\`, \`c_apply_edits\` | \`c_apply_edits_preserves_wf\`, \`c_apply_edits_marks_changed\` (every node with changed \`abs_node\` has \`cdirty = true\`), \`c_apply_edits_preserves_cval\`. |
| 151–159 | \`apply_batch\` forward dirty sweep: \`for (i=0..n-1)\` \`if (!select) dirty=1;\` \`if (dirty) mark children via head/next\` | \`c_propagate_from\`, \`c_mark_dirty_pass\`, \`c_reach_edges\` (\`DirtySchedule.v\`) | \`c_dirty_covers_reach\`, \`c_dirty_exact_reach\` (exact iff in selective mode), \`c_clean_node_unchanged\`. |
| 160–162 | \`apply_batch\` selective compute loop: \`for (i=0..n-1) if (nodes[i].dirty) compute(g, i);\` | \`c_pass\`, \`c_selective_loop\` | \`c_pass_refines_propagate\`, \`c_selective_pass_matches_dense\`, \`c_native_dirty_schedule_refines_dense\`. |
| 163–171 | \`apply_batch\` finalize: write \`mask[i]\`, \`identify(g, i)\` (on error \`failed=1; return -4\`), clear \`dirty=0\`, return \`total\` | \`c_failed_latch_refuses\`; observable \`values\` linked to \`Admit\` / \`Transfer\` | \`c_admitted_transfer_refines\`, \`c_historical_transfer_refines\` (over all 202 \`Concrete.joined\` events). |
| 173–208 | \`snapshot_json(g, buf, cap)\`: rejects \`!g \|\| g->failed \|\| !buf \|\| cap < 128 + n*112\` with \`-1\`, serializes \`enabled, ids, inputs, parents, values\` | \`c_snapshot_rc\`, \`c_obs_buffer\` | \`c_failed_latch_refuses\`; JSON serialization verified differentially against Python & C oracles across 100k transitions. |

## 3. Gaps Identified & Closed in D2 (vs R24-QUAL \`NativeRefine.v\`)

1. **Struct completeness:** Added \`cselect\`, \`cfailed\`, and \`cdefined\` to \`c_graph\` / \`c_node\`.
2. **Exact integer bounds:** Tightened \`c_graph_wf\` with \`cn <= 1000000\`, \`0 <= cmode <= 2\`, \`cfailed = false\`, and \`-1 <= cp0, cp1 < i\` for \`i >= 3\`.
3. **Full API modeling:** Added formal models and proofs for \`sweep\`, \`make_graph\`, \`apply_batch\` two-phase atomic validation (\`-1\`, \`-2\`, \`-3\`), edit application (\`k = 0, 1, 2\` + no-op skip), \`failed\` latch, and \`snapshot_json\` guard.
4. **Direct historical transfer link:** Added \`c_historical_transfer_refines\` tying \`Concrete.joined\` + \`Transfer.historical_admission\` directly to \`c_pass\`.
5. **Dirty scheduling & \`Reach.v\` bridge (D3):** Replaced the assumed \`Propagate.safe\` hypothesis with a mechanized proof from \`apply_batch\` edits + \`c_mark_dirty_pass\` + \`Reach.path\` (\`DirtySchedule.v\`).

## 4. Honest TCB Boundary

CompCert and VST are **not** installed on Lenovo. Therefore:
- **Formally proved (Coq 8.20.1 + \`coqchk\`, 0 axioms):** The C-machine operational semantics in \`NativeRefine.v\` and \`DirtySchedule.v\` refine \`Propagate\`, \`Reach\`, \`Concrete\`, \`Admit\`, and \`Transfer\`.
- **Empirically verified (not formally proved):** C-source-to-x86_64 codegen (\`gcc 14.2.0\` & \`clang 19.1.7\`), OpenSSL 3 \`EVP_sha256\` (\`hash\` / \`identify\`), glibc \`calloc\`/\`free\`/\`snprintf\`, and FFI marshaling — covered by cross-compiler ABI + 65,536-pair sweep + 100k differential fuzz + 5,000-transition ASan/UBSan + 2,000-edit dirty-mask parity.
