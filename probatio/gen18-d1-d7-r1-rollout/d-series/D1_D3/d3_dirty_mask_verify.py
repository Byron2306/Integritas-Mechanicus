#!/usr/bin/env python3
"""D3 C Differential Dirty-Mask Verification:
Verifies graph.c's apply_batch(..., mask) output bit-for-bit against the exact
Coq/Python Reach closure (c_reach_edges) across 2,000 randomized DAG edits,
under both gcc 14.2.0 and clang 19.1.7 builds.
"""
import ctypes, hashlib, json, random, time
from collections import deque
from pathlib import Path

CANON = Path("/data/byron/PROBATIO-R24-TRACKA-HARDEN")
OUT = Path("/data/byron/PROBATIO-D-SERIES/D1_D3/D3_DIRTY_MASK_VERIFY.json")
split_table = (CANON / "split.bin").read_bytes()
assert len(split_table) == 512

def load(path):
    lib = ctypes.CDLL(str(path))
    lib.make_graph.argtypes = [
        ctypes.c_int, ctypes.c_int, ctypes.c_int,
        ctypes.POINTER(ctypes.c_int), ctypes.POINTER(ctypes.c_int),
        ctypes.POINTER(ctypes.c_int), ctypes.c_char_p
    ]
    lib.make_graph.restype = ctypes.c_void_p
    lib.apply_batch.argtypes = [
        ctypes.c_void_p, ctypes.c_int, ctypes.POINTER(ctypes.c_int),
        ctypes.POINTER(ctypes.c_uint64), ctypes.c_char_p
    ]
    lib.apply_batch.restype = ctypes.c_int
    lib.snapshot_json.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t]
    lib.snapshot_json.restype = ctypes.c_int
    lib.release_graph.argtypes = [ctypes.c_void_p]
    lib.release_graph.restype = None
    return lib

LIBS = {
    "gcc": load(CANON / "libgraph_gcc_o2.so"),
    "clang": load(CANON / "libgraph_clang_o2.so"),
}

def reach_closure(n, parents, seed_dirty):
    """Exact model of DirtySchedule.v c_reach_edges + Reach.path from virtual source n."""
    adj = [[] for _ in range(n)]
    for u in range(3, n):
        p0, p1 = parents[2 * u], parents[2 * u + 1]
        if p0 >= 0:
            adj[p0].append(u)
        if p1 >= 0 and p1 != p0:
            adj[p1].append(u)
    vis = [0] * n
    q = deque()
    for i in range(n):
        if seed_dirty[i]:
            vis[i] = 1
            q.append(i)
    while q:
        x = q.popleft()
        for y in adj[x]:
            if not vis[y]:
                vis[y] = 1
                q.append(y)
    return bytes(vis)

rng = random.Random(2026122103)
EDITS_TARGET = 2000
t0 = time.time()

stats = {
    "edits_verified": 0,
    "topologies": 0,
    "exact_mask_matches_gcc": 0,
    "exact_mask_matches_clang": 0,
    "exact_return_count_matches": 0,
    "dense_parity_matches": 0,
    "noop_only_batches": 0,
    "shared_port_rewires": 0,
    "disconnect_rewires": 0,
    "total_dirty_nodes": 0,
    "total_clean_nodes": 0,
    "mismatches": 0,
}

def snap(lib, g, n):
    cap = 256 + n * 200
    buf = ctypes.create_string_buffer(cap)
    rc = lib.snapshot_json(g, buf, cap)
    assert rc > 0
    return buf.raw[:rc]

per_topo = 50
G = {}
def release_all():
    for (cc, sel), g in G.items():
        LIBS[cc].release_graph(g)
    G.clear()

for step in range(EDITS_TARGET):
    if step % per_topo == 0:
        release_all()
        n = rng.choice([3, 4, 8, 16, 32, 64, 128, 256, 512])
        mode = rng.randrange(3)
        P = [-1] * 6
        for i in range(3, n):
            for _ in range(2):
                P.append(-1 if rng.random() < 0.08 else rng.randrange(0, i))
        E = [0 if rng.random() < 0.1 else 1 for _ in range(n)]
        IN = [rng.randrange(256) for _ in range(3)]
        cp = (ctypes.c_int * (2 * n))(*P)
        ce = (ctypes.c_int * n)(*E)
        ci = (ctypes.c_int * 3)(*IN)
        for cc in ("gcc", "clang"):
            for sel in (0, 1):
                g = LIBS[cc].make_graph(n, sel, mode, cp, ce, ci, split_table)
                assert g
                G[(cc, sel)] = g
        stats["topologies"] += 1

    m = rng.randint(0, 6)
    ed = []
    seed = [0] * n
    for _ in range(m):
        # Include deliberate no-op edits (~15%) to test graph.c continue-path
        kind = rng.choice([0, 1, 2]) if n >= 4 else rng.choice([0, 1])
        if kind == 0:
            i = rng.randrange(3)
            a = IN[i] if rng.random() < 0.15 else rng.randrange(256)
            ed += [0, i, a, 0]
            if IN[i] != a:
                IN[i] = a
                seed[i] = 1
        elif kind == 1:
            i = rng.randrange(n)
            a = E[i] if rng.random() < 0.15 else rng.randrange(2)
            ed += [1, i, a, 0]
            if E[i] != a:
                E[i] = a
                seed[i] = 1
        else:
            i = rng.randrange(3, n)
            r = rng.random()
            if r < 0.15:
                a, b = P[2 * i], P[2 * i + 1]
            elif r < 0.25:
                a = rng.randrange(0, i)
                b = a  # shared-port reverse edge test
                stats["shared_port_rewires"] += 1
            else:
                a = -1 if rng.random() < 0.12 else rng.randrange(0, i)
                b = -1 if rng.random() < 0.12 else rng.randrange(0, i)
                if a == -1 or b == -1:
                    stats["disconnect_rewires"] += 1
            ed += [2, i, a, b]
            if P[2 * i] != a or P[2 * i + 1] != b:
                P[2 * i], P[2 * i + 1] = a, b
                seed[i] = 1

    if sum(seed) == 0:
        stats["noop_only_batches"] += 1

    expected_mask = reach_closure(n, P, seed)
    expected_cnt = sum(expected_mask)
    c_ed = (ctypes.c_int * max(1, len(ed)))(*(ed if ed else [0]))

    for cc in ("gcc", "clang"):
        m_sel = ctypes.create_string_buffer(n)
        m_dns = ctypes.create_string_buffer(n)
        rc_sel = LIBS[cc].apply_batch(G[(cc, 1)], m, c_ed, None, m_sel)
        rc_dns = LIBS[cc].apply_batch(G[(cc, 0)], m, c_ed, None, m_dns)
        assert rc_dns == n and m_dns.raw == bytes([1] * n)
        if m_sel.raw != expected_mask or rc_sel != expected_cnt:
            stats["mismatches"] += 1
            raise AssertionError(f"step={step} cc={cc} rc={rc_sel} exp={expected_cnt}")
        if cc == "gcc":
            stats["exact_mask_matches_gcc"] += 1
        else:
            stats["exact_mask_matches_clang"] += 1

    stats["exact_return_count_matches"] += 1
    stats["total_dirty_nodes"] += expected_cnt
    stats["total_clean_nodes"] += (n - expected_cnt)

    if step % 10 == 0 or step == EDITS_TARGET - 1:
        s0 = snap(LIBS["gcc"], G[("gcc", 1)], n)
        s1 = snap(LIBS["gcc"], G[("gcc", 0)], n)
        s2 = snap(LIBS["clang"], G[("clang", 1)], n)
        s3 = snap(LIBS["clang"], G[("clang", 0)], n)
        assert s0 == s1 == s2 == s3
        stats["dense_parity_matches"] += 1

    stats["edits_verified"] += 1

release_all()
elapsed = round(time.time() - t0, 3)
res = {
    "task": "D3_DIRTY_MASK_VERIFY",
    "seed": 2026122103,
    "compilers_verified": ["gcc 14.2.0 -O2", "clang 19.1.7 -O2"],
    "elapsed_seconds": elapsed,
    "stats": stats,
    "verdict": "D3_DIRTY_MASK_PARITY_PASS" if stats["mismatches"] == 0 else "FAIL",
}
OUT.write_text(json.dumps(res, indent=2) + "\n")
print(json.dumps(res, indent=2))
print("D3_DIRTY_MASK_PARITY_PASS")
