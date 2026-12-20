/*
 * Gen17 row harness (from the gen15 rows harness): the REAL gen15 BPF source compiled on the host against mocked maps/helpers (shim/), driven by
 * map rows from stdin. Used to test the Sophia projector's exact writes against the kernel decision. Pure userspace.
 *   state <n> | lockdown <n> | cg <id> | boot <ns> | exec <inode> <dev> <alg> <size> <digesthex|-> |
 *   row <pin-name> <keyhex> <valuehex> | del <pin-name> <keyhex> | run | reset
 * A row whose key/value hex is not exactly sizeof(key)/sizeof(value) of the compiled map is a hard error (exit 4).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include SRC_FILE

#define MAXROWS 64
struct mmap { void *addr; const char *name; int type; size_t ks, vs; int n; unsigned char k[MAXROWS][96]; unsigned char v[MAXROWS][256]; };
static struct mmap maps[24]; static int nmaps;
#define REG(m, nm) reg(&(m), nm, (int)(sizeof(*(m).type) / sizeof(int)), sizeof(*(m).key), sizeof(*(m).value))
static void reg(void *a, const char *nm, int type, size_t ks, size_t vs) { maps[nmaps].addr = a; maps[nmaps].name = nm; maps[nmaps].type = type; maps[nmaps].ks = ks; maps[nmaps].vs = vs; nmaps++; }
static struct mmap *find(void *a) { for (int i = 0; i < nmaps; i++) if (maps[i].addr == a) return &maps[i]; fprintf(stderr, "unregistered map\n"); exit(3); }
static struct mmap *byname(const char *n) { for (int i = 0; i < nmaps; i++) if (!strcmp(maps[i].name, n)) return &maps[i]; fprintf(stderr, "unknown map %s\n", n); exit(4); }
static void reset_maps(void) { for (int i = 0; i < nmaps; i++) { maps[i].n = 0; memset(maps[i].k, 0, sizeof(maps[i].k)); memset(maps[i].v, 0, sizeof(maps[i].v)); if (maps[i].type == BPF_MAP_TYPE_ARRAY || maps[i].type == BPF_MAP_TYPE_PERCPU_ARRAY) maps[i].n = 1; } }
void *bpf_map_lookup_elem(void *map, const void *key) {
    struct mmap *m = find(map);
    if (m->type == BPF_MAP_TYPE_ARRAY || m->type == BPF_MAP_TYPE_PERCPU_ARRAY) return *(const __u32 *)key == 0 ? m->v[0] : NULL;
    for (int i = 0; i < m->n; i++) if (!memcmp(m->k[i], key, m->ks)) return m->v[i];
    return NULL;
}
static long upd(struct mmap *m, const void *key, const void *value) {
    if (m->type == BPF_MAP_TYPE_ARRAY || m->type == BPF_MAP_TYPE_PERCPU_ARRAY) { if (*(const __u32 *)key) return -7; memcpy(m->v[0], value, m->vs); return 0; }
    for (int i = 0; i < m->n; i++) if (!memcmp(m->k[i], key, m->ks)) { memcpy(m->v[i], value, m->vs); return 0; }
    if (m->n >= MAXROWS) return -7;
    memcpy(m->k[m->n], key, m->ks); memcpy(m->v[m->n], value, m->vs); m->n++; return 0;
}
long bpf_map_update_elem(void *map, const void *key, const void *value, __u64 flags) { (void)flags; return upd(find(map), key, value); }
static int del(struct mmap *m, const void *key) { for (int i = 0; i < m->n; i++) if (!memcmp(m->k[i], key, m->ks)) { m->n--; memmove(m->k[i], m->k[m->n], 96); memmove(m->v[i], m->v[m->n], 256); return 1; } return 0; }

static __u64 g_cg, g_now = 1000; static struct task_struct g_task;
static int ts_have; static unsigned char ts_buf[256];
__u64 bpf_get_current_cgroup_id(void) { return g_cg; }
__u64 bpf_ktime_get_boot_ns(void) { return g_now; }
struct task_struct *bpf_get_current_task_btf(void) { return &g_task; }
void *bpf_task_storage_get(void *map, struct task_struct *t, void *init, __u64 flags) {
    (void)map; (void)t; if (ts_have) return ts_buf;
    if (!(flags & BPF_LOCAL_STORAGE_GET_F_CREATE)) return NULL;
    memset(ts_buf, 0, sizeof(ts_buf)); if (init) memcpy(ts_buf, init, 192); ts_have = 1; return ts_buf;
}
long bpf_task_storage_delete(void *map, struct task_struct *t) { (void)map; (void)t; if (!ts_have) return -2; ts_have = 0; return 0; }
long bpf_dynptr_from_mem(void *data, __u32 size, __u64 flags, struct bpf_dynptr *p) { (void)flags; p->data = data; p->size = size; return 0; }
static int fv_on; static __u16 fv_alg, fv_size; static unsigned char fv_d[64];
int bpf_get_fsverity_digest(struct file *f, struct bpf_dynptr *p) {
    (void)f; if (!fv_on) return -61;
    if (p->size < 4u + fv_size) return -28;
    memcpy(p->data, &fv_alg, 2); memcpy((char *)p->data + 2, &fv_size, 2); memcpy((char *)p->data + 4, fv_d, fv_size); return 0;
}
static size_t unhex(const char *s, unsigned char *out, size_t max) {
    size_t n = strlen(s); if (n % 2 || n / 2 > max) return (size_t)-1;
    for (size_t i = 0; i < n / 2; i++) { unsigned x; if (sscanf(s + 2 * i, "%2x", &x) != 1) return (size_t)-1; out[i] = (unsigned char)x; }
    return n / 2;
}
static void put_u32(void *map, __u32 v) { __u32 z = 0; bpf_map_update_elem(map, &z, &v, 0); }

int main(void) {
    REG(arda_harmony_map, "harmony_map"); REG(arda_state_map, "state_map"); REG(arda_deny_count, "deny_count");
    REG(arda_verity_identity_map, "verity_identity_map"); REG(arda_active_generation_map, "active_generation_map");
    REG(arda_measured_exec_map, "measured_exec_map"); REG(arda_policy_state_map, "policy_state_map");
    REG(arda_lockdown_map, "lockdown_map"); REG(arda_last_deny_event_map, "last_deny_event_map");
    REG(arda_dig_work, "concordia_dig_work"); REG(foedus_projection_map, "foedus_projection_map");
    REG(foedus_enrolment_map, "foedus_enrolment_map"); REG(foedus_deny_stats, "foedus_deny_stats");
    REG(foedus_protected_inode_map, "foedus_protected_inode_map");
    reset_maps();
    struct super_block sb = { 0 }; struct inode ino = { 0, &sb, 0100644 }; struct file fl = { &ino, 1, 0 };
    char line[2048], a[64], b[600], c[600];
    while (fgets(line, sizeof line, stdin)) {
        if (!strncmp(line, "reset", 5)) { reset_maps(); ts_have = 0; continue; }
        if (sscanf(line, "state %63s", a) == 1) { put_u32(&arda_state_map, (__u32)strtoul(a, 0, 0)); continue; }
        if (sscanf(line, "lockdown %63s", a) == 1) { put_u32(&arda_lockdown_map, (__u32)strtoul(a, 0, 0)); continue; }
        if (sscanf(line, "cg %63s", a) == 1) { g_cg = strtoull(a, 0, 0); continue; }
        if (sscanf(line, "boot %63s", a) == 1) { g_now = strtoull(a, 0, 0); continue; }
        unsigned long i_ino; unsigned dev, alg, size; char dg[200];
        if (sscanf(line, "exec %lu %u %u %u %199s", &i_ino, &dev, &alg, &size, dg) == 5) {
            ino.i_ino = i_ino; sb.s_dev = dev; fv_on = strcmp(dg, "-") != 0; fv_alg = (__u16)alg; fv_size = (__u16)size;
            memset(fv_d, 0, 64); if (fv_on && unhex(dg, fv_d, 64) != size) { fprintf(stderr, "bad digest\n"); return 4; } continue; }
        if (sscanf(line, "row %63s %599s %599s", a, b, c) == 3) {
            struct mmap *m = byname(a); unsigned char k[96] = {0}, v[256] = {0};
            if (unhex(b, k, 96) != m->ks || unhex(c, v, 256) != m->vs) { fprintf(stderr, "ABI size mismatch for %s: key %zu/%zu value %zu/%zu\n", a, strlen(b) / 2, m->ks, strlen(c) / 2, m->vs); return 4; }
            if (upd(m, k, v)) { fprintf(stderr, "map full %s\n", a); return 4; } continue; }
        if (sscanf(line, "del %63s %599s", a, b) == 2) {
            struct mmap *m = byname(a); unsigned char k[96] = {0};
            if (unhex(b, k, 96) != m->ks) { fprintf(stderr, "ABI key size mismatch for %s\n", a); return 4; }
            printf("del %s %s\n", a, del(m, k) ? "deleted" : "absent"); continue; }
        unsigned long o_ino; unsigned o_dev, o_mode, o_fmode, o_fflags; int o_ret = 0;
        if (sscanf(line, "open %lu %u %o %u %u %d", &o_ino, &o_dev, &o_mode, &o_fmode, &o_fflags, &o_ret) >= 5) {
            struct super_block osb = { o_dev }; struct inode oino = { o_ino, &osb, (unsigned short)o_mode };
            struct file ofl = { &oino, o_fmode, o_fflags }; __u32 z = 0;
            int r = foedus_file_open_enforce(&ofl, o_ret);
            struct foedus_deny_stats_v1 *fs = bpf_map_lookup_elem(&foedus_deny_stats, &z);
            printf("open ret=%d foedus_count=%llu foedus_reason=%u\n", r, (unsigned long long)fs->count, fs->last_reason);
            fflush(stdout); continue; }
        if (!strncmp(line, "run", 3)) {
            struct linux_binprm bp = { &fl }; __u32 z = 0;
            ts_have = 0;
            int r = arda_sovereign_ignition(&bp, 0);
            struct arda_last_deny_event *ev = bpf_map_lookup_elem(&arda_last_deny_event_map, &z);
            struct foedus_deny_stats_v1 *fs = bpf_map_lookup_elem(&foedus_deny_stats, &z);
            __u64 *dc = bpf_map_lookup_elem(&arda_deny_count, &z);
            printf("ret=%d foedus_count=%llu foedus_reason=%u arda_deny_count=%llu arda_reason=%u task_identity=%d\n", r,
                   (unsigned long long)fs->count, fs->last_reason, (unsigned long long)*dc, ev->deny_reason, ts_have);
            fflush(stdout); continue; }
        if (line[0] == '#' || line[0] == '\n') continue;
        fprintf(stderr, "bad line: %s", line); return 4;
    }
    return 0;
}
