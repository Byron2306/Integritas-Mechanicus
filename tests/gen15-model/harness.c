/*
 * Gen15 decision model. Compiles the REAL BPF C source of a variant on the host with mocked
 * maps/helpers (shim/), enumerates a case space and prints one result line per case.
 *   VARIANT 14 = live gen14 source (campaign-d 61613c07), 15 = gen15 production, 1 = P3.1E3 qualification.
 * Pure userspace: no BPF syscalls, no kernel interaction.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include SRC_FILE

#define MAXROWS 16
struct mmap { void *addr; int type; size_t ks, vs; int n; unsigned char k[MAXROWS][96]; unsigned char v[MAXROWS][256]; };
static struct mmap maps[24]; static int nmaps;
#define REG(m) reg(&(m), (int)(sizeof(*(m).type) / sizeof(int)), sizeof(*(m).key), sizeof(*(m).value))
static void reg(void *a, int type, size_t ks, size_t vs) { maps[nmaps].addr = a; maps[nmaps].type = type; maps[nmaps].ks = ks; maps[nmaps].vs = vs; nmaps++; }
static struct mmap *find(void *a) { for (int i = 0; i < nmaps; i++) if (maps[i].addr == a) return &maps[i]; fprintf(stderr, "unregistered map\n"); exit(3); }
static void reset_maps(void) { for (int i = 0; i < nmaps; i++) { maps[i].n = 0; memset(maps[i].k, 0, sizeof(maps[i].k)); memset(maps[i].v, 0, sizeof(maps[i].v)); if (maps[i].type == BPF_MAP_TYPE_ARRAY || maps[i].type == BPF_MAP_TYPE_PERCPU_ARRAY) maps[i].n = 1; } }
void *bpf_map_lookup_elem(void *map, const void *key) {
    struct mmap *m = find(map);
    if (m->type == BPF_MAP_TYPE_ARRAY || m->type == BPF_MAP_TYPE_PERCPU_ARRAY) return *(const __u32 *)key == 0 ? m->v[0] : NULL;
    for (int i = 0; i < m->n; i++) if (!memcmp(m->k[i], key, m->ks)) return m->v[i];
    return NULL;
}
long bpf_map_update_elem(void *map, const void *key, const void *value, __u64 flags) {
    (void)flags; struct mmap *m = find(map);
    if (m->type == BPF_MAP_TYPE_ARRAY || m->type == BPF_MAP_TYPE_PERCPU_ARRAY) { if (*(const __u32 *)key) return -7; memcpy(m->v[0], value, m->vs); return 0; }
    for (int i = 0; i < m->n; i++) if (!memcmp(m->k[i], key, m->ks)) { memcpy(m->v[i], value, m->vs); return 0; }
    if (m->n >= MAXROWS) return -7;
    memcpy(m->k[m->n], key, m->ks); memcpy(m->v[m->n], value, m->vs); m->n++; return 0;
}
static void del(void *map, const void *key) { struct mmap *m = find(map); for (int i = 0; i < m->n; i++) if (!memcmp(m->k[i], key, m->ks)) { m->n--; memmove(m->k[i], m->k[m->n], 96); memmove(m->v[i], m->v[m->n], 256); return; } }

static __u64 g_cg; static struct task_struct g_task;
static int ts_have; static unsigned char ts_buf[256];
__u64 bpf_get_current_cgroup_id(void) { return g_cg; }
__u64 bpf_ktime_get_boot_ns(void) { return 1000; }
struct task_struct *bpf_get_current_task_btf(void) { return &g_task; }
void *bpf_task_storage_get(void *map, struct task_struct *t, void *init, __u64 flags) {
    (void)map; (void)t; if (ts_have) return ts_buf;
    if (!(flags & BPF_LOCAL_STORAGE_GET_F_CREATE)) return NULL;
    memset(ts_buf, 0, sizeof(ts_buf)); if (init) memcpy(ts_buf, init, 192); ts_have = 1; return ts_buf;
}
long bpf_task_storage_delete(void *map, struct task_struct *t) { (void)map; (void)t; if (!ts_have) return -2; ts_have = 0; return 0; }
long bpf_dynptr_from_mem(void *data, __u32 size, __u64 flags, struct bpf_dynptr *p) { (void)flags; p->data = data; p->size = size; return 0; }
static int g_fv; /* 0 fail, 1 alg1/32, 2 alg2/64, 3 alg7/32 */
static void file_digest(__u16 *alg, __u16 *size, unsigned char d[64]) {
    static const __u16 A[4] = {1, 1, 2, 7}, S[4] = {32, 32, 64, 32};
    *alg = A[g_fv]; *size = S[g_fv]; memset(d, 0, 64); for (int i = 0; i < *size; i++) d[i] = (unsigned char)(0xA0 + i);
}
int bpf_get_fsverity_digest(struct file *f, struct bpf_dynptr *p) {
    (void)f; if (g_fv == 0) return -61;
    __u16 alg, size; unsigned char d[64]; file_digest(&alg, &size, d);
    if (p->size < 4u + size) return -28;
    memcpy(p->data, &alg, 2); memcpy((char *)p->data + 2, &size, 2); memcpy((char *)p->data + 4, d, size); return 0;
}

#define C 3303ULL
#define INO 4242UL
#define DEV 0x10300005U
struct mkey { __u64 cg, gen; unsigned long ino; unsigned int dev; unsigned int pad; };
struct vkey { __u64 cg, gen; __u16 alg, size; unsigned char d[64]; unsigned int pad; };
struct hkey { unsigned long ino; unsigned int dev; unsigned int pad; };
_Static_assert(sizeof(struct mkey) == 32 && sizeof(struct vkey) == 88 && sizeof(struct hkey) == 16, "model key ABI");

static void put_u32(void *map, __u32 idx, __u32 v) { bpf_map_update_elem(map, &idx, &v, 0); }

int main(int argc, char **argv) {
    int foedus_mode = argc > 1 && !strcmp(argv[1], "foedus");
    REG(arda_harmony_map); REG(arda_state_map); REG(arda_deny_count); REG(arda_verity_identity_map);
    REG(arda_active_generation_map); REG(arda_measured_exec_map); REG(arda_policy_state_map);
    REG(arda_lockdown_map); REG(arda_last_deny_event_map);
#if VARIANT != 14
    REG(arda_dig_work); REG(foedus_projection_map);
#endif
#if VARIANT == 15
    REG(foedus_enrolment_map); REG(foedus_deny_stats);
#endif
#if VARIANT == 1
    REG(foedus_qualification_cgroup_map);
#endif
    static const __u32 STATES_E[] = {0, 1, 2, 3, 5}, STATES_F[] = {0, 1, 2, 3};
    static const __u32 LOCK_E[] = {0, 1, 2}, LOCK_F[] = {0, 1};
    static const __u32 PF_E[] = {0, 1, 2, 3}, PF_F[] = {0, 2};
    static const int RET_E[] = {0, -13}, RET_F[] = {0};
    static const int FN_E[] = {0, 1}, FN_F[] = {0};
    static const int HM_E[] = {0, 1, 2}, HM_F[] = {0, 2};
    const __u32 *ST = foedus_mode ? STATES_F : STATES_E; int nST = foedus_mode ? 4 : 5;
    const __u32 *LK = foedus_mode ? LOCK_F : LOCK_E; int nLK = foedus_mode ? 2 : 3;
    const __u32 *PF = foedus_mode ? PF_F : PF_E; int nPF = foedus_mode ? 2 : 4;
    const int *RT = foedus_mode ? RET_F : RET_E; int nRT = foedus_mode ? 1 : 2;
    const int *FN = foedus_mode ? FN_F : FN_E; int nFN = foedus_mode ? 1 : 2;
    const int *HM = foedus_mode ? HM_F : HM_E; int nHM = foedus_mode ? 2 : 3;
    int nEN = foedus_mode ? 3 : 1;   /* enrol: equiv {none}; foedus {valid, bad_abi, bad_flags} */
    int nPR = foedus_mode ? 12 : 3;
    unsigned long long id = 0;
    struct super_block sb = { DEV }; struct inode ino = { INO, &sb }; struct file fl = { &ino };
    for (int rt = 0; rt < nRT; rt++) for (int fn = 0; fn < nFN; fn++) for (int st = 0; st < nST; st++)
    for (int lk = 0; lk < nLK; lk++) for (int pf = 0; pf < nPF; pf++) for (int ag = 0; ag < 4; ag++)
    for (int me = 0; me < 5; me++) for (int ve = 0; ve < 5; ve++) for (int fv = 0; fv < 4; fv++)
    for (int hm = 0; hm < nHM; hm++) for (int en = 0; en < nEN; en++) for (int pr = 0; pr < nPR; pr++, id++) {
        reset_maps(); ts_have = 0; g_cg = C; g_fv = fv;
        put_u32(&arda_state_map, 0, ST[st]); put_u32(&arda_lockdown_map, 0, LK[lk]);
        struct arda_policy_state ps; memset(&ps, 0, sizeof(ps)); ps.projection_flags = PF[pf];
        __u32 z = 0; bpf_map_update_elem(&arda_policy_state_map, &z, &ps, 0);
        static const long long AG[4] = {-1, 0, 14, 15};
        __u64 cg = C, active = (__u64)(AG[ag] < 0 ? 14 : AG[ag]);
        if (AG[ag] >= 0) { __u64 g = (__u64)AG[ag]; bpf_map_update_elem(&arda_active_generation_map, &cg, &g, 0); }
        if (me) { struct mkey k; memset(&k, 0, sizeof(k)); k.cg = C; k.gen = me == 2 ? 15 : 14; k.ino = INO; k.dev = DEV;
                  __u32 v = me == 3 ? 0 : me == 4 ? 7 : 1; bpf_map_update_elem(&arda_measured_exec_map, &k, &v, 0); }
        if (ve) { struct vkey k; memset(&k, 0, sizeof(k)); int sv = g_fv; if (!g_fv) g_fv = 1; file_digest(&k.alg, &k.size, k.d); g_fv = sv;
                  k.cg = C; k.gen = ve == 2 ? 15 : 14; if (ve == 4) k.d[0] ^= 0xff; __u32 v = ve == 3 ? 0 : 1;
                  bpf_map_update_elem(&arda_verity_identity_map, &k, &v, 0); }
        if (hm) { struct hkey k; memset(&k, 0, sizeof(k)); k.ino = INO; k.dev = DEV; __u32 v = hm == 2 ? 1 : 0; bpf_map_update_elem(&arda_harmony_map, &k, &v, 0); }
        (void)active; (void)del;
#if VARIANT != 14
        if (pr) {
            struct foedus_projection_key_v1 pk; memset(&pk, 0, sizeof(pk));
            struct foedus_projection_value_v1 pv; memset(&pv, 0, sizeof(pv));
            pk.cgroup_id = C; pk.principal_id = FOEDUS_PRINCIPAL_SOPHIA;
            pk.generation = foedus_mode ? active : (pr == 2 ? 15 : 14);
            pv.abi_version = FOEDUS_ABI_VERSION; pv.flags = FOEDUS_REQUIRED_FLAGS; pv.allow_mask = 0x07ULL | FOEDUS_EFFECT_EXEC_TOOL;
            pv.absolute_deny_mask = FOEDUS_ABSOLUTE_DENY_MASK; pv.expires_boottime_ns = 2000;
            if (foedus_mode) switch (pr) {
                case 2: pv.allow_mask = 0x07ULL; break;
                case 3: pv.deny_mask = FOEDUS_EFFECT_EXEC_TOOL; break;
                case 4: pv.expires_boottime_ns = 500; break;
                case 5: pv.expires_boottime_ns = 1000; break;
                case 6: pv.abi_version = 2; break;
                case 7: pv.flags = 3; break;
                case 8: pv.absolute_deny_mask = 0; break;
                case 9: pv.allow_mask |= (1ULL << 11); break;
                case 10: pk.generation = active + 1; break;
                case 11: pk.principal_id = 2; break;
            }
            bpf_map_update_elem(&foedus_projection_map, &pk, &pv, 0);
        }
#endif
        int enrolled_valid = foedus_mode && en == 0;
#if VARIANT == 15
        if (foedus_mode) { struct foedus_enrolment_v1 e; memset(&e, 0, sizeof(e)); e.abi_version = en == 1 ? 2 : FOEDUS_ABI_VERSION;
                           e.flags = en == 2 ? 3 : FOEDUS_ENROL_ENFORCE_EXEC_TOOL; bpf_map_update_elem(&foedus_enrolment_map, &cg, &e, 0); }
#endif
#if VARIANT == 1
        if (enrolled_valid) bpf_map_update_elem(&foedus_qualification_cgroup_map, &z, &cg, 0);
#endif
        (void)enrolled_valid;
        struct linux_binprm b = { fn ? NULL : &fl };
        int r = arda_sovereign_ignition(&b, RT[rt]);
        __u64 *dc = bpf_map_lookup_elem(&arda_deny_count, &z);
        struct arda_last_deny_event *ev = bpf_map_lookup_elem(&arda_last_deny_event_map, &z);
        unsigned long long fcount = 0; unsigned freason = 0;
#if VARIANT == 15
        struct foedus_deny_stats_v1 *fs = bpf_map_lookup_elem(&foedus_deny_stats, &z); fcount = fs->count; freason = fs->last_reason;
#endif
        printf("%llu st=%u lk=%u pf=%u ag=%d me=%d ve=%d fv=%d hm=%d rt=%d fn=%d en=%d pr=%d | ret=%d dc=%llu ev=%llu,%llu,%lu,%x,%u,%u ts=%d | f=%llu,%u\n",
               id, ST[st], LK[lk], PF[pf], ag, me, ve, fv, hm, RT[rt], fn, en, pr, r, (unsigned long long)*dc,
               (unsigned long long)ev->cgroup_id, (unsigned long long)ev->active_generation, ev->inode, ev->dev,
               ev->enforcement_mode, ev->deny_reason, ts_have, fcount, freason);
    }
    return 0;
}
