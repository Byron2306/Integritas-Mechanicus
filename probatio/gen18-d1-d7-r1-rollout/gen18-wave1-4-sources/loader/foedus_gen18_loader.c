/*
 * FOEDUS gen18 Wave 1 loader for arda_physical_lsm.foedus-gen18.o (4-hook topology:
 *   - lsm/bprm_check_security "arda_sovereign_ignition"
 *   - lsm/file_open           "foedus_file_open_enforce"
 *   - lsm/inode_unlink        "foedus_inode_unlink_enforce"
 *   - lsm/inode_rename        "foedus_inode_rename_enforce"
 *
 * Derived from foedus_gen17_loader.c (kept intact for gen17 rollback). Differences:
 *   - requires exactly 4 LSM programs and 18 maps (15 gen17 maps + arda_audit_ringbuf,
 *     arda_audit_seq, arda_audit_loss_counters);
 *   - validates ABI sizes and map types for all 3 new P3 audit ringbuf maps;
 *   - pins arda_audit_ringbuf, arda_audit_seq, arda_audit_loss_counters under --pin-root;
 *   - pins the 2 new LSM links as foedus_gen18_inode_unlink_link and foedus_gen18_inode_rename_link
 *     while keeping foedus_gen15_bprm_link and foedus_gen15_file_open_link compatible.
 */
#define _GNU_SOURCE
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define ARDA_MODE_AUDIT 0U
#define ARDA_MODE_LEGACY_INODE 1U
#define ARDA_MODE_FSVERITY_STRICT 2U
#define ARDA_MODE_SCOPED_STRICT 3U
#define BPRM_PROG "arda_sovereign_ignition"
#define FILE_PROG "foedus_file_open_enforce"
#define UNLINK_PROG "foedus_inode_unlink_enforce"
#define RENAME_PROG "foedus_inode_rename_enforce"
#define MMAP_PROG "foedus_mmap_file_guard"
#define BPF_GUARD_PROG "foedus_bpf_map_guard"
#define GEN15_FILE_PROG "foedus_file_open_audit"
#define PROTECTED_MAP "foedus_protected_inode_map"
#define AUDIT_RINGBUF_MAP "arda_audit_ringbuf"
#define AUDIT_SEQ_MAP "arda_audit_seq"
#define AUDIT_LOSS_MAP "arda_audit_loss_counters"
#define QUORUM_STATE_MAP "arda_quorum_state_map"
#define BOOT_ID_MAP "arda_boot_id_map"
#define PROTECTED_MAP_IDS_MAP "arda_protected_map_ids"
#define MMAP_MODE_MAP "arda_mmap_enforce_mode"
#define GEN18_PROG_COUNT 6
#define GEN18_MAP_COUNT 22
#define KERNEL_BOOT_ID_PATH "/proc/sys/kernel/random/boot_id"
#define AUDIT_RINGBUF_BYTES (1U << 24)
#define BPRM_LINK_PIN "foedus_gen15_bprm_link"
#define FILE_LINK_PIN "foedus_gen15_file_open_link"
#define UNLINK_LINK_PIN "foedus_gen18_inode_unlink_link"
#define RENAME_LINK_PIN "foedus_gen18_inode_rename_link"
#define MMAP_LINK_PIN "foedus_gen18_mmap_file_link"
#define BPF_GUARD_LINK_PIN "foedus_gen18_bpf_guard_link"

struct arda_policy_state { uint64_t generation_hash_prefix; uint32_t redline_rule_count; uint32_t projection_flags; };
struct arda_last_deny_event { uint64_t cgroup_id; uint64_t active_generation; unsigned long inode; unsigned int dev; uint32_t enforcement_mode; uint32_t deny_reason; };
struct foedus_deny_stats_v1 { uint64_t count; uint64_t last_cgroup_id; uint64_t last_generation; uint32_t last_reason; uint32_t reserved; };
struct foedus_protected_inode_key_v1 { uint64_t inode; uint32_t dev; uint32_t pad; };
struct arda_audit_event_v1 {
    uint64_t ts_boottime_ns;
    uint64_t seq;
    uint64_t cgroup_id;
    uint64_t generation;
    uint64_t inode;
    uint32_t dev;
    uint32_t cpu;
    uint32_t pid;
    uint32_t tgid;
    uint32_t uid;
    uint32_t hook_source;
    uint32_t enforcement_mode;
    uint32_t deny_reason;
    uint32_t abi_version;
    uint32_t flags;
    char     comm[16];
};

_Static_assert(sizeof(struct arda_policy_state) == 16, "policy_state ABI");
_Static_assert(sizeof(struct arda_last_deny_event) == 40, "last_deny_event ABI");
_Static_assert(sizeof(struct foedus_deny_stats_v1) == 32, "deny stats ABI");
_Static_assert(sizeof(struct foedus_protected_inode_key_v1) == 16, "protected inode key ABI");
struct arda_quorum_state_v1 {
    uint64_t updated_boottime_ns;
    uint64_t expires_boottime_ns;
    uint64_t active_generation;
    uint64_t boot_id_lo;
    uint64_t boot_id_hi;
    uint32_t abi_version;
    uint32_t quorum_ok;
    uint32_t approvals_count;
    uint32_t max_vote_age_s;
};
_Static_assert(sizeof(struct arda_audit_event_v1) == 96, "arda_audit_event_v1 ABI");
struct arda_boot_id_v1 {
    uint64_t boot_id_lo;
    uint64_t boot_id_hi;
};
_Static_assert(sizeof(struct arda_quorum_state_v1) == 56, "arda_quorum_state_v1 ABI");
_Static_assert(sizeof(struct arda_boot_id_v1) == 16, "arda_boot_id_v1 ABI");

struct pin_spec { const char *map_name; const char *pin_basename; };
static const struct pin_spec arda_pins[] = {
    { "arda_harmony_map", "harmony_map" }, { "arda_state_map", "state_map" }, { "arda_deny_count", "deny_count" },
    { "arda_verity_identity_map", "verity_identity_map" }, { "arda_active_generation_map", "active_generation_map" },
    { "arda_measured_exec_map", "measured_exec_map" }, { "arda_policy_state_map", "policy_state_map" },
    { "arda_lockdown_map", "lockdown_map" }, { "arda_last_deny_event_map", "last_deny_event_map" },
};
static const struct pin_spec gen15_pins[] = {
    { "arda_dig_work", "concordia_dig_work" }, { "foedus_projection_map", "foedus_projection_map" },
    { "foedus_enrolment_map", "foedus_enrolment_map" }, { "foedus_task_identity_map", "foedus_task_identity_map" },
    { "foedus_deny_stats", "foedus_deny_stats" },
};
static const struct pin_spec gen17_pins[] = {
    { PROTECTED_MAP, PROTECTED_MAP },
};
static const struct pin_spec gen18_pins[] = {
    { AUDIT_RINGBUF_MAP, AUDIT_RINGBUF_MAP },
    { AUDIT_SEQ_MAP, AUDIT_SEQ_MAP },
    { AUDIT_LOSS_MAP, AUDIT_LOSS_MAP },
    { QUORUM_STATE_MAP, QUORUM_STATE_MAP },
    { BOOT_ID_MAP, BOOT_ID_MAP },
    { PROTECTED_MAP_IDS_MAP, PROTECTED_MAP_IDS_MAP },
    { MMAP_MODE_MAP, MMAP_MODE_MAP },
};
#define NPINS(a) (sizeof(a) / sizeof((a)[0]))

static volatile sig_atomic_t keep_running = 1;
static void on_stop(int sig) { (void)sig; keep_running = 0; }

static int upd(int fd, const void *k, const void *v, const char *what) {
    if (bpf_map_update_elem(fd, k, v, BPF_ANY) != 0) {
        fprintf(stderr, "FAIL: map update %s: %s\n", what, strerror(errno));
        return -1;
    }
    return 0;
}
static void raise_memlock(void) {
    struct rlimit l; memset(&l, 0, sizeof(l));
    if (getrlimit(RLIMIT_MEMLOCK, &l) == 0 && l.rlim_cur != RLIM_INFINITY) {
        l.rlim_cur = l.rlim_max;
        (void)setrlimit(RLIMIT_MEMLOCK, &l);
    }
}
static int map_fd(struct bpf_object *o, const char *name) {
    int fd = bpf_object__find_map_fd_by_name(o, name);
    if (fd < 0) fprintf(stderr, "FAIL: map %s missing from object\n", name);
    return fd;
}
static uint32_t map_id_of_fd(int fd) {
    struct bpf_map_info info; uint32_t len = sizeof(info); memset(&info, 0, sizeof(info));
    if (bpf_map_get_info_by_fd(fd, &info, &len) != 0) return 0;
    return info.id;
}
static uint32_t link_id_of(struct bpf_link *l, uint32_t *prog_id) {
    struct bpf_link_info info; uint32_t len = sizeof(info); memset(&info, 0, sizeof(info));
    if (bpf_link_get_info_by_fd(bpf_link__fd(l), &info, &len) != 0) return 0;
    if (prog_id) *prog_id = info.prog_id;
    return info.id;
}
static bool path_exists(const char *p) { struct stat st; return stat(p, &st) == 0; }

static int check_topology(struct bpf_object *o) {
    int n = 0, maps = 0; struct bpf_program *p; struct bpf_map *m;
    bpf_object__for_each_program(p, o) n++;
    if (bpf_object__find_program_by_name(o, GEN15_FILE_PROG)) {
        fprintf(stderr, "FAIL: object carries %s (gen15 object, not gen18)\n", GEN15_FILE_PROG);
        return -1;
    }
    if (n != GEN18_PROG_COUNT ||
        !bpf_object__find_program_by_name(o, BPRM_PROG) ||
        !bpf_object__find_program_by_name(o, FILE_PROG) ||
        !bpf_object__find_program_by_name(o, UNLINK_PROG) ||
        !bpf_object__find_program_by_name(o, RENAME_PROG) ||
        !bpf_object__find_program_by_name(o, MMAP_PROG) ||
        !bpf_object__find_program_by_name(o, BPF_GUARD_PROG)) {
        fprintf(stderr, "FAIL: object is not the gen18 4-hook topology (%d programs)\n", n);
        return -1;
    }
    if (bpf_object__find_map_by_name(o, "foedus_qualification_cgroup_map")) {
        fprintf(stderr, "FAIL: object carries P3.1E qualification gate\n");
        return -1;
    }
    bpf_object__for_each_map(m, o) maps++;
    if (maps != GEN18_MAP_COUNT) {
        fprintf(stderr, "FAIL: object has %d maps, expected %d\n", maps, GEN18_MAP_COUNT);
        return -1;
    }
    for (size_t i = 0; i < NPINS(arda_pins); i++)
        if (!bpf_object__find_map_by_name(o, arda_pins[i].map_name)) { fprintf(stderr, "FAIL: missing %s\n", arda_pins[i].map_name); return -1; }
    for (size_t i = 0; i < NPINS(gen15_pins); i++)
        if (!bpf_object__find_map_by_name(o, gen15_pins[i].map_name)) { fprintf(stderr, "FAIL: missing %s\n", gen15_pins[i].map_name); return -1; }
    m = bpf_object__find_map_by_name(o, PROTECTED_MAP);
    if (!m || bpf_map__type(m) != BPF_MAP_TYPE_HASH || bpf_map__key_size(m) != 16 || bpf_map__value_size(m) != 4 || bpf_map__max_entries(m) != 256) {
        fprintf(stderr, "FAIL: %s ABI mismatch\n", PROTECTED_MAP);
        return -1;
    }
    m = bpf_object__find_map_by_name(o, AUDIT_RINGBUF_MAP);
    if (!m || bpf_map__type(m) != BPF_MAP_TYPE_RINGBUF || bpf_map__max_entries(m) != AUDIT_RINGBUF_BYTES) {
        fprintf(stderr, "FAIL: %s ABI mismatch\n", AUDIT_RINGBUF_MAP);
        return -1;
    }
    m = bpf_object__find_map_by_name(o, AUDIT_SEQ_MAP);
    if (!m || bpf_map__type(m) != BPF_MAP_TYPE_PERCPU_ARRAY || bpf_map__key_size(m) != 4 || bpf_map__value_size(m) != 8 || bpf_map__max_entries(m) != 1) {
        fprintf(stderr, "FAIL: %s ABI mismatch\n", AUDIT_SEQ_MAP);
        return -1;
    }
    m = bpf_object__find_map_by_name(o, AUDIT_LOSS_MAP);
    if (!m || bpf_map__type(m) != BPF_MAP_TYPE_PERCPU_ARRAY || bpf_map__key_size(m) != 4 || bpf_map__value_size(m) != 8 || bpf_map__max_entries(m) != 1) {
        fprintf(stderr, "FAIL: %s ABI mismatch\n", AUDIT_LOSS_MAP);
        return -1;
    }
    m = bpf_object__find_map_by_name(o, QUORUM_STATE_MAP);
    if (!m || bpf_map__type(m) != BPF_MAP_TYPE_ARRAY || bpf_map__key_size(m) != 4 || bpf_map__value_size(m) != 56 || bpf_map__max_entries(m) != 1) {
        fprintf(stderr, "FAIL: %s ABI mismatch\n", QUORUM_STATE_MAP);
        return -1;
    }
    m = bpf_object__find_map_by_name(o, BOOT_ID_MAP);
    if (!m || bpf_map__type(m) != BPF_MAP_TYPE_ARRAY || bpf_map__key_size(m) != 4 || bpf_map__value_size(m) != 16 || bpf_map__max_entries(m) != 1) {
        fprintf(stderr, "FAIL: %s ABI mismatch\n", BOOT_ID_MAP);
        return -1;
    }
    m = bpf_object__find_map_by_name(o, PROTECTED_MAP_IDS_MAP);
    if (!m || bpf_map__type(m) != BPF_MAP_TYPE_HASH || bpf_map__key_size(m) != 4 || bpf_map__value_size(m) != 4 || bpf_map__max_entries(m) != 64) {
        fprintf(stderr, "FAIL: %s ABI mismatch\n", PROTECTED_MAP_IDS_MAP);
        return -1;
    }
    m = bpf_object__find_map_by_name(o, MMAP_MODE_MAP);
    if (!m || bpf_map__type(m) != BPF_MAP_TYPE_ARRAY || bpf_map__key_size(m) != 4 || bpf_map__value_size(m) != 4 || bpf_map__max_entries(m) != 1) {
        fprintf(stderr, "FAIL: %s ABI mismatch\n", MMAP_MODE_MAP);
        return -1;
    }
    return 0;
}

static int set_pins(struct bpf_object *o, const char *root, const struct pin_spec *s, size_t n) {
    char path[4096];
    for (size_t i = 0; i < n; i++) {
        struct bpf_map *m = bpf_object__find_map_by_name(o, s[i].map_name);
        if (!m) { fprintf(stderr, "FAIL: required map missing: %s\n", s[i].map_name); return -1; }
        if (snprintf(path, sizeof(path), "%s/%s", root, s[i].pin_basename) >= (int)sizeof(path)) return -1;
        if (bpf_map__set_pin_path(m, path) != 0) { fprintf(stderr, "FAIL: set pin path %s\n", path); return -1; }
        printf("ARDA_LOADER: map_pin %s -> %s\n", s[i].map_name, path);
    }
    return 0;
}

static int verify_pins(struct bpf_object *o, const char *root, const struct pin_spec *s, size_t n, const uint32_t *expect_ids) {
    char path[4096];
    for (size_t i = 0; i < n; i++) {
        snprintf(path, sizeof(path), "%s/%s", root, s[i].pin_basename);
        int pfd = bpf_obj_get(path);
        if (pfd < 0) { fprintf(stderr, "FAIL: pin %s unreadable after load: %s\n", path, strerror(errno)); return -1; }
        uint32_t pid = map_id_of_fd(pfd), oid = map_id_of_fd(bpf_object__find_map_fd_by_name(o, s[i].map_name));
        close(pfd);
        if (!pid || pid != oid || (expect_ids && expect_ids[i] && expect_ids[i] != pid)) {
            fprintf(stderr, "FAIL: %s pin id %u != object map id %u (expected %u)\n", path, pid, oid, expect_ids ? expect_ids[i] : 0);
            return -1;
        }
        printf("PIN_VERIFIED %s id=%u\n", s[i].pin_basename, pid);
    }
    return 0;
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

/*
 * Parse hyphenated RFC 4122 UUID (e.g. /proc/sys/kernel/random/boot_id) into
 * (boot_id_lo, boot_id_hi) matching Python struct.unpack("<QQ", uuid.UUID(s).bytes)
 * and libarda_gen18_abi.so byte-for-byte.
 */
static int parse_uuid_to_u64_pair(const char *s, uint64_t *lo, uint64_t *hi) {
    uint8_t raw[16];
    size_t bi = 0;
    if (!s || !lo || !hi) return -1;
    for (size_t i = 0; s[i] != '\0'; ) {
        if (s[i] == '-' || s[i] == '\n' || s[i] == '\r' || s[i] == ' ' || s[i] == '\t') {
            i++;
            continue;
        }
        if (bi >= 16) return -1;
        int h = hex_nibble(s[i]);
        int l = hex_nibble(s[i + 1]);
        if (h < 0 || l < 0) return -1;
        raw[bi++] = (uint8_t)((h << 4) | l);
        i += 2;
    }
    if (bi != 16) return -1;
    uint64_t v_lo = 0, v_hi = 0;
    for (int i = 0; i < 8; i++) {
        v_lo |= ((uint64_t)raw[i]) << (8 * i);
        v_hi |= ((uint64_t)raw[8 + i]) << (8 * i);
    }
    if (v_lo == 0 && v_hi == 0) return -1;
    *lo = v_lo;
    *hi = v_hi;
    return 0;
}

static int populate_boot_id_map(struct bpf_object *o) {
    char buf[128];
    memset(buf, 0, sizeof(buf));
    FILE *fp = fopen(KERNEL_BOOT_ID_PATH, "r");
    if (!fp) {
        fprintf(stderr, "FAIL: cannot open %s: %s\n", KERNEL_BOOT_ID_PATH, strerror(errno));
        return -1;
    }
    if (!fgets(buf, sizeof(buf), fp)) {
        fclose(fp);
        fprintf(stderr, "FAIL: cannot read %s\n", KERNEL_BOOT_ID_PATH);
        return -1;
    }
    fclose(fp);
    size_t len = strlen(buf);
    while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == '\r' || buf[len - 1] == ' '))
        buf[--len] = '\0';

    struct arda_boot_id_v1 bid, rb;
    memset(&bid, 0, sizeof(bid));
    memset(&rb, 0, sizeof(rb));
    if (parse_uuid_to_u64_pair(buf, &bid.boot_id_lo, &bid.boot_id_hi) != 0) {
        fprintf(stderr, "FAIL: invalid kernel boot_id UUID: %s\n", buf);
        return -1;
    }
    int fd = map_fd(o, BOOT_ID_MAP);
    if (fd < 0) return -1;
    uint32_t k0 = 0;
    if (upd(fd, &k0, &bid, BOOT_ID_MAP) != 0) return -1;
    if (bpf_map_lookup_elem(fd, &k0, &rb) != 0 ||
        rb.boot_id_lo != bid.boot_id_lo || rb.boot_id_hi != bid.boot_id_hi) {
        fprintf(stderr, "FAIL: %s readback verification failed\n", BOOT_ID_MAP);
        return -1;
    }
    printf("GEN18_BOOT_ID_BOUND uuid=%s lo=0x%016llx hi=0x%016llx map_id=%u\n",
           buf, (unsigned long long)bid.boot_id_lo, (unsigned long long)bid.boot_id_hi, map_id_of_fd(fd));
    return 0;
}

static int verify_quorum_map_ownership(struct bpf_object *o, const char *pin_root) {
    int ofd = map_fd(o, QUORUM_STATE_MAP);
    if (ofd < 0) return -1;
    uint32_t oid = map_id_of_fd(ofd);
    if (!oid) {
        fprintf(stderr, "FAIL: %s object map id is 0\n", QUORUM_STATE_MAP);
        return -1;
    }
    if (!pin_root) {
        printf("GEN18_QUORUM_MAP_OWNED pin=none obj_map_id=%u pin_map_id=0\n", oid);
        return 0;
    }
    char path[4096];
    snprintf(path, sizeof(path), "%s/%s", pin_root, QUORUM_STATE_MAP);
    int pfd = bpf_obj_get(path);
    if (pfd < 0) {
        fprintf(stderr, "FAIL: cannot open quorum map pin %s: %s\n", path, strerror(errno));
        return -1;
    }
    uint32_t pid = map_id_of_fd(pfd);
    close(pfd);
    if (!pid || pid != oid) {
        fprintf(stderr, "FAIL: quorum map ownership mismatch: obj_map_id=%u != pin_map_id=%u (%s)\n", oid, pid, path);
        return -1;
    }
    printf("GEN18_QUORUM_MAP_OWNED pin=%s obj_map_id=%u pin_map_id=%u\n", path, oid, pid);
    return 0;
}

static int parse_mode(const char *name, uint32_t *mode) {
    if (!strcmp(name, "audit")) *mode = ARDA_MODE_AUDIT;
    else if (!strcmp(name, "legacy_inode")) *mode = ARDA_MODE_LEGACY_INODE;
    else if (!strcmp(name, "fsverity_strict")) *mode = ARDA_MODE_FSVERITY_STRICT;
    else if (!strcmp(name, "scoped_strict")) *mode = ARDA_MODE_SCOPED_STRICT;
    else { fprintf(stderr, "ARDA_LOADER: unsupported enforcement mode %s\n", name); return -1; }
    return 0;
}

static int attach_all(
    struct bpf_object *o,
    struct bpf_link **bprm,
    struct bpf_link **file,
    struct bpf_link **unlink_l,
    struct bpf_link **rename_l
) {
    *bprm = bpf_program__attach_lsm(bpf_object__find_program_by_name(o, BPRM_PROG));
    if (!*bprm || libbpf_get_error(*bprm)) { *bprm = NULL; fprintf(stderr, "FAIL: attach %s\n", BPRM_PROG); return -1; }
    *file = bpf_program__attach_lsm(bpf_object__find_program_by_name(o, FILE_PROG));
    if (!*file || libbpf_get_error(*file)) {
        *file = NULL; fprintf(stderr, "FAIL: attach %s\n", FILE_PROG);
        bpf_link__destroy(*bprm); *bprm = NULL; return -1;
    }
    *unlink_l = bpf_program__attach_lsm(bpf_object__find_program_by_name(o, UNLINK_PROG));
    if (!*unlink_l || libbpf_get_error(*unlink_l)) {
        *unlink_l = NULL; fprintf(stderr, "FAIL: attach %s\n", UNLINK_PROG);
        bpf_link__destroy(*file); *file = NULL;
        bpf_link__destroy(*bprm); *bprm = NULL; return -1;
    }
    *rename_l = bpf_program__attach_lsm(bpf_object__find_program_by_name(o, RENAME_PROG));
    if (!*rename_l || libbpf_get_error(*rename_l)) {
        *rename_l = NULL; fprintf(stderr, "FAIL: attach %s\n", RENAME_PROG);
        bpf_link__destroy(*unlink_l); *unlink_l = NULL;
        bpf_link__destroy(*file); *file = NULL;
        bpf_link__destroy(*bprm); *bprm = NULL; return -1;
    }
    return 0;
}

static int init_runtime_maps(struct bpf_object *o, uint32_t mode) {
    uint32_t idx = 0, lockdown = 0; uint64_t zero64 = 0;
    struct arda_policy_state ps; struct arda_last_deny_event ev; struct foedus_deny_stats_v1 fs;
    memset(&ps, 0, sizeof(ps)); memset(&ev, 0, sizeof(ev)); memset(&fs, 0, sizeof(fs));
    int st = map_fd(o, "arda_state_map"), dc = map_fd(o, "arda_deny_count"), pl = map_fd(o, "arda_policy_state_map");
    int lk = map_fd(o, "arda_lockdown_map"), ld = map_fd(o, "arda_last_deny_event_map"), fd = map_fd(o, "foedus_deny_stats");
    if (st < 0 || dc < 0 || pl < 0 || lk < 0 || ld < 0 || fd < 0) return -1;
    if (upd(st, &idx, &mode, "state") || upd(dc, &idx, &zero64, "deny_count") || upd(pl, &idx, &ps, "policy_state") ||
        upd(lk, &idx, &lockdown, "lockdown") || upd(ld, &idx, &ev, "last_deny_event") || upd(fd, &idx, &fs, "foedus_deny_stats")) return -1;
    printf("ARDA_LOADER: enforcement_mode %u\nARDA_LOADER: gen18 runtime maps initialized\n", mode);
    return 0;
}

static int wait_gate(const char *path) {
    if (!path) return 0;
    printf("ARDA_LOADER: waiting for attachment gate %s\n", path); fflush(stdout);
    while (keep_running) {
        if (access(path, F_OK) == 0) { printf("ARDA_LOADER: attachment gate satisfied %s\n", path); fflush(stdout); return 0; }
        if (errno != ENOENT) { fprintf(stderr, "ARDA_LOADER: attachment gate check failed: %s\n", strerror(errno)); return -1; }
        usleep(100000);
    }
    return -1;
}

static int boot_mode(int argc, char **argv) {
    const char *obj_path = argv[1], *pin_root = NULL, *mode_name = "audit", *gate = NULL;
    unsigned timeout_s = 0; uint32_t mode;
    if (argc < 2 || ((argc - 2) % 2) != 0) {
        fprintf(stderr, "usage: %s <obj> [--timeout-seconds N] [--pin-root DIR] [--enforcement-mode M] [--defer-attach-until PATH]\n", argv[0]);
        return 1;
    }
    for (int i = 2; i + 1 < argc; i += 2) {
        if (!strcmp(argv[i], "--timeout-seconds")) timeout_s = (unsigned)strtoul(argv[i + 1], NULL, 10);
        else if (!strcmp(argv[i], "--pin-root")) pin_root = argv[i + 1];
        else if (!strcmp(argv[i], "--enforcement-mode")) mode_name = argv[i + 1];
        else if (!strcmp(argv[i], "--defer-attach-until")) gate = argv[i + 1];
        else { fprintf(stderr, "ARDA_LOADER: unknown option %s\n", argv[i]); return 1; }
    }
    if (parse_mode(mode_name, &mode)) return 1;
    if (pin_root) {
        char p[4096];
        for (size_t i = 0; i < NPINS(arda_pins); i++) {
            snprintf(p, sizeof(p), "%s/%s", pin_root, arda_pins[i].pin_basename);
            if (path_exists(p)) { fprintf(stderr, "ARDA_LOADER: refusing boot-mode over existing pin %s\n", p); return 1; }
        }
        for (size_t i = 0; i < NPINS(gen18_pins); i++) {
            snprintf(p, sizeof(p), "%s/%s", pin_root, gen18_pins[i].pin_basename);
            if (path_exists(p)) { fprintf(stderr, "ARDA_LOADER: refusing boot-mode over existing pin %s\n", p); return 1; }
        }
        if (mkdir(pin_root, 0755) != 0 && errno != EEXIST) { fprintf(stderr, "ARDA_LOADER: mkdir(%s): %s\n", pin_root, strerror(errno)); return 1; }
    }
    raise_memlock(); signal(SIGINT, on_stop); signal(SIGTERM, on_stop);
    struct bpf_object *o = bpf_object__open_file(obj_path, NULL);
    struct bpf_link *bl = NULL, *fl = NULL, *ul = NULL, *rl = NULL; int rc = 1;
    if (!o || libbpf_get_error(o)) { fprintf(stderr, "ARDA_LOADER: open failed for %s\n", obj_path); return 1; }
    if (check_topology(o)) goto out;
    if (pin_root && (
        set_pins(o, pin_root, arda_pins, NPINS(arda_pins)) ||
        set_pins(o, pin_root, gen15_pins, NPINS(gen15_pins)) ||
        set_pins(o, pin_root, gen17_pins, NPINS(gen17_pins)) ||
        set_pins(o, pin_root, gen18_pins, NPINS(gen18_pins)))) goto out;
    if (bpf_object__load(o) != 0) { fprintf(stderr, "ARDA_LOADER: load failed for %s\n", obj_path); goto out; }
    if (pin_root && (
        verify_pins(o, pin_root, arda_pins, NPINS(arda_pins), NULL) ||
        verify_pins(o, pin_root, gen15_pins, NPINS(gen15_pins), NULL) ||
        verify_pins(o, pin_root, gen17_pins, NPINS(gen17_pins), NULL) ||
        verify_pins(o, pin_root, gen18_pins, NPINS(gen18_pins), NULL))) goto out;
    if (populate_boot_id_map(o)) goto out;
    if (verify_quorum_map_ownership(o, pin_root)) goto out;
    if (init_runtime_maps(o, mode)) goto out;
    if (wait_gate(gate)) goto out;
    if (attach_all(o, &bl, &fl, &ul, &rl)) goto out;
    printf("ARDA_LOADER: attached %s (4 LSM hooks)\n", obj_path);
    fflush(stdout);
    time_t t0 = time(NULL);
    while (keep_running) { sleep(1); if (timeout_s && time(NULL) - t0 >= (time_t)timeout_s) keep_running = 0; }
    rc = 0;
out:
    if (rl) bpf_link__destroy(rl);
    if (ul) bpf_link__destroy(ul);
    if (fl) bpf_link__destroy(fl);
    if (bl) bpf_link__destroy(bl);
    bpf_object__close(o);
    return rc;
}

static int cutover_mode(int argc, char **argv) {
    const char *obj_path = NULL, *pin_root = NULL, *expect = "scoped_strict";
    uint32_t expect_mode, idx = 0;
    if (argc < 1) goto usage;
    obj_path = argv[0];
    for (int i = 1; i + 1 < argc; i += 2) {
        if (!strcmp(argv[i], "--pin-root")) pin_root = argv[i + 1];
        else if (!strcmp(argv[i], "--expect-mode")) expect = argv[i + 1];
        else goto usage;
    }
    if (!pin_root || (argc - 1) % 2) goto usage;
    if (parse_mode(expect, &expect_mode)) return 1;
    uint32_t pre_ids[NPINS(arda_pins)]; memset(pre_ids, 0, sizeof(pre_ids));
    char p[4096];
    for (size_t i = 0; i < NPINS(arda_pins); i++) {
        snprintf(p, sizeof(p), "%s/%s", pin_root, arda_pins[i].pin_basename);
        int fd = bpf_obj_get(p);
        if (fd < 0) { fprintf(stderr, "FAIL: required live ARDA pin %s: %s\n", p, strerror(errno)); return 1; }
        pre_ids[i] = map_id_of_fd(fd);
        if (!strcmp(arda_pins[i].pin_basename, "state_map")) {
            uint32_t m = 0xffffffffU;
            if (bpf_map_lookup_elem(fd, &idx, &m) != 0 || m != expect_mode) {
                fprintf(stderr, "FAIL: live state_map=%u, expected %u\n", m, expect_mode);
                close(fd); return 1;
            }
        }
        close(fd);
    }
    static const char *const link_pins[] = { BPRM_LINK_PIN, FILE_LINK_PIN, UNLINK_LINK_PIN, RENAME_LINK_PIN };
    for (size_t i = 0; i < NPINS(link_pins); i++) {
        snprintf(p, sizeof(p), "%s/%s", pin_root, link_pins[i]);
        if (path_exists(p)) { fprintf(stderr, "FAIL: %s already exists\n", p); return 1; }
    }
    raise_memlock();
    struct bpf_object *o = bpf_object__open_file(obj_path, NULL);
    struct bpf_link *bl = NULL, *fl = NULL, *ul = NULL, *rl = NULL;
    int rc = 1; bool bp = false, fp = false, up = false, rp = false;
    char bpath[4096], fpath[4096], upath[4096], rpath[4096];
    snprintf(bpath, sizeof(bpath), "%s/%s", pin_root, BPRM_LINK_PIN);
    snprintf(fpath, sizeof(fpath), "%s/%s", pin_root, FILE_LINK_PIN);
    snprintf(upath, sizeof(upath), "%s/%s", pin_root, UNLINK_LINK_PIN);
    snprintf(rpath, sizeof(rpath), "%s/%s", pin_root, RENAME_LINK_PIN);
    if (!o || libbpf_get_error(o)) { fprintf(stderr, "FAIL: open %s\n", obj_path); return 1; }
    if (check_topology(o)) goto out;
    if (set_pins(o, pin_root, arda_pins, NPINS(arda_pins)) ||
        set_pins(o, pin_root, gen15_pins, NPINS(gen15_pins)) ||
        set_pins(o, pin_root, gen17_pins, NPINS(gen17_pins)) ||
        set_pins(o, pin_root, gen18_pins, NPINS(gen18_pins))) goto out;
    if (bpf_object__load(o) != 0) { fprintf(stderr, "FAIL: load %s\n", obj_path); goto out; }
    printf("GEN18_OBJECT_LOAD=PASS\n");
    if (verify_pins(o, pin_root, arda_pins, NPINS(arda_pins), pre_ids) ||
        verify_pins(o, pin_root, gen15_pins, NPINS(gen15_pins), NULL) ||
        verify_pins(o, pin_root, gen17_pins, NPINS(gen17_pins), NULL) ||
        verify_pins(o, pin_root, gen18_pins, NPINS(gen18_pins), NULL)) goto out;
    if (populate_boot_id_map(o)) goto out;
    if (verify_quorum_map_ownership(o, pin_root)) goto out;
    if (attach_all(o, &bl, &fl, &ul, &rl)) goto out;
    uint32_t bprog = 0, fprog = 0, uprog = 0, rprog = 0;
    uint32_t bid = link_id_of(bl, &bprog), fid = link_id_of(fl, &fprog), uid = link_id_of(ul, &uprog), rid = link_id_of(rl, &rprog);
    printf("GEN18_LINKS_ATTACHED bprm=%u(%u) file_open=%u(%u) inode_unlink=%u(%u) inode_rename=%u(%u)\n",
           bid, bprog, fid, fprog, uid, uprog, rid, rprog);
    if (bpf_link__pin(bl, bpath) != 0) goto out;
    bp = true;
    if (bpf_link__pin(fl, fpath) != 0) goto out;
    fp = true;
    if (bpf_link__pin(ul, upath) != 0) goto out;
    up = true;
    if (bpf_link__pin(rl, rpath) != 0) goto out;
    rp = true;
    printf("FOEDUS_GEN18_CUTOVER=STACKED\n");
    rc = 0;
out:
    if (rc != 0) {
        if (rp) (void)bpf_link__unpin(rl);
        if (up) (void)bpf_link__unpin(ul);
        if (fp) (void)bpf_link__unpin(fl);
        if (bp) (void)bpf_link__unpin(bl);
        if (rl) bpf_link__destroy(rl);
        if (ul) bpf_link__destroy(ul);
        if (fl) bpf_link__destroy(fl);
        if (bl) bpf_link__destroy(bl);
        bpf_object__close(o);
        fprintf(stderr, "FOEDUS_GEN18_CUTOVER=FAILED\n");
        return rc;
    }
    bpf_link__disconnect(bl); bpf_link__disconnect(fl); bpf_link__disconnect(ul); bpf_link__disconnect(rl);
    bpf_link__destroy(rl); bpf_link__destroy(ul); bpf_link__destroy(fl); bpf_link__destroy(bl);
    bpf_object__close(o);
    return 0;
usage:
    fprintf(stderr, "usage: foedus_gen18_loader cutover <obj> --pin-root /sys/fs/bpf/arda [--expect-mode scoped_strict]\n");
    return 2;
}

static int check_offline_mode(int argc, char **argv) {
    if (argc < 1) {
        fprintf(stderr, "usage: foedus_gen18_loader check-offline <obj>\n");
        return 2;
    }
    struct bpf_object *o = bpf_object__open_file(argv[0], NULL);
    if (!o || libbpf_get_error(o)) {
        fprintf(stderr, "FAIL: open %s\n", argv[0]);
        return 1;
    }
    int rc = check_topology(o);
    bpf_object__close(o);
    if (rc == 0) printf("GEN18_TOPOLOGY_CHECK=PASS programs=%d maps=%d\n", GEN18_PROG_COUNT, GEN18_MAP_COUNT);
    return rc == 0 ? 0 : 1;
}

static int parse_boot_id_mode(int argc, char **argv) {
    if (argc < 1) {
        fprintf(stderr, "usage: foedus_gen18_loader parse-boot-id <uuid>\n");
        return 2;
    }
    uint64_t lo = 0, hi = 0;
    if (parse_uuid_to_u64_pair(argv[0], &lo, &hi) != 0) {
        fprintf(stderr, "FAIL: invalid uuid %s\n", argv[0]);
        return 1;
    }
    printf("boot_id_lo=%llu boot_id_hi=%llu hex_lo=0x%016llx hex_hi=0x%016llx\n",
           (unsigned long long)lo, (unsigned long long)hi,
           (unsigned long long)lo, (unsigned long long)hi);
    return 0;
}

int main(int argc, char **argv) {
    if (argc >= 2 && !strcmp(argv[1], "check-offline")) return check_offline_mode(argc - 2, argv + 2);
    if (argc >= 2 && !strcmp(argv[1], "parse-boot-id")) return parse_boot_id_mode(argc - 2, argv + 2);
    if (argc >= 2 && !strcmp(argv[1], "cutover")) return cutover_mode(argc - 2, argv + 2);
    return boot_mode(argc, argv);
}
