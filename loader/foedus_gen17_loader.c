/*
 * FOEDUS gen17 loader for arda_physical_lsm.foedus-gen17.o (2-hook topology:
 * lsm/bprm_check_security "arda_sovereign_ignition" + lsm/file_open "foedus_file_open_enforce").
 *
 * Derived from foedus_gen15_loader.c (kept byte-for-byte as the gen15/gen16 boot loader). Differences:
 *   - accepts the gen17 file_open program name "foedus_file_open_enforce"; refuses the gen15 object
 *     (foedus_file_open_audit) so a mismatched object/loader pair fails closed;
 *   - requires exactly 15 maps: the 14 gen15 maps plus foedus_protected_inode_map
 *     (HASH, key 16 B {inode, kernel dev, pad}, value u32, max 256), pinned as foedus_protected_inode_map;
 *   - boot mode also refuses to start over an existing foedus_protected_inode_map pin.
 * Link pin basenames stay foedus_gen15_bprm_link / foedus_gen15_file_open_link so existing boot-state and
 * rollback tooling that looks for those pins keeps working.
 *
 * Modes (CLI-compatible with foedus_gen15_loader)
 *   qualify <obj> ...   PRIVATE maps only. Loads and ATTACHES the LSM hooks host-wide for the test: never run
 *                       without Byron's explicit approval.
 *   cutover <obj> --pin-root /sys/fs/bpf/arda [--expect-mode scoped_strict]
 *   <obj> [--timeout-seconds N] [--pin-root DIR] [--enforcement-mode M] [--defer-attach-until PATH]
 *       Boot mode: CLI- and stdout-compatible drop-in for arda_lsm_loader as driven by coordinated_loader.py.
 *
 * Every map update is checked. Every key and value is memset to zero before its fields are filled.
 */
#define _GNU_SOURCE
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/fsverity.h>
#include <linux/magic.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define ARDA_MODE_AUDIT 0U
#define ARDA_MODE_LEGACY_INODE 1U
#define ARDA_MODE_FSVERITY_STRICT 2U
#define ARDA_MODE_SCOPED_STRICT 3U
#define ARDA_RING0_SCOPE_GEN14 3303ULL
#define FOEDUS_ABI_VERSION 1U
#define FOEDUS_PRINCIPAL_SOPHIA 1ULL
#define FOEDUS_REQUIRED_FLAGS 7U
#define FOEDUS_ABSOLUTE_DENY_MASK 0x000000000002f800ULL
#define FOEDUS_EFFECT_EXEC_TOOL (1ULL << 6)
#define FOEDUS_ENROL_ENFORCE_EXEC_TOOL 1U
#define GEN15_DEFAULT_GENERATION 15ULL
#define BPRM_PROG "arda_sovereign_ignition"
#define FILE_PROG "foedus_file_open_enforce"
#define GEN15_FILE_PROG "foedus_file_open_audit"
#define PROTECTED_MAP "foedus_protected_inode_map"
#define GEN17_MAP_COUNT 15
#define BPRM_LINK_PIN "foedus_gen15_bprm_link"
#define FILE_LINK_PIN "foedus_gen15_file_open_link"

struct arda_policy_state { uint64_t generation_hash_prefix; uint32_t redline_rule_count; uint32_t projection_flags; };
struct arda_last_deny_event { uint64_t cgroup_id; uint64_t active_generation; unsigned long inode; unsigned int dev; uint32_t enforcement_mode; uint32_t deny_reason; };
struct arda_measured_exec_key { uint64_t cgroup_id; uint64_t generation; unsigned long inode; unsigned int dev; };
struct arda_verity_identity_key { uint64_t cgroup_id; uint64_t generation; uint16_t algorithm_id; uint16_t digest_size; uint8_t digest[64]; };
struct foedus_projection_key_v1 { uint64_t cgroup_id; uint64_t generation; uint64_t principal_id; };
struct foedus_projection_value_v1 {
    uint32_t abi_version; uint32_t flags; uint64_t allow_mask; uint64_t deny_mask; uint64_t absolute_deny_mask;
    uint64_t article_allow_bitmap; uint64_t article_deny_bitmap; uint64_t expires_boottime_ns;
    uint8_t decision_nonce_sha256[32]; uint8_t covenant_sha256[32]; uint8_t policy_sha256[32];
    uint8_t principal_exec_sha256[32]; uint8_t decision_sha256[32]; uint8_t projection_sha256[32];
};
struct foedus_enrolment_v1 { uint32_t abi_version; uint32_t flags; };
struct foedus_deny_stats_v1 { uint64_t count; uint64_t last_cgroup_id; uint64_t last_generation; uint32_t last_reason; uint32_t reserved; };
struct foedus_protected_inode_key_v1 { uint64_t inode; uint32_t dev; uint32_t pad; };
_Static_assert(sizeof(struct arda_policy_state) == 16, "policy_state ABI");
_Static_assert(sizeof(struct arda_last_deny_event) == 40, "last_deny_event ABI");
_Static_assert(sizeof(struct arda_measured_exec_key) == 32, "measured_exec key ABI (4 bytes tail padding)");
_Static_assert(sizeof(struct arda_verity_identity_key) == 88, "verity_identity key ABI (4 bytes tail padding)");
_Static_assert(sizeof(struct foedus_projection_key_v1) == 24, "projection key ABI");
_Static_assert(sizeof(struct foedus_projection_value_v1) == 248, "projection value ABI");
_Static_assert(sizeof(struct foedus_enrolment_v1) == 8, "enrolment ABI");
_Static_assert(sizeof(struct foedus_deny_stats_v1) == 32, "deny stats ABI");
_Static_assert(sizeof(struct foedus_protected_inode_key_v1) == 16, "protected inode key ABI");

struct pin_spec { const char *map_name; const char *pin_basename; };
/* Identical names to arda_lsm_loader (728cb0c2) / projection_bpf.CONTRACTS. */
static const struct pin_spec arda_pins[] = {
    { "arda_harmony_map", "harmony_map" }, { "arda_state_map", "state_map" }, { "arda_deny_count", "deny_count" },
    { "arda_verity_identity_map", "verity_identity_map" }, { "arda_active_generation_map", "active_generation_map" },
    { "arda_measured_exec_map", "measured_exec_map" }, { "arda_policy_state_map", "policy_state_map" },
    { "arda_lockdown_map", "lockdown_map" }, { "arda_last_deny_event_map", "last_deny_event_map" },
};
/* New in gen15, pinned next to the ARDA pins. */
static const struct pin_spec gen15_pins[] = {
    { "arda_dig_work", "concordia_dig_work" }, { "foedus_projection_map", "foedus_projection_map" },
    { "foedus_enrolment_map", "foedus_enrolment_map" }, { "foedus_task_identity_map", "foedus_task_identity_map" },
    { "foedus_deny_stats", "foedus_deny_stats" },
};
/* New in gen17: protected ARDA control-plane inodes (file_open enforcement). */
static const struct pin_spec gen17_pins[] = {
    { PROTECTED_MAP, PROTECTED_MAP },
};
#define NPINS(a) (sizeof(a) / sizeof((a)[0]))

static volatile sig_atomic_t keep_running = 1;
static void on_stop(int sig) { (void)sig; keep_running = 0; }
static void on_watchdog(int sig) { (void)sig; _exit(124); /* fd-owned links and private maps die with the process */ }

static int upd(int fd, const void *k, const void *v, const char *what) {
    if (bpf_map_update_elem(fd, k, v, BPF_ANY) != 0) { fprintf(stderr, "FAIL: map update %s: %s\n", what, strerror(errno)); return -1; }
    return 0;
}
static int del_checked(int fd, const void *k, const char *what) {
    if (bpf_map_delete_elem(fd, k) != 0) { fprintf(stderr, "FAIL: map delete %s: %s\n", what, strerror(errno)); return -1; }
    return 0;
}
static void raise_memlock(void) {
    struct rlimit l; memset(&l, 0, sizeof(l));
    if (getrlimit(RLIMIT_MEMLOCK, &l) == 0 && l.rlim_cur != RLIM_INFINITY) { l.rlim_cur = l.rlim_max; (void)setrlimit(RLIMIT_MEMLOCK, &l); }
}
static uint64_t boottime_ns(void) { struct timespec ts; clock_gettime(CLOCK_BOOTTIME, &ts); return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec; }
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
        fprintf(stderr, "FAIL: object carries %s: this is the gen15 object, not gen17 (use foedus_gen15_loader)\n", GEN15_FILE_PROG); return -1;
    }
    if (n != 2 || !bpf_object__find_program_by_name(o, BPRM_PROG) || !bpf_object__find_program_by_name(o, FILE_PROG)) {
        fprintf(stderr, "FAIL: object is not the gen17 2-hook topology (%d programs)\n", n); return -1;
    }
    if (bpf_object__find_map_by_name(o, "foedus_qualification_cgroup_map")) {
        fprintf(stderr, "FAIL: object carries the P3.1E qualification gate: this is not a production object\n"); return -1;
    }
    bpf_object__for_each_map(m, o) maps++;
    if (maps != GEN17_MAP_COUNT) {
        fprintf(stderr, "FAIL: object has %d maps, expected %d (14 gen15 maps + %s)\n", maps, GEN17_MAP_COUNT, PROTECTED_MAP); return -1;
    }
    for (size_t i = 0; i < NPINS(arda_pins); i++)
        if (!bpf_object__find_map_by_name(o, arda_pins[i].map_name)) { fprintf(stderr, "FAIL: required map missing: %s\n", arda_pins[i].map_name); return -1; }
    for (size_t i = 0; i < NPINS(gen15_pins); i++)
        if (!bpf_object__find_map_by_name(o, gen15_pins[i].map_name)) { fprintf(stderr, "FAIL: required map missing: %s\n", gen15_pins[i].map_name); return -1; }
    m = bpf_object__find_map_by_name(o, PROTECTED_MAP);
    if (!m) { fprintf(stderr, "FAIL: required gen17 map missing: %s\n", PROTECTED_MAP); return -1; }
    if (bpf_map__type(m) != BPF_MAP_TYPE_HASH || bpf_map__key_size(m) != 16 || bpf_map__value_size(m) != 4
        || bpf_map__max_entries(m) != 256 || bpf_map__map_flags(m) != 0) {
        fprintf(stderr, "FAIL: %s ABI mismatch (type=%u key=%u val=%u max=%u flags=0x%x)\n", PROTECTED_MAP,
                (unsigned)bpf_map__type(m), bpf_map__key_size(m), bpf_map__value_size(m),
                bpf_map__max_entries(m), bpf_map__map_flags(m));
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
/* After load: every pinned map the object uses must be the very map at the pin path. */
static int verify_pins(struct bpf_object *o, const char *root, const struct pin_spec *s, size_t n, const uint32_t *expect_ids) {
    char path[4096];
    for (size_t i = 0; i < n; i++) {
        snprintf(path, sizeof(path), "%s/%s", root, s[i].pin_basename);
        int pfd = bpf_obj_get(path);
        if (pfd < 0) { fprintf(stderr, "FAIL: pin %s unreadable after load: %s\n", path, strerror(errno)); return -1; }
        uint32_t pid = map_id_of_fd(pfd), oid = map_id_of_fd(bpf_object__find_map_fd_by_name(o, s[i].map_name));
        close(pfd);
        if (!pid || pid != oid || (expect_ids && expect_ids[i] && expect_ids[i] != pid)) {
            fprintf(stderr, "FAIL: %s pin id %u != object map id %u (expected %u)\n", path, pid, oid, expect_ids ? expect_ids[i] : 0); return -1;
        }
        printf("PIN_VERIFIED %s id=%u\n", s[i].pin_basename, pid);
    }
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
static int attach_both(struct bpf_object *o, struct bpf_link **bprm, struct bpf_link **file) {
    *bprm = bpf_program__attach_lsm(bpf_object__find_program_by_name(o, BPRM_PROG));
    if (!*bprm || libbpf_get_error(*bprm)) { *bprm = NULL; fprintf(stderr, "FAIL: attach %s\n", BPRM_PROG); return -1; }
    *file = bpf_program__attach_lsm(bpf_object__find_program_by_name(o, FILE_PROG));
    if (!*file || libbpf_get_error(*file)) {
        *file = NULL; fprintf(stderr, "FAIL: attach %s; detaching %s\n", FILE_PROG, BPRM_PROG);
        bpf_link__destroy(*bprm); *bprm = NULL; return -1;
    }
    return 0;
}

/* ------------------------------------------------------------------ boot (arda_lsm_loader drop-in) */
static int init_runtime_maps(struct bpf_object *o, uint32_t mode) {
    uint32_t idx = 0, lockdown = 0; uint64_t zero64 = 0;
    struct arda_policy_state ps; struct arda_last_deny_event ev; struct foedus_deny_stats_v1 fs;
    memset(&ps, 0, sizeof(ps)); memset(&ev, 0, sizeof(ev)); memset(&fs, 0, sizeof(fs));
    int st = map_fd(o, "arda_state_map"), dc = map_fd(o, "arda_deny_count"), pl = map_fd(o, "arda_policy_state_map");
    int lk = map_fd(o, "arda_lockdown_map"), ld = map_fd(o, "arda_last_deny_event_map"), fd = map_fd(o, "foedus_deny_stats");
    if (st < 0 || dc < 0 || pl < 0 || lk < 0 || ld < 0 || fd < 0) return -1;
    if (upd(st, &idx, &mode, "state") || upd(dc, &idx, &zero64, "deny_count") || upd(pl, &idx, &ps, "policy_state") ||
        upd(lk, &idx, &lockdown, "lockdown") || upd(ld, &idx, &ev, "last_deny_event") || upd(fd, &idx, &fs, "foedus_deny_stats")) return -1;
    printf("ARDA_LOADER: enforcement_mode %u\nARDA_LOADER: deny_count initialized to 0\nARDA_LOADER: policy_state initialized to zero\n"
           "ARDA_LOADER: lockdown initialized to disabled\nARDA_LOADER: last_deny_event initialized to zero\n", mode);
    return 0;
}
static int wait_gate(const char *path) {
    if (!path) return 0;
    printf("ARDA_LOADER: waiting for attachment gate %s\n", path); fflush(stdout);
    while (keep_running) {
        if (access(path, F_OK) == 0) { printf("ARDA_LOADER: attachment gate satisfied %s\n", path); fflush(stdout); return 0; }
        if (errno != ENOENT) { fprintf(stderr, "ARDA_LOADER: attachment gate check failed for %s: %s\n", path, strerror(errno)); return -1; }
        usleep(100000);
    }
    return -1;
}
static int boot_mode(int argc, char **argv) {
    const char *obj_path = argv[1], *pin_root = NULL, *mode_name = "audit", *gate = NULL; unsigned timeout_s = 0; uint32_t mode;
    if (argc < 2 || ((argc - 2) % 2) != 0) { fprintf(stderr, "usage: %s <obj> [--timeout-seconds N] [--pin-root DIR] [--enforcement-mode M] [--defer-attach-until PATH]\n", argv[0]); return 1; }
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
            if (path_exists(p)) { fprintf(stderr, "ARDA_LOADER: refusing boot-mode initialisation over existing pin %s (use 'cutover')\n", p); return 1; }
        }
        for (size_t i = 0; i < NPINS(gen17_pins); i++) {
            snprintf(p, sizeof(p), "%s/%s", pin_root, gen17_pins[i].pin_basename);
            if (path_exists(p)) { fprintf(stderr, "ARDA_LOADER: refusing boot-mode initialisation over existing pin %s\n", p); return 1; }
        }
        if (mkdir(pin_root, 0755) != 0 && errno != EEXIST) { fprintf(stderr, "ARDA_LOADER: mkdir(%s): %s\n", pin_root, strerror(errno)); return 1; }
    }
    raise_memlock(); signal(SIGINT, on_stop); signal(SIGTERM, on_stop);
    struct bpf_object *o = bpf_object__open_file(obj_path, NULL);
    struct bpf_link *bl = NULL, *fl = NULL; int rc = 1;
    if (!o || libbpf_get_error(o)) { fprintf(stderr, "ARDA_LOADER: open failed for %s\n", obj_path); return 1; }
    if (check_topology(o)) goto out;
    if (pin_root && (set_pins(o, pin_root, arda_pins, NPINS(arda_pins)) || set_pins(o, pin_root, gen15_pins, NPINS(gen15_pins)) || set_pins(o, pin_root, gen17_pins, NPINS(gen17_pins)))) goto out;
    if (bpf_object__load(o) != 0) { fprintf(stderr, "ARDA_LOADER: load failed for %s\n", obj_path); goto out; }
    if (pin_root && (verify_pins(o, pin_root, arda_pins, NPINS(arda_pins), NULL) || verify_pins(o, pin_root, gen15_pins, NPINS(gen15_pins), NULL) || verify_pins(o, pin_root, gen17_pins, NPINS(gen17_pins), NULL))) goto out;
    if (init_runtime_maps(o, mode)) goto out;
    if (wait_gate(gate)) goto out;
    if (attach_both(o, &bl, &fl)) goto out;
    printf("ARDA_LOADER: attached %s\n", obj_path);
    if (pin_root) printf("ARDA_LOADER: pin_root %s\n", pin_root);
    fflush(stdout);
    time_t t0 = time(NULL);
    while (keep_running) { sleep(1); if (timeout_s && time(NULL) - t0 >= (time_t)timeout_s) { fprintf(stderr, "ARDA_LOADER: timeout reached, auto-detaching\n"); keep_running = 0; } }
    rc = 0;
out:
    if (fl) bpf_link__destroy(fl);
    if (bl) bpf_link__destroy(bl);
    bpf_object__close(o);
    if (rc == 0) printf("ARDA_LOADER: detached %s\n", obj_path);
    return rc;
}

/* ------------------------------------------------------------------ cutover (live stacking over gen14) */
static int cutover_mode(int argc, char **argv) {
    const char *obj_path = NULL, *pin_root = NULL, *expect = "scoped_strict"; uint32_t expect_mode, idx = 0;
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
    /* 1. All 9 ARDA pins must already exist: otherwise libbpf would silently create fresh, empty maps. */
    for (size_t i = 0; i < NPINS(arda_pins); i++) {
        snprintf(p, sizeof(p), "%s/%s", pin_root, arda_pins[i].pin_basename);
        int fd = bpf_obj_get(p);
        if (fd < 0) { fprintf(stderr, "FAIL: required live ARDA pin %s: %s\n", p, strerror(errno)); return 1; }
        pre_ids[i] = map_id_of_fd(fd);
        if (!strcmp(arda_pins[i].pin_basename, "state_map")) {
            uint32_t m = 0xffffffffU;
            if (bpf_map_lookup_elem(fd, &idx, &m) != 0 || m != expect_mode) { fprintf(stderr, "FAIL: live state_map=%u, expected %u\n", m, expect_mode); close(fd); return 1; }
            printf("LIVE_STATE_MAP=%u\n", m);
        } else if (!strcmp(arda_pins[i].pin_basename, "lockdown_map")) {
            uint32_t m = 0; if (bpf_map_lookup_elem(fd, &idx, &m) == 0) printf("LIVE_LOCKDOWN=%u (read only)\n", m);
        } else if (!strcmp(arda_pins[i].pin_basename, "policy_state_map")) {
            struct arda_policy_state ps; memset(&ps, 0, sizeof(ps));
            if (bpf_map_lookup_elem(fd, &idx, &ps) == 0) printf("LIVE_POLICY_FLAGS=0x%x (read only)\n", ps.projection_flags);
        }
        close(fd);
    }
    static const char *const link_pins[] = { BPRM_LINK_PIN, FILE_LINK_PIN };
    for (size_t i = 0; i < NPINS(link_pins); i++) {
        snprintf(p, sizeof(p), "%s/%s", pin_root, link_pins[i]);
        if (path_exists(p)) { fprintf(stderr, "FAIL: %s already exists: a FOEDUS object is already stacked\n", p); return 1; }
    }
    raise_memlock();
    struct bpf_object *o = bpf_object__open_file(obj_path, NULL);
    struct bpf_link *bl = NULL, *fl = NULL; int rc = 1; bool bpinned = false, fpinned = false;
    char bpath[4096], fpath[4096];
    snprintf(bpath, sizeof(bpath), "%s/%s", pin_root, BPRM_LINK_PIN); snprintf(fpath, sizeof(fpath), "%s/%s", pin_root, FILE_LINK_PIN);
    if (!o || libbpf_get_error(o)) { fprintf(stderr, "FAIL: open %s\n", obj_path); return 1; }
    if (check_topology(o)) goto out;
    if (set_pins(o, pin_root, arda_pins, NPINS(arda_pins)) || set_pins(o, pin_root, gen15_pins, NPINS(gen15_pins)) || set_pins(o, pin_root, gen17_pins, NPINS(gen17_pins))) goto out;
    /* libbpf reuses each existing pin only if type/key/value/max_entries/flags are identical, else load fails. */
    if (bpf_object__load(o) != 0) { fprintf(stderr, "FAIL: load (kernel verifier log above)\n"); goto out; }
    printf("GEN17_OBJECT_LOAD=PASS\n");
    if (verify_pins(o, pin_root, arda_pins, NPINS(arda_pins), pre_ids) || verify_pins(o, pin_root, gen15_pins, NPINS(gen15_pins), NULL) || verify_pins(o, pin_root, gen17_pins, NPINS(gen17_pins), NULL)) goto out;
    /* 2. No ARDA runtime map is initialised here: state/lockdown/policy/deny counters keep their live values. */
    /* 3. Attach new links first. The gen14 link stays attached; both run (a deny from either wins). */
    if (attach_both(o, &bl, &fl)) goto out;
    uint32_t bprog = 0, fprog = 0, bid = link_id_of(bl, &bprog), fid = link_id_of(fl, &fprog);
    printf("GEN15_LINKS_ATTACHED bprm_link=%u prog=%u file_open_link=%u prog=%u\n", bid, bprog, fid, fprog);
    if (bpf_link__pin(bl, bpath) != 0) { fprintf(stderr, "FAIL: pin %s: %s\n", bpath, strerror(errno)); goto out; }
    bpinned = true;
    if (bpf_link__pin(fl, fpath) != 0) { fprintf(stderr, "FAIL: pin %s: %s\n", fpath, strerror(errno)); goto out; }
    fpinned = true;
    printf("FOEDUS_GEN17_CUTOVER=STACKED bprm_link_pin=%s file_open_link_pin=%s\n", bpath, fpath);
    rc = 0;
out:
    if (rc != 0) {
        /* Fail back to gen14-only: drop anything this run created on links. Map pins are left (harmless, documented). */
        if (fpinned) (void)bpf_link__unpin(fl);
        if (bpinned) (void)bpf_link__unpin(bl);
        if (fl) bpf_link__destroy(fl);
        if (bl) bpf_link__destroy(bl);
        bpf_object__close(o);
        fprintf(stderr, "FOEDUS_GEN15_CUTOVER=FAILED_GEN14_ONLY\n");
        return rc;
    }
    /* Links are pinned: closing our fds does not detach them. */
    bpf_link__disconnect(bl); bpf_link__disconnect(fl);
    bpf_link__destroy(fl); bpf_link__destroy(bl);
    bpf_object__close(o);
    return 0;
usage:
    fprintf(stderr, "usage: foedus_gen15_loader cutover <obj> --pin-root /sys/fs/bpf/arda [--expect-mode scoped_strict]\n");
    return 2;
}

/* ------------------------------------------------------------------ qualify (private maps) */
static int g_cnt_fd = -1, g_evt_fd = -1, g_fst_fd = -1; static uint64_t g_last_cnt, g_last_fcnt;
static void diag(const char *tag) {
    uint32_t z = 0; uint64_t cnt = 0; struct arda_last_deny_event ev; struct foedus_deny_stats_v1 fs;
    memset(&ev, 0, sizeof(ev)); memset(&fs, 0, sizeof(fs));
    if (bpf_map_lookup_elem(g_cnt_fd, &z, &cnt) || bpf_map_lookup_elem(g_evt_fd, &z, &ev) || bpf_map_lookup_elem(g_fst_fd, &z, &fs))
        fprintf(stderr, "WARN: diag lookup failed\n");
    printf("DIAG %s arda_veto=%s arda_reason=%u foedus_veto=%s foedus_reason=%u\n", tag, cnt != g_last_cnt ? "YES" : "no", ev.deny_reason,
           fs.count != g_last_fcnt ? "YES" : "no", fs.last_reason);
    g_last_cnt = cnt; g_last_fcnt = fs.count;
}
static int run_exec(const char *path, const char *cg, int selected) {
    int status; pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        int dn = open("/dev/null", O_WRONLY); if (dn >= 0) { dup2(dn, 1); dup2(dn, 2); close(dn); }
        if (selected) {
            char procs[4096], b[64]; snprintf(procs, sizeof(procs), "%s/cgroup.procs", cg);
            int fd = open(procs, O_WRONLY | O_CLOEXEC); if (fd < 0) _exit(210);
            int len = snprintf(b, sizeof(b), "%ld\n", (long)getpid());
            if (write(fd, b, (size_t)len) != len) _exit(211);
            close(fd);
        }
        execl(path, path, "--version", (char *)NULL);
        _exit(100 + (errno & 0x7f));
    }
    if (waitpid(pid, &status, 0) < 0) return -1;
    return WIFEXITED(status) ? WEXITSTATUS(status) : 255;
}
static int fill_measured(const char *bin, uint64_t cg, uint64_t gen, struct arda_measured_exec_key *mk, struct arda_verity_identity_key *vk, ino_t *ino_out) {
    struct stat st; if (stat(bin, &st) != 0 || !S_ISREG(st.st_mode)) { fprintf(stderr, "FAIL: %s not a regular file\n", bin); return -1; }
    memset(mk, 0, sizeof(*mk)); mk->cgroup_id = cg; mk->generation = gen; mk->inode = st.st_ino;
    mk->dev = (unsigned int)((major(st.st_dev) << 20) | minor(st.st_dev)); *ino_out = st.st_ino;
    if (!vk) return 0;
    uint8_t buf[sizeof(struct fsverity_digest) + 64]; memset(buf, 0, sizeof(buf));
    struct fsverity_digest *d = (struct fsverity_digest *)buf; d->digest_size = 64;
    int fd = open(bin, O_RDONLY | O_CLOEXEC); if (fd < 0) { perror("open"); return -1; }
    if (ioctl(fd, FS_IOC_MEASURE_VERITY, d) != 0) { perror("FS_IOC_MEASURE_VERITY"); close(fd); return -1; }
    close(fd);
    if (!((d->digest_algorithm == 1 && d->digest_size == 32) || (d->digest_algorithm == 2 && d->digest_size == 64))) { fprintf(stderr, "FAIL: fsverity alg\n"); return -1; }
    memset(vk, 0, sizeof(*vk)); vk->cgroup_id = cg; vk->generation = gen; vk->algorithm_id = d->digest_algorithm;
    vk->digest_size = d->digest_size; memcpy(vk->digest, d->digest, d->digest_size);
    printf("BINARY_FSVERITY_MEASURED=PASS alg=%u size=%u\n", d->digest_algorithm, d->digest_size);
    return 0;
}
#define EXPECT(tag, bin, sel, want) do { int _r = run_exec((bin), cg_path, (sel)); printf("%s_RC=%d\n", (tag), _r); diag(tag); \
    if (_r != (want)) { fprintf(stderr, "FAIL: %s rc=%d want %d\n", (tag), _r, (want)); goto out; } } while (0)
static int qualify_mode(int argc, char **argv) {
    if (argc != 5 && argc != 7) { fprintf(stderr, "usage: foedus_gen15_loader qualify <gen15.o> <measured-fsverity-bin> <unmeasured-bin> <test-cgroup-dir> <test-cgroup-id> [--generation N]\n"); return 2; }
    const char *obj_path = argv[0], *bin = argv[1], *unbin = argv[2], *cg_path = argv[3];
    uint64_t cg = strtoull(argv[4], NULL, 0), gen = GEN15_DEFAULT_GENERATION;
    if (argc == 7) { if (strcmp(argv[5], "--generation")) return 2; gen = strtoull(argv[6], NULL, 0); }
    struct stat cst; struct statfs cfs;
    if (stat(cg_path, &cst) != 0 || !S_ISDIR(cst.st_mode) || statfs(cg_path, &cfs) != 0 || cfs.f_type != CGROUP2_SUPER_MAGIC) { fprintf(stderr, "FAIL: %s is not a cgroup v2 directory\n", cg_path); return 1; }
    if (cg <= 1 || (uint64_t)cst.st_ino != cg || cg == ARDA_RING0_SCOPE_GEN14 || gen == 0) { fprintf(stderr, "FAIL: bad test cgroup id %llu / generation\n", (unsigned long long)cg); return 1; }
    /* Read-only safety check: the test cgroup must not be ARDA-enrolled in the live pinned maps. */
    int live = bpf_obj_get("/sys/fs/bpf/arda/active_generation_map");
    if (live >= 0) { uint64_t g = 0; int hit = bpf_map_lookup_elem(live, &cg, &g) == 0; close(live);
        if (hit) { fprintf(stderr, "FAIL: test cgroup %llu is enrolled in the LIVE active_generation_map\n", (unsigned long long)cg); return 1; } }
    printf("TEST_CGROUP=%s id=%llu private_generation=%llu\n", cg_path, (unsigned long long)cg, (unsigned long long)gen);
    struct arda_measured_exec_key mk, umk; struct arda_verity_identity_key vk; ino_t ino, uino;
    if (fill_measured(bin, cg, gen, &mk, &vk, &ino) || fill_measured(unbin, cg, gen, &umk, NULL, &uino)) return 1;
    if (ino == uino) { fprintf(stderr, "FAIL: measured and unmeasured binaries are the same inode\n"); return 1; }
    signal(SIGALRM, on_watchdog); alarm(45);
    raise_memlock();
    struct bpf_object *o = bpf_object__open_file(obj_path, NULL);
    struct bpf_link *bl = NULL, *fl = NULL; int rc = 1, st_fd = -1; uint32_t z = 0, one = 1, mode;
    if (!o || libbpf_get_error(o)) { o = NULL; fprintf(stderr, "FAIL: open %s\n", obj_path); goto out; }
    if (check_topology(o)) goto out;
    struct bpf_map *m;
    bpf_object__for_each_map(m, o) if (bpf_map__pin_path(m)) { fprintf(stderr, "FAIL: map %s has a pin path; qualify uses private maps only\n", bpf_map__name(m)); goto out; }
    if (bpf_object__load(o)) { fprintf(stderr, "FAIL: load (kernel verifier log above)\n"); goto out; }
    printf("GEN17_OBJECT_LOAD=PASS (private maps)\n");
    st_fd = map_fd(o, "arda_state_map");
    int gen_fd = map_fd(o, "arda_active_generation_map"), meas_fd = map_fd(o, "arda_measured_exec_map"), ver_fd = map_fd(o, "arda_verity_identity_map");
    int proj_fd = map_fd(o, "foedus_projection_map"), enr_fd = map_fd(o, "foedus_enrolment_map");
    g_cnt_fd = map_fd(o, "arda_deny_count"); g_evt_fd = map_fd(o, "arda_last_deny_event_map"); g_fst_fd = map_fd(o, "foedus_deny_stats");
    if (st_fd < 0 || gen_fd < 0 || meas_fd < 0 || ver_fd < 0 || proj_fd < 0 || enr_fd < 0 || g_cnt_fd < 0 || g_evt_fd < 0 || g_fst_fd < 0) goto out;
    /* Private state stays AUDIT (0) until every row is in place and both hooks are attached. */
    if (upd(gen_fd, &cg, &gen, "active_generation") || upd(meas_fd, &mk, &one, "measured_exec") || upd(ver_fd, &vk, &one, "verity_identity")) goto out;
    if (attach_both(o, &bl, &fl)) goto out;
    printf("LSM_HOOKS_ATTACHED=YES (no gate: every exec on the host now also passes the gen15 object with private maps)\n");
    mode = ARDA_MODE_SCOPED_STRICT;
    if (upd(st_fd, &z, &mode, "state=scoped_strict")) goto out;
    printf("PRIVATE_MODE=scoped_strict\n");

    EXPECT("Q1_NON_ENROLLED_CGROUP", bin, 0, 0);                       /* system-wide: unenrolled cgroups untouched */
    EXPECT("Q2_ARDA_ONLY_MEASURED", bin, 1, 0);                        /* gen14 path */
    if (del_checked(ver_fd, &vk, "verity_identity")) goto out;
    EXPECT("Q3_ARDA_ONLY_MEASURED_NO_VERITY_ROW", bin, 1, 0);          /* gen14: no fs-verity requirement without FOEDUS */
    if (upd(ver_fd, &vk, &one, "verity_identity")) goto out;
    EXPECT("Q4_ARDA_ONLY_UNMEASURED", unbin, 1, 101);                  /* ARDA veto reason 5, as gen14 */
    struct foedus_enrolment_v1 en; memset(&en, 0, sizeof(en)); en.abi_version = FOEDUS_ABI_VERSION; en.flags = FOEDUS_ENROL_ENFORCE_EXEC_TOOL;
    if (upd(enr_fd, &cg, &en, "enrolment")) goto out;
    EXPECT("Q5_FOEDUS_NO_PROJECTION", bin, 1, 101);                    /* foedus reason 1 */
    struct foedus_projection_key_v1 pk; memset(&pk, 0, sizeof(pk)); pk.cgroup_id = cg; pk.generation = gen; pk.principal_id = FOEDUS_PRINCIPAL_SOPHIA;
    struct foedus_projection_value_v1 pv; memset(&pv, 0, sizeof(pv));
    pv.abi_version = FOEDUS_ABI_VERSION; pv.flags = FOEDUS_REQUIRED_FLAGS; pv.allow_mask = 0x07ULL;
    pv.absolute_deny_mask = FOEDUS_ABSOLUTE_DENY_MASK; pv.expires_boottime_ns = boottime_ns() + 60000000000ULL;
    if (upd(proj_fd, &pk, &pv, "projection")) goto out;
    EXPECT("Q6_FOEDUS_NO_EXEC_TOOL", bin, 1, 101);                     /* foedus reason 3 */
    pv.allow_mask |= FOEDUS_EFFECT_EXEC_TOOL;
    if (upd(proj_fd, &pk, &pv, "projection+exec_tool")) goto out;
    EXPECT("Q7_FOEDUS_LAWFUL_EXEC_TOOL", bin, 1, 0);
    EXPECT("Q8_FOEDUS_UNMEASURED", unbin, 1, 101);                     /* ARDA veto reason 5 still first */
    if (del_checked(ver_fd, &vk, "verity_identity")) goto out;
    EXPECT("Q9_FOEDUS_NO_VERITY_ROW", bin, 1, 101);                    /* CONCORDIA reason 9 */
    if (upd(ver_fd, &vk, &one, "verity_identity")) goto out;
    uint64_t saved_exp = pv.expires_boottime_ns; pv.expires_boottime_ns = 1;
    if (upd(proj_fd, &pk, &pv, "projection expired")) goto out;
    EXPECT("Q10_FOEDUS_EXPIRED", bin, 1, 101);                         /* foedus reason 4 */
    pv.expires_boottime_ns = saved_exp;
    if (upd(proj_fd, &pk, &pv, "projection restored")) goto out;
    if (del_checked(gen_fd, &cg, "active_generation")) goto out;
    EXPECT("Q11_FOEDUS_WITHOUT_ARDA_SCOPE", bin, 1, 101);              /* foedus reason 7 */
    if (upd(gen_fd, &cg, &gen, "active_generation")) goto out;
    en.abi_version = 2;
    if (upd(enr_fd, &cg, &en, "enrolment malformed")) goto out;
    EXPECT("Q12_FOEDUS_MALFORMED_ENROLMENT", bin, 1, 101);             /* foedus reason 6 */
    if (del_checked(enr_fd, &cg, "enrolment")) goto out;
    EXPECT("Q13_UNENROLLED_AGAIN_GEN14", bin, 1, 0);
    rc = 0;
out:
    if (st_fd >= 0) { uint32_t audit = ARDA_MODE_AUDIT; (void)bpf_map_update_elem(st_fd, &z, &audit, BPF_ANY); }
    if (fl) bpf_link__destroy(fl);
    if (bl) bpf_link__destroy(bl);
    if (o) bpf_object__close(o);
    printf("FOEDUS_GEN17_QUALIFICATION=%s\n", rc == 0 ? "PASS" : "FAIL");
    return rc;
}

int main(int argc, char **argv) {
    if (argc >= 2 && !strcmp(argv[1], "qualify")) return qualify_mode(argc - 2, argv + 2);
    if (argc >= 2 && !strcmp(argv[1], "cutover")) return cutover_mode(argc - 2, argv + 2);
    return boot_mode(argc, argv);
}
