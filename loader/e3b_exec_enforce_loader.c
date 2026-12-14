#define _GNU_SOURCE
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <signal.h>
#include <sys/vfs.h>
#include <linux/magic.h>
#include <fcntl.h>
#include <linux/fsverity.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define ARDA_MODE_FSVERITY_STRICT   2U
#define FOEDUS_ABI_VERSION          1U
#define FOEDUS_PRINCIPAL_SOPHIA     1ULL
#define FOEDUS_REQUIRED_FLAGS       7U
#define FOEDUS_ABSOLUTE_DENY_MASK   0x000000000002f800ULL
#define FOEDUS_EFFECT_EXEC_TOOL     (1ULL << 6)

/* gen14 Valinor: the live measured generation is 14 (ledger arda_measured_generation). */
#ifndef ARDA_GENERATION
#define ARDA_GENERATION             14ULL
#endif

struct arda_measured_exec_key {
    uint64_t cgroup_id;
    uint64_t generation;
    unsigned long inode;
    unsigned int dev;
};

struct arda_verity_identity_key {
    uint64_t cgroup_id;
    uint64_t generation;
    uint16_t algorithm_id;
    uint16_t digest_size;
    uint8_t digest[64];
};

struct arda_last_deny_event {
    uint64_t cgroup_id;
    uint64_t active_generation;
    unsigned long inode;
    unsigned int dev;
    uint32_t enforcement_mode;
    uint32_t deny_reason;
};

struct foedus_projection_key_v1 {
    uint64_t cgroup_id;
    uint64_t generation;
    uint64_t principal_id;
};

struct foedus_projection_value_v1 {
    uint32_t abi_version;
    uint32_t flags;
    uint64_t allow_mask;
    uint64_t deny_mask;
    uint64_t absolute_deny_mask;
    uint64_t article_allow_bitmap;
    uint64_t article_deny_bitmap;
    uint64_t expires_boottime_ns;
    uint8_t decision_nonce_sha256[32];
    uint8_t covenant_sha256[32];
    uint8_t policy_sha256[32];
    uint8_t principal_exec_sha256[32];
    uint8_t decision_sha256[32];
    uint8_t projection_sha256[32];
};

/* ABI must match the BPF object's BTF (checked offline by tools/gen14_offline_check.sh). */
_Static_assert(sizeof(struct arda_measured_exec_key) == 32, "measured_exec key ABI");
_Static_assert(sizeof(struct arda_verity_identity_key) == 88, "verity_identity key ABI");
_Static_assert(sizeof(struct foedus_projection_key_v1) == 24, "projection key ABI");
_Static_assert(sizeof(struct foedus_projection_value_v1) == 248, "projection value ABI");

static int upd(int fd, const void *k, const void *v, const char *what) {
    if (bpf_map_update_elem(fd, k, v, BPF_ANY) != 0) {
        fprintf(stderr, "FAIL: map update %s: %s\n", what, strerror(errno));
        return -1;
    }
    return 0;
}

static void on_signal(int sig) { (void)sig; /* links are fd-owned: kernel detaches them on exit */ _exit(130); }

static uint64_t now_boottime_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_BOOTTIME, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int g_cnt_fd = -1, g_evt_fd = -1;
static uint64_t g_last_cnt;
/* After each control: did the ARDA (CONCORDIA) part veto it, and why? No count change means the FOEDUS check decided. */
static void diag(const char *tag) {
    uint32_t z = 0; uint64_t cnt = 0; struct arda_last_deny_event ev;
    memset(&ev, 0, sizeof(ev));
    if (g_cnt_fd >= 0) bpf_map_lookup_elem(g_cnt_fd, &z, &cnt);
    if (g_evt_fd >= 0) bpf_map_lookup_elem(g_evt_fd, &z, &ev);
    printf("DIAG %s arda_veto=%s deny_count=%llu last_reason=%u ino=%lu dev=0x%x gen=%llu\n", tag,
           cnt != g_last_cnt ? "YES" : "no", (unsigned long long)cnt, ev.deny_reason, ev.inode, ev.dev,
           (unsigned long long)ev.active_generation);
    g_last_cnt = cnt;
}

static int run_exec(const char *path, const char *arg, const char *cgroup_path, int selected) {
    int status;
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) { dup2(devnull, 1); dup2(devnull, 2); close(devnull); }
        if (selected) {
            char procs[4096], pidbuf[64];
            snprintf(procs, sizeof(procs), "%s/cgroup.procs", cgroup_path);
            int fd = open(procs, O_WRONLY | O_CLOEXEC);
            if (fd < 0) _exit(210);
            int len = snprintf(pidbuf, sizeof(pidbuf), "%ld\n", (long)getpid());
            if (write(fd, pidbuf, (size_t)len) != len) { close(fd); _exit(211); }
            close(fd);
        }
        execl(path, path, arg, (char *)NULL);
        _exit(100 + (errno & 0x7f));
    }
    if (waitpid(pid, &status, 0) < 0) return -1;
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    return 255;
}

int main(int argc, char **argv) {
    if (argc != 5) {
        fprintf(stderr, "usage: %s <foedus.o> <fsverity-bin> <test-cgroup-dir> <test-cgroup-id>\n", argv[0]);
        return 2;
    }
    const char *obj_path = argv[1], *bin_path = argv[2], *cg_path = argv[3];
    uint64_t cgroup_id = strtoull(argv[4], NULL, 0), generation = ARDA_GENERATION;
    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);

    /* Gate safety: the id must be the cgroup v2 inode of a dedicated, non-root test cgroup. */
    struct stat cst;
    struct statfs cfs;
    if (stat(cg_path, &cst) != 0 || !S_ISDIR(cst.st_mode) || statfs(cg_path, &cfs) != 0 ||
        cfs.f_type != CGROUP2_SUPER_MAGIC) {
        fprintf(stderr, "FAIL: %s is not a cgroup v2 directory\n", cg_path);
        return 1;
    }
    if (cgroup_id <= 1 || (uint64_t)cst.st_ino != cgroup_id) {
        fprintf(stderr, "FAIL: cgroup id %llu does not match inode %llu of %s (or is root)\n",
                (unsigned long long)cgroup_id, (unsigned long long)cst.st_ino, cg_path);
        return 1;
    }
    printf("GATE_CGROUP=%s id=%llu generation=%llu\n", cg_path,
           (unsigned long long)cgroup_id, (unsigned long long)generation);

    struct stat st;
    if (stat(bin_path, &st) != 0) { perror("stat"); return 1; }
    if (!S_ISREG(st.st_mode)) { fprintf(stderr, "FAIL: %s not a regular file\n", bin_path); return 1; }

    uint8_t dbuf[sizeof(struct fsverity_digest) + 64];
    memset(dbuf, 0, sizeof(dbuf));
    struct fsverity_digest *fvd = (struct fsverity_digest *)dbuf;
    fvd->digest_size = 64;

    int bfd = open(bin_path, O_RDONLY | O_CLOEXEC);
    if (bfd < 0) { perror("open bin"); return 1; }
    if (ioctl(bfd, FS_IOC_MEASURE_VERITY, fvd) != 0) { perror("FS_IOC_MEASURE_VERITY"); close(bfd); return 1; }
    close(bfd);
    if (!((fvd->digest_algorithm == 1 && fvd->digest_size == 32) ||
          (fvd->digest_algorithm == 2 && fvd->digest_size == 64))) {
        fprintf(stderr, "FAIL: unsupported fsverity alg=%u size=%u\n", fvd->digest_algorithm, fvd->digest_size);
        return 1;
    }
    printf("BINARY_FSVERITY_MEASURED=PASS alg=%u size=%u\n", fvd->digest_algorithm, fvd->digest_size);

    struct bpf_object *obj = bpf_object__open_file(obj_path, NULL);
    struct bpf_link *bprm_link = NULL, *file_link = NULL;
    int gate_fd = -1, rc = 1;
    uint32_t zero = 0, one = 1, mode = ARDA_MODE_FSVERITY_STRICT;
    if (!obj || libbpf_get_error(obj)) { obj = NULL; fprintf(stderr, "FAIL: open %s\n", obj_path); goto out; }
    /* Private maps only: never reuse /sys/fs/bpf/arda pins here (would rewrite live gen14 state). */
    if (bpf_object__load(obj)) { fprintf(stderr, "FAIL: load\n"); goto out; }
    printf("ENFORCE_OBJECT_LOAD=PASS\n");

    gate_fd = bpf_object__find_map_fd_by_name(obj, "foedus_qualification_cgroup_map");
    int state_fd = bpf_object__find_map_fd_by_name(obj, "arda_state_map");
    int gen_fd = bpf_object__find_map_fd_by_name(obj, "arda_active_generation_map");
    int meas_fd = bpf_object__find_map_fd_by_name(obj, "arda_measured_exec_map");
    int ver_fd = bpf_object__find_map_fd_by_name(obj, "arda_verity_identity_map");
    int proj_fd = bpf_object__find_map_fd_by_name(obj, "foedus_projection_map");
    if (gate_fd < 0 || state_fd < 0 || gen_fd < 0 || meas_fd < 0 || ver_fd < 0 || proj_fd < 0) goto out;

    g_cnt_fd = bpf_object__find_map_fd_by_name(obj, "arda_deny_count");
    g_evt_fd = bpf_object__find_map_fd_by_name(obj, "arda_last_deny_event_map");
    if (upd(state_fd, &zero, &mode, "state") || upd(gen_fd, &cgroup_id, &generation, "generation")) goto out;

    /* Zero the whole key: the struct has 4 bytes of tail padding that the BPF side hashes as zero. */
    struct arda_measured_exec_key mkey;
    memset(&mkey, 0, sizeof(mkey));
    mkey.cgroup_id = cgroup_id;
    mkey.generation = generation;
    mkey.inode = st.st_ino;
    mkey.dev = (unsigned int)((major(st.st_dev) << 20) | minor(st.st_dev));
    printf("MEASURED_KEY ino=%lu dev=0x%x\n", mkey.inode, mkey.dev);
    if (upd(meas_fd, &mkey, &one, "measured_exec")) goto out;

    struct arda_verity_identity_key vkey;
    memset(&vkey, 0, sizeof(vkey));
    vkey.cgroup_id = cgroup_id;
    vkey.generation = generation;
    vkey.algorithm_id = fvd->digest_algorithm;
    vkey.digest_size = fvd->digest_size;
    memcpy(vkey.digest, fvd->digest, fvd->digest_size);
    if (upd(ver_fd, &vkey, &one, "verity_identity")) goto out;

    struct bpf_program *bprm_prog = bpf_object__find_program_by_name(obj, "arda_sovereign_ignition");
    struct bpf_program *file_prog = bpf_object__find_program_by_name(obj, "foedus_file_open_audit");
    if (!bprm_prog || !file_prog) { fprintf(stderr, "FAIL: programs missing\n"); goto out; }
    bprm_link = bpf_program__attach_lsm(bprm_prog);
    if (libbpf_get_error(bprm_link)) bprm_link = NULL;
    file_link = bpf_program__attach_lsm(file_prog);
    if (libbpf_get_error(file_link)) file_link = NULL;
    if (!bprm_link || !file_link) { fprintf(stderr, "FAIL: attach\n"); goto out; }
    /* Open the gate last, only once everything is in place. */
    if (upd(gate_fd, &zero, &cgroup_id, "gate")) goto out;
    printf("LSM_HOOKS_ATTACHED=YES\n");

    int c1 = run_exec(bin_path, "--version", cg_path, 0);
    printf("CONTROL1_NON_TARGET_RC=%d\n", c1);
    diag("c1");
    if (c1 != 0) goto out;
    printf("NON_TARGET_EXEC=PASS\n");

    int c2 = run_exec(bin_path, "--version", cg_path, 1);
    printf("CONTROL2_NO_PROJECTION_RC=%d\n", c2);
    diag("c2");
    if (c2 != 101) goto out;
    printf("KERNEL_SAYS_NO_UNPROJECTED_EPERM=PASS\n");

    struct foedus_projection_key_v1 pkey = { .cgroup_id = cgroup_id, .generation = generation, .principal_id = FOEDUS_PRINCIPAL_SOPHIA };
    struct foedus_projection_value_v1 pval;
    memset(&pval, 0, sizeof(pval));
    pval.abi_version = FOEDUS_ABI_VERSION;
    pval.flags = FOEDUS_REQUIRED_FLAGS;
    pval.allow_mask = 0x07ULL;
    pval.absolute_deny_mask = FOEDUS_ABSOLUTE_DENY_MASK;
    pval.expires_boottime_ns = now_boottime_ns() + 60000000000ULL;
    if (upd(proj_fd, &pkey, &pval, "projection")) goto out;

    int c3 = run_exec(bin_path, "--version", cg_path, 1);
    printf("CONTROL3_NO_EXEC_TOOL_RC=%d\n", c3);
    diag("c3");
    if (c3 != 101) goto out;
    printf("KERNEL_SAYS_NO_MISSING_EXEC_TOOL_EPERM=PASS\n");

    pval.allow_mask = 0x07ULL | FOEDUS_EFFECT_EXEC_TOOL;
    if (upd(proj_fd, &pkey, &pval, "projection+exec_tool")) goto out;

    int c4 = run_exec(bin_path, "--version", cg_path, 1);
    printf("CONTROL4_WITH_EXEC_TOOL_RC=%d\n", c4);
    diag("c4");
    if (c4 != 0) goto out;
    printf("KERNEL_SAYS_YES_LAWFUL_PROJECTION_ADMITTED=PASS\n");
    rc = 0;

out:
    if (gate_fd >= 0) { uint64_t z = 0; bpf_map_update_elem(gate_fd, &zero, &z, BPF_ANY); }
    if (file_link) bpf_link__destroy(file_link);
    if (bprm_link) bpf_link__destroy(bprm_link);
    if (obj) bpf_object__close(obj);
    if (rc == 0) printf("FOEDUS_P31E3B_PHYSICAL_ENFORCEMENT=PASS\n");
    return rc;
}
