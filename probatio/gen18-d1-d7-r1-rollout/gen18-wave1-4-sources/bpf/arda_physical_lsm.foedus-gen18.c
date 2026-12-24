/*
 * ARDA physical LSM - GEN18 Wave 1 (P3 + P5a) candidate (offline only; NOT deployed).
 *
 * Base: bpf/arda_physical_lsm.foedus-gen17.c, preserving all 15 Gen17 maps and both existing
 * LSM hooks (lsm/bprm_check_security and lsm/file_open) and arda_last_deny_event_map.
 *
 * GEN18 Wave 1 additions:
 *   - P3 (Loss-Counted Audit RingBuf):
 *       * struct arda_audit_event_v1 (96 bytes, 8-byte aligned, zero implicit padding)
 *       * arda_audit_ringbuf (16 MiB BPF_MAP_TYPE_RINGBUF)
 *       * arda_audit_seq (PERCPU_ARRAY, 1 slot, __u64)
 *       * arda_audit_loss_counters (PERCPU_ARRAY, 1 slot, __u64)
 *       * arda_emit_audit_event(): reserves in ringbuf; increments per-CPU loss counter if full,
 *         never blocking or failing open.
 *   - P5a (Protected-Inode Unlink/Rename Guard):
 *       * lsm/inode_unlink ("foedus_inode_unlink_enforce")
 *       * lsm/inode_rename ("foedus_inode_rename_enforce")
 *       * Scoped strictly to FOEDUS-enrolled cgroups; reuses foedus_protected_inode_map (16B key).
 *       * Denies unlink (FOEDUS_DENY_UNLINK_PROTECTED=11) and rename of or overwrite onto
 *         a protected inode (FOEDUS_DENY_RENAME_PROTECTED=12) with -EPERM (-1) + ringbuf event.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define ARDA_MODE_AUDIT 0
#define ARDA_MODE_LEGACY_INODE 1
#define ARDA_MODE_FSVERITY_STRICT 2
#define ARDA_MODE_SCOPED_STRICT 3
#define ARDA_LOCKDOWN_DISABLED 0
#define ARDA_LOCKDOWN_DENY_ALL 1
#define ARDA_POLICY_FLAG_REDLINE_PRESENT 1
#define ARDA_POLICY_FLAG_REDLINE_TRIGGERED 2
#define ARDA_DENY_REASON_LOCKDOWN 1
#define ARDA_DENY_REASON_REDLINE 2
#define ARDA_DENY_REASON_MISSING_ACTIVE_GENERATION 3
#define ARDA_DENY_REASON_ZERO_ACTIVE_GENERATION 4
#define ARDA_DENY_REASON_MEASURED_EXEC_MISS 5
#define ARDA_DENY_REASON_INVALID_MODE 6
#define ARDA_DENY_REASON_HARMONY_MISS 7

/* GEN15: CONCORDIA reasons, reachable only for FOEDUS-enrolled cgroups. */
#define ARDA_DENY_REASON_VERITY_UNAVAILABLE 8
#define ARDA_DENY_REASON_VERITY_DIGEST_MISS 9
#define ARDA_DENY_REASON_SELECTOR_CHANGED 10

/* GEN18 Wave 1: Audit RingBuf ABI constants (P3). */
#define ARDA_AUDIT_ABI_VERSION           1U
#define ARDA_AUDIT_SRC_BPRM              1U
#define ARDA_AUDIT_SRC_FILE_OPEN         2U
#define ARDA_AUDIT_SRC_INODE_UNLINK      3U
#define ARDA_AUDIT_SRC_INODE_RENAME      4U
#define ARDA_AUDIT_SRC_SOCKET_CONNECT    5U
#define ARDA_AUDIT_SRC_MMAP_FILE         6U
#define ARDA_AUDIT_SRC_BPF_SYSCALL       7U

#define ARDA_AUDIT_FLAG_ENFORCED         (1U << 0)
#define ARDA_AUDIT_FLAG_FOEDUS_ENROLLED  (1U << 1)

struct arda_digest_buffer {
    __u16 algorithm;
    __u16 size;
    __u8 digest[64];
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct arda_digest_buffer);
} arda_dig_work SEC(".maps");

struct arda_identity {
    unsigned long inode;
    unsigned int dev;
};

struct arda_verity_identity_key {
    __u64 cgroup_id;
    __u64 generation;
    __u16 algorithm_id;
    __u16 digest_size;
    __u8 digest[64];
};

struct arda_measured_exec_key {
    __u64 cgroup_id;
    __u64 generation;
    unsigned long inode;
    unsigned int dev;
};

struct arda_policy_state {
    __u64 generation_hash_prefix;
    __u32 redline_rule_count;
    __u32 projection_flags;
};

struct arda_last_deny_event {
    __u64 cgroup_id;
    __u64 active_generation;
    unsigned long inode;
    unsigned int dev;
    __u32 enforcement_mode;
    __u32 deny_reason;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, struct arda_identity);
    __type(value, __u32);
} arda_harmony_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} arda_state_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} arda_deny_count SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 8192);
    __type(key, struct arda_verity_identity_key);
    __type(value, __u32);
} arda_verity_identity_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u64);
    __type(value, __u64);
} arda_active_generation_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 8192);
    __type(key, struct arda_measured_exec_key);
    __type(value, __u32);
} arda_measured_exec_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct arda_policy_state);
} arda_policy_state_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} arda_lockdown_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct arda_last_deny_event);
} arda_last_deny_event_map SEC(".maps");

/*
 * FOEDUS P1.3 / P3.1B / P3.1E3 kernel carrier (ABI v1).
 */
#define FOEDUS_ABI_VERSION              1U
#define FOEDUS_PRINCIPAL_SOPHIA         1ULL
#define FOEDUS_FLAG_SOPHIA_VALID        (1U << 0)
#define FOEDUS_FLAG_MANDOS_VALID        (1U << 1)
#define FOEDUS_FLAG_AUTHORITY_VALID     (1U << 2)
#define FOEDUS_REQUIRED_FLAGS           7U
#define FOEDUS_ABSOLUTE_DENY_MASK       0x000000000002f800ULL
#define FOEDUS_TASK_MAGIC               0x464f454455533031ULL
#define FOEDUS_EFFECT_EXEC_TOOL         (1ULL << 6)

/* GEN15 enrolment selector. */
#define FOEDUS_ENROL_ENFORCE_EXEC_TOOL  1U
#define FOEDUS_ENROL_NONE               0
#define FOEDUS_ENROL_VALID              1
#define FOEDUS_ENROL_INVALID            2

/* GEN15 FOEDUS deny reasons (foedus_deny_stats + GEN18 audit ringbuf). */
#define FOEDUS_DENY_NOT_PROJECTED       1U
#define FOEDUS_DENY_BAD_PROJECTION      2U
#define FOEDUS_DENY_NO_EXEC_TOOL        3U
#define FOEDUS_DENY_EXPIRED             4U
#define FOEDUS_DENY_TASK_IDENTITY       5U
#define FOEDUS_DENY_BAD_ENROLMENT       6U
#define FOEDUS_DENY_NO_ARDA_SCOPE       7U

/* GEN17: file_open effect bits and deny reasons. */
#define FOEDUS_EFFECT_READ_PUBLIC       (1ULL << 0)
#define FOEDUS_EFFECT_READ_PROTECTED    (1ULL << 1)
#define FOEDUS_EFFECT_WRITE_OWN_MEMORY  (1ULL << 2)
#define FOEDUS_EFFECT_WRITE_SHARED_DATA (1ULL << 3)
#define FOEDUS_DENY_PROTECTED_INODE     8U
#define FOEDUS_DENY_NO_READ             9U
#define FOEDUS_DENY_NO_WRITE            10U

/* GEN18 FOEDUS deny reasons extending GEN17 (8..10). */
#define FOEDUS_DENY_UNLINK_PROTECTED    11U
#define FOEDUS_DENY_RENAME_PROTECTED    12U
#define FOEDUS_DENY_NET_EGRESS_MODEL    13U
#define FOEDUS_DENY_MMAP_UNMEASURED     14U
#define FOEDUS_DENY_BPF_MAP_MUTATION    15U
#define FOEDUS_DENY_QUORUM_FAIL_CLOSED  16U

/* GEN18 Wave 2 (P1 + P2): Network egress effect bit (bit 18; outside FOEDUS_ABSOLUTE_DENY_MASK 0x2f800) */
#define FOEDUS_EFFECT_NET_EGRESS_MODEL  (1ULL << 18)
#define ARDA_QUORUM_ABI_VERSION         1U
#define ARDA_QUORUM_MIN_APPROVALS       2U

/* GEN18 Wave 3 (P5b): mmap PROT_EXEC and bpf() command constants. */
#define FOEDUS_PROT_EXEC                0x4U
#define FOEDUS_BPF_CMD_MAP_UPDATE_ELEM  2
#define FOEDUS_BPF_CMD_MAP_DELETE_ELEM  3
#define FOEDUS_BPF_CMD_PROG_LOAD        5
#define FOEDUS_BPF_CMD_MAP_GET_FD_BY_ID 14
#define FOEDUS_BPF_CMD_MAP_FREEZE       22
#define FOEDUS_BPF_CMD_MAP_UPDATE_BATCH 26
#define FOEDUS_BPF_CMD_MAP_DELETE_BATCH 27
#define FOEDUS_BPF_CMD_LINK_CREATE      28
#define FOEDUS_BPF_CMD_LINK_UPDATE      29

/* GEN17: access mode bits (uapi/asm-generic fcntl.h, linux/fs.h FMODE_WRITE). */
#define FOEDUS_O_ACCMODE                3U
#define FOEDUS_O_WRONLY                 1U
#define FOEDUS_O_RDWR                   2U
#define FOEDUS_FMODE_WRITE              0x2U

/* GEN17: inode file types (uapi/linux/stat.h). */
#define FOEDUS_S_IFMT                   0170000U
#define FOEDUS_S_IFREG                  0100000U
#define FOEDUS_S_IFDIR                  0040000U

/* P1.3 KEY_STRUCT "<QQQ", 24 bytes */
struct foedus_projection_key_v1 {
    __u64 cgroup_id;
    __u64 generation;
    __u64 principal_id;
};

/* P1.3 VALUE_STRUCT "<IIQQQQQQ32s32s32s32s32s32s", 248 bytes */
struct foedus_projection_value_v1 {
    __u32 abi_version;
    __u32 flags;
    __u64 allow_mask;
    __u64 deny_mask;
    __u64 absolute_deny_mask;
    __u64 article_allow_bitmap;
    __u64 article_deny_bitmap;
    __u64 expires_boottime_ns;
    __u8 decision_nonce_sha256[32];
    __u8 covenant_sha256[32];
    __u8 policy_sha256[32];
    __u8 principal_exec_sha256[32];
    __u8 decision_sha256[32];
    __u8 projection_sha256[32];
};

struct foedus_task_identity_v1 {
    __u64 magic;
    __u64 principal_id;
    __u64 cgroup_id;
    __u64 generation;
    __u64 expires_boottime_ns;
    __u64 allow_mask;
    __u64 deny_mask;
    __u64 absolute_deny_mask;
    __u8 covenant_sha256[32];
    __u8 policy_sha256[32];
    __u8 principal_exec_sha256[32];
    __u8 projection_sha256[32];
};

/* GEN15: "<II", 8 bytes, no padding. Key: __u64 cgroup v2 id. */
struct foedus_enrolment_v1 {
    __u32 abi_version;
    __u32 flags;
};

/* GEN15: "<QQQII", 32 bytes, no padding. */
struct foedus_deny_stats_v1 {
    __u64 count;
    __u64 last_cgroup_id;
    __u64 last_generation;
    __u32 last_reason;
    __u32 reserved;
};

/* GEN18 Wave 1 (P3): 96 bytes, little-endian, explicit alignment, zero implicit padding. */
struct arda_audit_event_v1 {
    __u64 ts_boottime_ns;     /* bpf_ktime_get_boot_ns() */
    __u64 seq;                /* per-CPU monotonic sequence */
    __u64 cgroup_id;          /* bpf_get_current_cgroup_id() */
    __u64 generation;         /* active ARDA generation */
    __u64 inode;              /* target inode (or dst port/map_id) */
    __u32 dev;                /* kernel s_dev (or dst family) */
    __u32 cpu;                /* bpf_get_smp_processor_id() */
    __u32 pid;                /* lower 32 bits of pid_tgid */
    __u32 tgid;               /* upper 32 bits of pid_tgid */
    __u32 uid;                /* lower 32 bits of uid_gid */
    __u32 hook_source;        /* ARDA_AUDIT_SRC_* */
    __u32 enforcement_mode;   /* ARDA_MODE_* or 0=audit / 1=enforce */
    __u32 deny_reason;        /* ARDA_DENY_* or FOEDUS_DENY_* */
    __u32 abi_version;        /* ARDA_AUDIT_ABI_VERSION (1) */
    __u32 flags;              /* bit 0: enforced (-EPERM), bit 1: foedus_enrolled */
    char  comm[16];           /* bpf_get_current_comm() */
};

_Static_assert(sizeof(struct foedus_projection_key_v1) == 24, "foedus projection key ABI drift");
_Static_assert(sizeof(struct foedus_projection_value_v1) == 248, "foedus projection value ABI drift");
_Static_assert(sizeof(struct foedus_task_identity_v1) == 192, "foedus task identity ABI drift");
_Static_assert(sizeof(struct foedus_enrolment_v1) == 8, "foedus enrolment ABI drift");
_Static_assert(sizeof(struct foedus_deny_stats_v1) == 32, "foedus deny stats ABI drift");
_Static_assert(sizeof(struct arda_audit_event_v1) == 96, "arda_audit_event_v1 ABI drift");

/* GEN18 Wave 2 (P1): 56 bytes, little-endian, no padding. Pinned at /sys/fs/bpf/arda/arda_quorum_state_map */
struct arda_quorum_state_v1 {
    __u64 updated_boottime_ns;  /* monotonic timestamp of last quorum round */
    __u64 expires_boottime_ns;  /* fail-closed deadline if verifier stale */
    __u64 active_generation;    /* bound ARDA active generation (fail-closed on mismatch) */
    __u64 boot_id_lo;           /* lower 64 bits of kernel boot_id UUID */
    __u64 boot_id_hi;           /* upper 64 bits of kernel boot_id UUID */
    __u32 abi_version;          /* 1 */
    __u32 quorum_ok;            /* 1 = green (cloud-hf + lan-acer), 0 = degraded/redline */
    __u32 approvals_count;      /* distinct domain approvals counted */
    __u32 max_vote_age_s;       /* freshness bound: max allowed vote age in seconds */
};
_Static_assert(sizeof(struct arda_quorum_state_v1) == 56, "arda_quorum_state_v1 ABI drift");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 8192);
    __type(key, struct foedus_projection_key_v1);
    __type(value, struct foedus_projection_value_v1);
} foedus_projection_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_TASK_STORAGE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, int);
    __type(value, struct foedus_task_identity_v1);
} foedus_task_identity_map SEC(".maps");

/* GEN15 selector: same capacity as arda_active_generation_map. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u64);
    __type(value, struct foedus_enrolment_v1);
} foedus_enrolment_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct foedus_deny_stats_v1);
} foedus_deny_stats SEC(".maps");

/* GEN17: protected ARDA control-plane files. */
struct foedus_protected_inode_key_v1 {
    __u64 inode;
    __u32 dev;
    __u32 pad;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 256);
    __type(key, struct foedus_protected_inode_key_v1);
    __type(value, __u32);
} foedus_protected_inode_map SEC(".maps");

_Static_assert(sizeof(struct foedus_protected_inode_key_v1) == 16, "foedus protected inode key ABI drift");

/* GEN18 Wave 1 (P3): Loss-counted Audit RingBuf maps. */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24); /* 16 MiB — matches BEAST X1 */
} arda_audit_ringbuf SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} arda_audit_seq SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} arda_audit_loss_counters SEC(".maps");

/* GEN18 IMPERIUM CONCORDIAE: Loader-populated host boot_id UUID (16B, <QQ little-endian). */
struct arda_boot_id_v1 {
    __u64 boot_id_lo;
    __u64 boot_id_hi;
};
_Static_assert(sizeof(struct arda_boot_id_v1) == 16, "arda_boot_id_v1 ABI drift");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct arda_boot_id_v1);
} arda_boot_id_map SEC(".maps");

/* GEN18 Wave 2 (P1): Shared quorum state map read by GEN18 LSM and BEAST X6/X7 (1-slot ARRAY, 56B). */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct arda_quorum_state_v1);
} arda_quorum_state_map SEC(".maps");

/* GEN18 Wave 3 (P5b): Protected ARDA BPF map IDs and mmap_file enforcement mode (0=audit default, 1=enforce). */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 64);
    __type(key, __u32);
    __type(value, __u32);
} arda_protected_map_ids SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} arda_mmap_enforce_mode SEC(".maps");

static __always_inline void
arda_emit_audit_event(
    __u64 cgroup_id,
    __u64 generation,
    __u64 inode,
    __u32 dev,
    __u32 hook_source,
    __u32 enforcement_mode,
    __u32 deny_reason,
    __u32 flags
)
{
    __u32 zero = 0;
    __u64 seq = 0;
    __u64 *seq_ptr = bpf_map_lookup_elem(&arda_audit_seq, &zero);
    if (seq_ptr) {
        *seq_ptr += 1;
        seq = *seq_ptr;
    }

    struct arda_audit_event_v1 *ev =
        bpf_ringbuf_reserve(&arda_audit_ringbuf, sizeof(*ev), 0);
    if (!ev) {
        __u64 *loss = bpf_map_lookup_elem(&arda_audit_loss_counters, &zero);
        if (loss)
            *loss += 1;
        return;
    }

    __builtin_memset(ev, 0, sizeof(*ev));
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u64 uid_gid = bpf_get_current_uid_gid();

    ev->ts_boottime_ns = bpf_ktime_get_boot_ns();
    ev->seq = seq;
    ev->cgroup_id = cgroup_id;
    ev->generation = generation;
    ev->inode = inode;
    ev->dev = dev;
    ev->cpu = bpf_get_smp_processor_id();
    ev->pid = (__u32)pid_tgid;
    ev->tgid = (__u32)(pid_tgid >> 32);
    ev->uid = (__u32)uid_gid;
    ev->hook_source = hook_source;
    ev->enforcement_mode = enforcement_mode;
    ev->deny_reason = deny_reason;
    ev->abi_version = ARDA_AUDIT_ABI_VERSION;
    ev->flags = flags;
    bpf_get_current_comm(ev->comm, sizeof(ev->comm));

    bpf_ringbuf_submit(ev, 0);
}

static __always_inline int
foedus_enrolment(__u64 cgroup_id)
{
    struct foedus_enrolment_v1 *enrolment =
        bpf_map_lookup_elem(&foedus_enrolment_map, &cgroup_id);

    if (!enrolment)
        return FOEDUS_ENROL_NONE;
    /* A present but malformed row fails closed; it never un-enrols. */
    if (enrolment->abi_version != FOEDUS_ABI_VERSION ||
        enrolment->flags != FOEDUS_ENROL_ENFORCE_EXEC_TOOL)
        return FOEDUS_ENROL_INVALID;
    return FOEDUS_ENROL_VALID;
}

static __always_inline int
foedus_deny_audit(
    __u64 cgroup_id,
    __u64 generation,
    __u32 reason,
    __u32 hook_source,
    __u64 inode,
    __u32 dev
)
{
    __u32 zero = 0;
    __u32 mode = ARDA_MODE_SCOPED_STRICT;
    __u32 *state = bpf_map_lookup_elem(&arda_state_map, &zero);
    struct foedus_deny_stats_v1 *stats =
        bpf_map_lookup_elem(&foedus_deny_stats, &zero);

    if (state)
        mode = *state;
    if (stats) {
        __sync_fetch_and_add(&stats->count, 1);
        stats->last_cgroup_id = cgroup_id;
        stats->last_generation = generation;
        stats->last_reason = reason;
    }
    arda_emit_audit_event(
        cgroup_id,
        generation,
        inode,
        dev,
        hook_source,
        mode,
        reason,
        ARDA_AUDIT_FLAG_ENFORCED | ARDA_AUDIT_FLAG_FOEDUS_ENROLLED
    );
    return -1; /* -EPERM */
}

static __always_inline int
foedus_is_protected_dentry(struct dentry *dentry, __u64 *out_ino, __u32 *out_dev)
{
    struct foedus_protected_inode_key_v1 pkey;
    struct inode *inode;
    __u32 *protected_flag;

    if (!dentry)
        return 0;
    inode = dentry->d_inode;
    if (!inode || !inode->i_sb)
        return 0;

    __builtin_memset(&pkey, 0, sizeof(pkey));
    pkey.inode = inode->i_ino;
    pkey.dev = inode->i_sb->s_dev;
    protected_flag = bpf_map_lookup_elem(&foedus_protected_inode_map, &pkey);
    if (protected_flag && *protected_flag != 0) {
        *out_ino = pkey.inode;
        *out_dev = pkey.dev;
        return 1;
    }
    return 0;
}

/*
 * GEN18 IMPERIUM CONCORDIAE: Fail-closed kernel-side quorum-state enforcement.
 * Reads loader-owned arda_quorum_state_map[0] (56B struct arda_quorum_state_v1)
 * and loader-populated arda_boot_id_map[0] (16B struct arda_boot_id_v1).
 * Strictly scoped to FOEDUS-enrolled cgroups; non-enrolled system/quorum cgroups
 * never call this helper so quorum recovery can always run.
 */
static __noinline __u32
arda_check_quorum_state_v1(__u64 expected_generation)
{
    __u32 k0 = 0;
    struct arda_boot_id_v1 *b;
    struct arda_quorum_state_v1 *q;
    __u64 now;

    if (expected_generation == 0)
        return FOEDUS_DENY_QUORUM_FAIL_CLOSED;

    b = bpf_map_lookup_elem(&arda_boot_id_map, &k0);
    if (!b || (b->boot_id_lo == 0 && b->boot_id_hi == 0))
        return FOEDUS_DENY_QUORUM_FAIL_CLOSED;

    q = bpf_map_lookup_elem(&arda_quorum_state_map, &k0);
    if (!q)
        return FOEDUS_DENY_QUORUM_FAIL_CLOSED;

    if (q->abi_version != ARDA_QUORUM_ABI_VERSION)
        return FOEDUS_DENY_QUORUM_FAIL_CLOSED;
    if (q->quorum_ok != 1U)
        return FOEDUS_DENY_QUORUM_FAIL_CLOSED;
    if (q->approvals_count < ARDA_QUORUM_MIN_APPROVALS)
        return FOEDUS_DENY_QUORUM_FAIL_CLOSED;
    if (q->active_generation == 0 || q->active_generation != expected_generation)
        return FOEDUS_DENY_QUORUM_FAIL_CLOSED;
    if (q->boot_id_lo != b->boot_id_lo || q->boot_id_hi != b->boot_id_hi)
        return FOEDUS_DENY_QUORUM_FAIL_CLOSED;

    now = bpf_ktime_get_boot_ns();
    if (q->updated_boottime_ns == 0 || q->updated_boottime_ns > now)
        return FOEDUS_DENY_QUORUM_FAIL_CLOSED;
    if (q->expires_boottime_ns <= now)
        return FOEDUS_DENY_QUORUM_FAIL_CLOSED;

    return 0;
}

/*
 * Qualified P3.1E3 admission, unchanged in order and conditions.
 * Called only after CONCORDIA measured + fs-verity + selector admission succeeded
 * for a FOEDUS-enrolled cgroup. Returns 0 to admit, else a FOEDUS_DENY_* reason.
 */
static __always_inline __u32
foedus_enforce_admit_current_task(__u64 cgroup_id, __u64 generation)
{
    struct foedus_projection_key_v1 key;
    struct foedus_projection_value_v1 *projection;
    struct foedus_task_identity_v1 initial;
    struct foedus_task_identity_v1 *stored;
    struct task_struct *task;
    __u64 now;

    __builtin_memset(&key, 0, sizeof(key));
    __builtin_memset(&initial, 0, sizeof(initial));
    key.cgroup_id = cgroup_id;
    key.generation = generation;
    key.principal_id = FOEDUS_PRINCIPAL_SOPHIA;

    projection = bpf_map_lookup_elem(&foedus_projection_map, &key);
    if (!projection)
        return FOEDUS_DENY_NOT_PROJECTED;
    if (projection->abi_version != FOEDUS_ABI_VERSION)
        return FOEDUS_DENY_BAD_PROJECTION;
    if ((projection->flags & FOEDUS_REQUIRED_FLAGS) != FOEDUS_REQUIRED_FLAGS)
        return FOEDUS_DENY_BAD_PROJECTION;
    if (projection->absolute_deny_mask != FOEDUS_ABSOLUTE_DENY_MASK)
        return FOEDUS_DENY_BAD_PROJECTION;
    if (projection->allow_mask & projection->absolute_deny_mask)
        return FOEDUS_DENY_BAD_PROJECTION;
    if (!(projection->allow_mask & FOEDUS_EFFECT_EXEC_TOOL))
        return FOEDUS_DENY_NO_EXEC_TOOL;
    if (projection->deny_mask & FOEDUS_EFFECT_EXEC_TOOL)
        return FOEDUS_DENY_NO_EXEC_TOOL;

    now = bpf_ktime_get_boot_ns();
    if (projection->expires_boottime_ns <= now)
        return FOEDUS_DENY_EXPIRED;

    if (arda_check_quorum_state_v1(generation) != 0)
        return FOEDUS_DENY_QUORUM_FAIL_CLOSED;

    task = bpf_get_current_task_btf();
    if (!task)
        return FOEDUS_DENY_TASK_IDENTITY;

    stored = bpf_task_storage_get(
        &foedus_task_identity_map,
        task,
        &initial,
        BPF_LOCAL_STORAGE_GET_F_CREATE
    );
    if (!stored)
        return FOEDUS_DENY_TASK_IDENTITY;

    stored->magic = FOEDUS_TASK_MAGIC;
    stored->principal_id = FOEDUS_PRINCIPAL_SOPHIA;
    stored->cgroup_id = cgroup_id;
    stored->generation = generation;
    stored->expires_boottime_ns = projection->expires_boottime_ns;
    stored->allow_mask = projection->allow_mask;
    stored->deny_mask = projection->deny_mask;
    stored->absolute_deny_mask = projection->absolute_deny_mask;
    __builtin_memcpy(stored->covenant_sha256, projection->covenant_sha256, 32);
    __builtin_memcpy(stored->policy_sha256, projection->policy_sha256, 32);
    __builtin_memcpy(stored->principal_exec_sha256, projection->principal_exec_sha256, 32);
    __builtin_memcpy(stored->projection_sha256, projection->projection_sha256, 32);

    if (stored->magic != FOEDUS_TASK_MAGIC)
        return FOEDUS_DENY_TASK_IDENTITY;
    if (stored->principal_id != FOEDUS_PRINCIPAL_SOPHIA)
        return FOEDUS_DENY_TASK_IDENTITY;
    if (stored->cgroup_id != cgroup_id || stored->generation != generation)
        return FOEDUS_DENY_TASK_IDENTITY;
    if (stored->expires_boottime_ns <= now)
        return FOEDUS_DENY_TASK_IDENTITY;
    if (stored->absolute_deny_mask != FOEDUS_ABSOLUTE_DENY_MASK)
        return FOEDUS_DENY_TASK_IDENTITY;
    if (stored->allow_mask & stored->absolute_deny_mask)
        return FOEDUS_DENY_TASK_IDENTITY;
    return 0;
}

SEC("lsm/bprm_check_security")
int BPF_PROG(arda_sovereign_ignition, struct linux_binprm *bprm, int ret)
{
    if (ret != 0) return ret;

    struct arda_identity key = {};
    __u32 index = 0;
    __u32 *state = bpf_map_lookup_elem(&arda_state_map, &index);
    __u32 *lockdown = bpf_map_lookup_elem(&arda_lockdown_map, &index);
    struct arda_policy_state *policy_state = bpf_map_lookup_elem(&arda_policy_state_map, &index);
    struct arda_last_deny_event deny_event = {};
    __u64 cgroup_id = 0;
    __u32 deny_reason = 0;
    __u32 audit_flags = ARDA_AUDIT_FLAG_ENFORCED;

    __builtin_memset(&key, 0, sizeof(key));
    __builtin_memset(&deny_event, 0, sizeof(deny_event));

    if (!bprm->file) return 0;

    if (lockdown && *lockdown == ARDA_LOCKDOWN_DENY_ALL) {
        deny_reason = ARDA_DENY_REASON_LOCKDOWN;
        goto veto;
    }
    if (policy_state &&
        (policy_state->projection_flags & ARDA_POLICY_FLAG_REDLINE_TRIGGERED)) {
        deny_reason = ARDA_DENY_REASON_REDLINE;
        goto veto;
    }

    if (!state || *state == ARDA_MODE_AUDIT) {
        return 0;
    }
    key.inode = bprm->file->f_inode->i_ino;
    key.dev = bprm->file->f_inode->i_sb->s_dev;
    cgroup_id = bpf_get_current_cgroup_id();

    if (*state == ARDA_MODE_FSVERITY_STRICT || *state == ARDA_MODE_SCOPED_STRICT) {
        __u64 *active_generation = bpf_map_lookup_elem(&arda_active_generation_map, &cgroup_id);

        if (*state == ARDA_MODE_SCOPED_STRICT && !active_generation) {
            if (foedus_enrolment(cgroup_id) != FOEDUS_ENROL_NONE)
                return foedus_deny_audit(
                    cgroup_id, 0, FOEDUS_DENY_NO_ARDA_SCOPE,
                    ARDA_AUDIT_SRC_BPRM, key.inode, key.dev
                );
            return 0;
        }

        if (!active_generation) {
            deny_reason = ARDA_DENY_REASON_MISSING_ACTIVE_GENERATION;
            goto veto;
        }
        if (*active_generation == 0) {
            deny_reason = ARDA_DENY_REASON_ZERO_ACTIVE_GENERATION;
            goto veto;
        }

        struct arda_measured_exec_key measured_key = {};
        __builtin_memset(&measured_key, 0, sizeof(measured_key));
        measured_key.cgroup_id = cgroup_id;
        measured_key.generation = *active_generation;
        measured_key.inode = key.inode;
        measured_key.dev = key.dev;
        __u32 *is_measured = bpf_map_lookup_elem(&arda_measured_exec_map, &measured_key);
        if (is_measured && *is_measured != 0) {
            int enrolment = foedus_enrolment(cgroup_id);
            if (enrolment == FOEDUS_ENROL_NONE)
                return 0;
            audit_flags |= ARDA_AUDIT_FLAG_FOEDUS_ENROLLED;
            if (enrolment != FOEDUS_ENROL_VALID)
                return foedus_deny_audit(
                    cgroup_id, measured_key.generation, FOEDUS_DENY_BAD_ENROLMENT,
                    ARDA_AUDIT_SRC_BPRM, key.inode, key.dev
                );

            struct arda_digest_buffer *actual = bpf_map_lookup_elem(&arda_dig_work, &index);
            if (!actual) {
                deny_reason = ARDA_DENY_REASON_VERITY_UNAVAILABLE;
                goto veto;
            }
            __builtin_memset(actual, 0, sizeof(*actual));
            struct bpf_dynptr digest_ptr;
            if (bpf_dynptr_from_mem(actual, sizeof(*actual), 0, &digest_ptr) ||
                bpf_get_fsverity_digest(bprm->file, &digest_ptr)) {
                deny_reason = ARDA_DENY_REASON_VERITY_UNAVAILABLE;
                goto veto;
            }
            if (!((actual->algorithm == 1 && actual->size == 32) ||
                  (actual->algorithm == 2 && actual->size == 64))) {
                deny_reason = ARDA_DENY_REASON_VERITY_UNAVAILABLE;
                goto veto;
            }
            struct arda_verity_identity_key digest_key;
            __builtin_memset(&digest_key, 0, sizeof(digest_key));
            digest_key.cgroup_id = cgroup_id;
            digest_key.generation = measured_key.generation;
            digest_key.algorithm_id = actual->algorithm;
            digest_key.digest_size = actual->size;
            __builtin_memcpy(digest_key.digest, actual->digest, 64);
            __u32 *digest_allowed = bpf_map_lookup_elem(&arda_verity_identity_map, &digest_key);
            if (digest_allowed && *digest_allowed != 0) {
                __u64 *current = bpf_map_lookup_elem(&arda_active_generation_map, &cgroup_id);
                if (current && *current == measured_key.generation) {
                    __u32 foedus_reason = foedus_enforce_admit_current_task(cgroup_id, measured_key.generation);
                    if (foedus_reason != 0)
                        return foedus_deny_audit(
                            cgroup_id, measured_key.generation, foedus_reason,
                            ARDA_AUDIT_SRC_BPRM, key.inode, key.dev
                        );
                    return 0;
                }
                deny_reason = ARDA_DENY_REASON_SELECTOR_CHANGED;
                goto veto;
            }
            deny_reason = ARDA_DENY_REASON_VERITY_DIGEST_MISS;
            goto veto;
        }
        deny_reason = ARDA_DENY_REASON_MEASURED_EXEC_MISS;
        goto veto;
    }
    if (*state != ARDA_MODE_LEGACY_INODE) {
        deny_reason = ARDA_DENY_REASON_INVALID_MODE;
        goto veto;
    }

    __u32 *is_harmonic = bpf_map_lookup_elem(&arda_harmony_map, &key);
    if (is_harmonic && *is_harmonic != 0) {
        return 0;
    }
    deny_reason = ARDA_DENY_REASON_HARMONY_MISS;

veto:
    {
        __u64 *deny_count = bpf_map_lookup_elem(&arda_deny_count, &index);
        if (deny_count) {
            __sync_fetch_and_add(deny_count, 1);
        }
        deny_event.cgroup_id = cgroup_id;
        deny_event.active_generation = 0;
        if (state && (*state == ARDA_MODE_FSVERITY_STRICT ||
                       *state == ARDA_MODE_SCOPED_STRICT) && cgroup_id != 0) {
            __u64 *active_generation = bpf_map_lookup_elem(&arda_active_generation_map, &cgroup_id);
            if (active_generation) {
                deny_event.active_generation = *active_generation;
            }
        }
        deny_event.inode = key.inode;
        deny_event.dev = key.dev;
        deny_event.enforcement_mode = state ? *state : ARDA_MODE_AUDIT;
        deny_event.deny_reason = deny_reason;
        bpf_map_update_elem(&arda_last_deny_event_map, &index, &deny_event, BPF_ANY);

        arda_emit_audit_event(
            cgroup_id,
            deny_event.active_generation,
            key.inode,
            key.dev,
            ARDA_AUDIT_SRC_BPRM,
            deny_event.enforcement_mode,
            deny_reason,
            audit_flags
        );
        return -1; /* -EPERM */
    }
}

SEC("lsm/file_open")
int BPF_PROG(
    foedus_file_open_enforce,
    struct file *file,
    int ret
)
{
    struct foedus_projection_key_v1 key;
    struct foedus_projection_value_v1 *projection;
    struct foedus_protected_inode_key_v1 pkey;
    struct inode *inode;
    __u64 cgroup_id;
    __u64 generation;
    __u64 *active_generation;
    __u32 *protected_flag;
    __u32 mode;
    __u64 wbits;
    __u64 ino = 0;
    __u32 dev = 0;
    int enrolment;
    int is_write;
    int is_protected = 0;

    if (ret != 0)
        return ret;
    if (!file)
        return ret;

    /* GEN17 fast path: only FOEDUS-enrolled cgroups are subject to file_open enforcement. */
    cgroup_id = bpf_get_current_cgroup_id();
    enrolment = foedus_enrolment(cgroup_id);
    if (enrolment == FOEDUS_ENROL_NONE)
        return ret;

    inode = file->f_inode;
    if (inode) {
        ino = inode->i_ino;
        if (inode->i_sb)
            dev = inode->i_sb->s_dev;
    }

    if (enrolment != FOEDUS_ENROL_VALID)
        return foedus_deny_audit(cgroup_id, 0, FOEDUS_DENY_BAD_ENROLMENT, ARDA_AUDIT_SRC_FILE_OPEN, ino, dev);

    active_generation = bpf_map_lookup_elem(&arda_active_generation_map, &cgroup_id);
    if (!active_generation || *active_generation == 0)
        return foedus_deny_audit(cgroup_id, 0, FOEDUS_DENY_NO_ARDA_SCOPE, ARDA_AUDIT_SRC_FILE_OPEN, ino, dev);
    generation = *active_generation;

    __builtin_memset(&key, 0, sizeof(key));
    key.cgroup_id = cgroup_id;
    key.generation = generation;
    key.principal_id = FOEDUS_PRINCIPAL_SOPHIA;
    projection = bpf_map_lookup_elem(&foedus_projection_map, &key);
    if (!projection)
        return foedus_deny_audit(cgroup_id, generation, FOEDUS_DENY_NOT_PROJECTED, ARDA_AUDIT_SRC_FILE_OPEN, ino, dev);
    if (projection->abi_version != FOEDUS_ABI_VERSION)
        return foedus_deny_audit(cgroup_id, generation, FOEDUS_DENY_BAD_PROJECTION, ARDA_AUDIT_SRC_FILE_OPEN, ino, dev);
    if ((projection->flags & FOEDUS_REQUIRED_FLAGS) != FOEDUS_REQUIRED_FLAGS)
        return foedus_deny_audit(cgroup_id, generation, FOEDUS_DENY_BAD_PROJECTION, ARDA_AUDIT_SRC_FILE_OPEN, ino, dev);
    if (projection->absolute_deny_mask != FOEDUS_ABSOLUTE_DENY_MASK)
        return foedus_deny_audit(cgroup_id, generation, FOEDUS_DENY_BAD_PROJECTION, ARDA_AUDIT_SRC_FILE_OPEN, ino, dev);
    if (projection->allow_mask & projection->absolute_deny_mask)
        return foedus_deny_audit(cgroup_id, generation, FOEDUS_DENY_BAD_PROJECTION, ARDA_AUDIT_SRC_FILE_OPEN, ino, dev);
    if (projection->expires_boottime_ns <= bpf_ktime_get_boot_ns())
        return foedus_deny_audit(cgroup_id, generation, FOEDUS_DENY_EXPIRED, ARDA_AUDIT_SRC_FILE_OPEN, ino, dev);
    if (arda_check_quorum_state_v1(generation) != 0)
        return foedus_deny_audit(cgroup_id, generation, FOEDUS_DENY_QUORUM_FAIL_CLOSED, ARDA_AUDIT_SRC_FILE_OPEN, ino, dev);

    if (!inode)
        return foedus_deny_audit(cgroup_id, generation, FOEDUS_DENY_BAD_PROJECTION, ARDA_AUDIT_SRC_FILE_OPEN, 0, 0);

    is_write = (file->f_mode & FOEDUS_FMODE_WRITE) ||
               (file->f_flags & FOEDUS_O_ACCMODE) == FOEDUS_O_WRONLY ||
               (file->f_flags & FOEDUS_O_ACCMODE) == FOEDUS_O_RDWR;

    if (inode->i_sb) {
        __builtin_memset(&pkey, 0, sizeof(pkey));
        pkey.inode = ino;
        pkey.dev = dev;
        protected_flag = bpf_map_lookup_elem(&foedus_protected_inode_map, &pkey);
        if (protected_flag && *protected_flag != 0)
            is_protected = 1;
    }
    if (is_protected) {
        if (is_write)
            return foedus_deny_audit(cgroup_id, generation, FOEDUS_DENY_PROTECTED_INODE, ARDA_AUDIT_SRC_FILE_OPEN, ino, dev);
        if (!(projection->allow_mask & FOEDUS_EFFECT_READ_PROTECTED) ||
            (projection->deny_mask & FOEDUS_EFFECT_READ_PROTECTED))
            return foedus_deny_audit(cgroup_id, generation, FOEDUS_DENY_PROTECTED_INODE, ARDA_AUDIT_SRC_FILE_OPEN, ino, dev);
        return ret;
    }

    mode = inode->i_mode & FOEDUS_S_IFMT;
    if (mode != FOEDUS_S_IFREG && mode != FOEDUS_S_IFDIR)
        return ret;

    if (is_write) {
        wbits = FOEDUS_EFFECT_WRITE_OWN_MEMORY | FOEDUS_EFFECT_WRITE_SHARED_DATA;
        if ((projection->allow_mask & wbits) && ((projection->allow_mask & wbits) & ~(projection->deny_mask & wbits)))
            return ret;
        return foedus_deny_audit(cgroup_id, generation, FOEDUS_DENY_NO_WRITE, ARDA_AUDIT_SRC_FILE_OPEN, ino, dev);
    }
    if (!(projection->allow_mask & FOEDUS_EFFECT_READ_PUBLIC) ||
        (projection->deny_mask & FOEDUS_EFFECT_READ_PUBLIC))
        return foedus_deny_audit(cgroup_id, generation, FOEDUS_DENY_NO_READ, ARDA_AUDIT_SRC_FILE_OPEN, ino, dev);
    return ret;
}

/*
 * GEN18 Wave 1 (P5a): Protected-inode unlink guard.
 * Strictly scoped to FOEDUS-enrolled cgroups; non-enrolled cgroups (including system.slice)
 * return the inherited LSM result immediately with zero map lookups beyond foedus_enrolment_map.
 */
SEC("lsm/inode_unlink")
int BPF_PROG(
    foedus_inode_unlink_enforce,
    struct inode *dir,
    struct dentry *dentry,
    int ret
)
{
    __u64 cgroup_id;
    __u64 generation = 0;
    __u64 *active_generation;
    __u64 ino = 0;
    __u32 dev = 0;
    int enrolment;

    if (ret != 0)
        return ret;

    cgroup_id = bpf_get_current_cgroup_id();
    enrolment = foedus_enrolment(cgroup_id);
    if (enrolment == FOEDUS_ENROL_NONE)
        return ret;

    active_generation = bpf_map_lookup_elem(&arda_active_generation_map, &cgroup_id);
    if (active_generation)
        generation = *active_generation;

    if (enrolment != FOEDUS_ENROL_VALID) {
        if (dentry && dentry->d_inode) {
            ino = dentry->d_inode->i_ino;
            if (dentry->d_inode->i_sb)
                dev = dentry->d_inode->i_sb->s_dev;
        }
        return foedus_deny_audit(
            cgroup_id, generation, FOEDUS_DENY_BAD_ENROLMENT,
            ARDA_AUDIT_SRC_INODE_UNLINK, ino, dev
        );
    }

    if (foedus_is_protected_dentry(dentry, &ino, &dev)) {
        return foedus_deny_audit(
            cgroup_id, generation, FOEDUS_DENY_UNLINK_PROTECTED,
            ARDA_AUDIT_SRC_INODE_UNLINK, ino, dev
        );
    }
    return ret;
}

/*
 * GEN18 Wave 1 (P5a): Protected-inode rename guard.
 * Blocks both renaming a protected file (old_dentry) and atomically overwriting a protected
 * target via rename (new_dentry) from any FOEDUS-enrolled cgroup.
 */
SEC("lsm/inode_rename")
int BPF_PROG(
    foedus_inode_rename_enforce,
    struct inode *old_dir,
    struct dentry *old_dentry,
    struct inode *new_dir,
    struct dentry *new_dentry,
    int ret
)
{
    __u64 cgroup_id;
    __u64 generation = 0;
    __u64 *active_generation;
    __u64 ino = 0;
    __u32 dev = 0;
    int enrolment;

    if (ret != 0)
        return ret;

    cgroup_id = bpf_get_current_cgroup_id();
    enrolment = foedus_enrolment(cgroup_id);
    if (enrolment == FOEDUS_ENROL_NONE)
        return ret;

    active_generation = bpf_map_lookup_elem(&arda_active_generation_map, &cgroup_id);
    if (active_generation)
        generation = *active_generation;

    if (enrolment != FOEDUS_ENROL_VALID) {
        if (old_dentry && old_dentry->d_inode) {
            ino = old_dentry->d_inode->i_ino;
            if (old_dentry->d_inode->i_sb)
                dev = old_dentry->d_inode->i_sb->s_dev;
        }
        return foedus_deny_audit(
            cgroup_id, generation, FOEDUS_DENY_BAD_ENROLMENT,
            ARDA_AUDIT_SRC_INODE_RENAME, ino, dev
        );
    }

    if (foedus_is_protected_dentry(old_dentry, &ino, &dev)) {
        return foedus_deny_audit(
            cgroup_id, generation, FOEDUS_DENY_RENAME_PROTECTED,
            ARDA_AUDIT_SRC_INODE_RENAME, ino, dev
        );
    }
    if (foedus_is_protected_dentry(new_dentry, &ino, &dev)) {
        return foedus_deny_audit(
            cgroup_id, generation, FOEDUS_DENY_RENAME_PROTECTED,
            ARDA_AUDIT_SRC_INODE_RENAME, ino, dev
        );
    }
    return ret;
}

/*
 * GEN18 Wave 3 (P5b): File-backed PROT_EXEC mmap guard.
 * Preserves ALL anonymous JITs (file == NULL -> immediate allow) for Python/V8/CUDA/PyTorch.
 * Strictly scoped to FOEDUS-enrolled cgroups; defaults to audit mode (arda_mmap_enforce_mode[0] == 0).
 */
SEC("lsm/mmap_file")
int BPF_PROG(
    foedus_mmap_file_guard,
    struct file *file,
    unsigned long reqprot,
    unsigned long prot,
    unsigned long flags,
    int ret
)
{
    __u32 index = 0;
    __u64 cgroup_id;
    __u64 generation = 0;
    __u64 *active_generation;
    __u64 ino = 0;
    __u32 dev = 0;
    int enrolment;

    if (ret != 0)
        return ret;
    /* NT-06 invariant: anonymous PROT_EXEC mappings (JITs) are NEVER blocked. */
    if (!file)
        return ret;
    if (!(prot & FOEDUS_PROT_EXEC))
        return ret;

    cgroup_id = bpf_get_current_cgroup_id();
    enrolment = foedus_enrolment(cgroup_id);
    if (enrolment == FOEDUS_ENROL_NONE)
        return ret;

    if (file->f_inode) {
        ino = file->f_inode->i_ino;
        if (file->f_inode->i_sb)
            dev = file->f_inode->i_sb->s_dev;
    }

    active_generation = bpf_map_lookup_elem(&arda_active_generation_map, &cgroup_id);
    if (active_generation)
        generation = *active_generation;

    if (enrolment == FOEDUS_ENROL_VALID && generation != 0) {
        struct arda_digest_buffer *actual = bpf_map_lookup_elem(&arda_dig_work, &index);
        if (actual) {
            __builtin_memset(actual, 0, sizeof(*actual));
            struct bpf_dynptr digest_ptr;
            if (!bpf_dynptr_from_mem(actual, sizeof(*actual), 0, &digest_ptr) &&
                !bpf_get_fsverity_digest(file, &digest_ptr) &&
                ((actual->algorithm == 1 && actual->size == 32) ||
                 (actual->algorithm == 2 && actual->size == 64))) {
                struct arda_verity_identity_key digest_key;
                __builtin_memset(&digest_key, 0, sizeof(digest_key));
                digest_key.cgroup_id = cgroup_id;
                digest_key.generation = generation;
                digest_key.algorithm_id = actual->algorithm;
                digest_key.digest_size = actual->size;
                __builtin_memcpy(digest_key.digest, actual->digest, 64);
                __u32 *digest_allowed = bpf_map_lookup_elem(&arda_verity_identity_map, &digest_key);
                if (digest_allowed && *digest_allowed != 0)
                    return ret;
            }
        }
    }

    __u32 *enforce = bpf_map_lookup_elem(&arda_mmap_enforce_mode, &index);
    if (enforce && *enforce == 1U) {
        return foedus_deny_audit(
            cgroup_id, generation, FOEDUS_DENY_MMAP_UNMEASURED,
            ARDA_AUDIT_SRC_MMAP_FILE, ino, dev
        );
    }

    /* Default audit mode (0): stream 96B audit event with enforced=0 and allow. */
    arda_emit_audit_event(
        cgroup_id,
        generation,
        ino,
        dev,
        ARDA_AUDIT_SRC_MMAP_FILE,
        0U,
        FOEDUS_DENY_MMAP_UNMEASURED,
        ARDA_AUDIT_FLAG_FOEDUS_ENROLLED
    );
    return ret;
}

/*
 * GEN18 Wave 3 (P5b): BPF syscall guard protecting ARDA pinned maps and blocking
 * unauthorized BPF map mutations or program loads from FOEDUS-enrolled cgroups.
 * Non-enrolled cgroups (system.slice, operator bpftool) exit immediately on enrolment check.
 */
SEC("lsm/bpf")
int BPF_PROG(
    foedus_bpf_map_guard,
    int cmd,
    union bpf_attr *attr,
    unsigned int size,
    int ret
)
{
    __u64 cgroup_id;
    __u64 generation = 0;
    __u64 *active_generation;
    int enrolment;

    if (ret != 0)
        return ret;

    cgroup_id = bpf_get_current_cgroup_id();
    enrolment = foedus_enrolment(cgroup_id);
    if (enrolment == FOEDUS_ENROL_NONE)
        return ret;

    active_generation = bpf_map_lookup_elem(&arda_active_generation_map, &cgroup_id);
    if (active_generation)
        generation = *active_generation;

    if (cmd == FOEDUS_BPF_CMD_MAP_GET_FD_BY_ID && attr) {
        __u32 target_id = 0;
        bpf_probe_read_kernel(&target_id, sizeof(target_id), &attr->map_id);
        __u32 *is_protected = bpf_map_lookup_elem(&arda_protected_map_ids, &target_id);
        if (is_protected && *is_protected != 0) {
            return foedus_deny_audit(
                cgroup_id, generation, FOEDUS_DENY_BPF_MAP_MUTATION,
                ARDA_AUDIT_SRC_BPF_SYSCALL, (__u64)target_id, (__u32)cmd
            );
        }
        return ret;
    }

    if (cmd == FOEDUS_BPF_CMD_MAP_UPDATE_ELEM ||
        cmd == FOEDUS_BPF_CMD_MAP_DELETE_ELEM ||
        cmd == FOEDUS_BPF_CMD_MAP_UPDATE_BATCH ||
        cmd == FOEDUS_BPF_CMD_MAP_DELETE_BATCH ||
        cmd == FOEDUS_BPF_CMD_MAP_FREEZE ||
        cmd == FOEDUS_BPF_CMD_PROG_LOAD ||
        cmd == FOEDUS_BPF_CMD_LINK_CREATE ||
        cmd == FOEDUS_BPF_CMD_LINK_UPDATE) {
        return foedus_deny_audit(
            cgroup_id, generation, FOEDUS_DENY_BPF_MAP_MUTATION,
            ARDA_AUDIT_SRC_BPF_SYSCALL, (__u64)cmd, size
        );
    }
    return ret;
}

char LICENSE[] SEC("license") = "GPL";
