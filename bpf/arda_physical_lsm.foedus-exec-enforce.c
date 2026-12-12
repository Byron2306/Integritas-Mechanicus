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

#define ARDA_DENY_REASON_VERITY_UNAVAILABLE 8
#define ARDA_DENY_REASON_VERITY_DIGEST_MISS 9
#define ARDA_DENY_REASON_SELECTOR_CHANGED 10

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


/* ============================================================
 * FOEDUS SEMANTICUM · RING-0 ABI v1
 *
 * P3.1B status:
 *   - admission carrier only
 *   - runtime audit consumer only
 *   - NO new denial path
 *   - NO production authority implied
 * ============================================================ */

#define FOEDUS_ABI_VERSION              1U
#define FOEDUS_PRINCIPAL_SOPHIA         1ULL

#define FOEDUS_FLAG_SEALED              (1U << 0)
#define FOEDUS_FLAG_MANDOS_VALID        (1U << 1)
#define FOEDUS_FLAG_AUTHORITY_VALID     (1U << 2)

#define FOEDUS_REQUIRED_FLAGS           7U

#define FOEDUS_ABSOLUTE_DENY_MASK       0x000000000002f800ULL

#define FOEDUS_TASK_MAGIC               0x464f454455533031ULL


/*
 * Must remain byte-identical to:
 *
 *   P1.3 KEY_STRUCT = "<QQQ"
 *
 * Size: 24 bytes
 */
struct foedus_projection_key_v1 {
    __u64 cgroup_id;
    __u64 generation;
    __u64 principal_id;
};


/*
 * Must remain byte-identical to:
 *
 *   P1.3 VALUE_STRUCT
 *   "<IIQQQQQQ32s32s32s32s32s32s"
 *
 * Size: 248 bytes
 */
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


/*
 * Task-local constitutional identity.
 *
 * Created only after existing CONCORDIA strict admission
 * has already proven measured execution + fs-verity +
 * active generation.
 */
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


_Static_assert(
    sizeof(struct foedus_projection_key_v1) == 24,
    "foedus projection key ABI drift"
);

_Static_assert(
    sizeof(struct foedus_projection_value_v1) == 248,
    "foedus projection value ABI drift"
);

_Static_assert(
    sizeof(struct foedus_task_identity_v1) == 192,
    "foedus task identity ABI drift"
);


/*
 * Userspace projector target.
 *
 * P3.1B does not populate this map.
 */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 8192);

    __type(
        key,
        struct foedus_projection_key_v1
    );

    __type(
        value,
        struct foedus_projection_value_v1
    );

} foedus_projection_map SEC(".maps");


/*
 * Kernel-private inherited principal identity.
 */
struct {
    __uint(type, BPF_MAP_TYPE_TASK_STORAGE);

    __uint(
        map_flags,
        BPF_F_NO_PREALLOC
    );

    __type(key, int);

    __type(
        value,
        struct foedus_task_identity_v1
    );

} foedus_task_identity_map SEC(".maps");


/*
 * P3.1E3 QUALIFICATION-ONLY PHYSICAL AUTHORITY.
 *
 * This helper is called ONLY after existing CONCORDIA
 * strict admission has already succeeded.
 *
 * In the selected qualification cgroup, successful exec now
 * additionally requires a valid Foedus projection granting
 * EXEC_TOOL.
 *
 * Any failure returns -EPERM to the bprm hook.
 *
 * Outside the qualification cgroup this helper is never called.
 */

#define FOEDUS_EFFECT_EXEC_TOOL          (1ULL << 6)

static __always_inline int
foedus_enforce_admit_current_task(
    __u64 cgroup_id,
    __u64 generation
)
{
    struct foedus_projection_key_v1 key = {};
    struct foedus_projection_value_v1 *projection;

    struct foedus_task_identity_v1 initial = {};
    struct foedus_task_identity_v1 *stored;

    struct task_struct *task;

    __u64 now;

    key.cgroup_id = cgroup_id;
    key.generation = generation;
    key.principal_id = FOEDUS_PRINCIPAL_SOPHIA;

    projection = bpf_map_lookup_elem(
        &foedus_projection_map,
        &key
    );

    /*
     * No lawful projection means no constitutional authority.
     */
    if (!projection)
        return -1;

    if (
        projection->abi_version
        != FOEDUS_ABI_VERSION
    )
        return -1;

    if (
        (projection->flags & FOEDUS_REQUIRED_FLAGS)
        != FOEDUS_REQUIRED_FLAGS
    )
        return -1;

    if (
        projection->absolute_deny_mask
        != FOEDUS_ABSOLUTE_DENY_MASK
    )
        return -1;

    if (
        projection->allow_mask
        & projection->absolute_deny_mask
    )
        return -1;

    /*
     * First physically enforced Foedus capability:
     *
     * EXEC_TOOL = bit 6.
     */
    if (
        !(projection->allow_mask
          & FOEDUS_EFFECT_EXEC_TOOL)
    )
        return -1;

    if (
        projection->deny_mask
        & FOEDUS_EFFECT_EXEC_TOOL
    )
        return -1;

    now = bpf_ktime_get_boot_ns();

    if (
        projection->expires_boottime_ns
        <= now
    )
        return -1;

    task = bpf_get_current_task_btf();

    if (!task)
        return -1;

    /*
     * Exec replaces authority inherited from the previous image.
     */
    bpf_task_storage_delete(
        &foedus_task_identity_map,
        task
    );

    initial.magic =
        FOEDUS_TASK_MAGIC;

    initial.principal_id =
        FOEDUS_PRINCIPAL_SOPHIA;

    initial.cgroup_id =
        cgroup_id;

    initial.generation =
        generation;

    initial.expires_boottime_ns =
        projection->expires_boottime_ns;

    initial.allow_mask =
        projection->allow_mask;

    initial.deny_mask =
        projection->deny_mask;

    initial.absolute_deny_mask =
        projection->absolute_deny_mask;

    __builtin_memcpy(
        initial.covenant_sha256,
        projection->covenant_sha256,
        32
    );

    __builtin_memcpy(
        initial.policy_sha256,
        projection->policy_sha256,
        32
    );

    __builtin_memcpy(
        initial.principal_exec_sha256,
        projection->principal_exec_sha256,
        32
    );

    __builtin_memcpy(
        initial.projection_sha256,
        projection->projection_sha256,
        32
    );

    stored = bpf_task_storage_get(
        &foedus_task_identity_map,
        task,
        &initial,
        BPF_LOCAL_STORAGE_GET_F_CREATE
    );

    if (!stored)
        return -1;

    /*
     * Verify the materialized task-local constitutional identity.
     */
    if (
        stored->magic
        != FOEDUS_TASK_MAGIC
    )
        return -1;

    if (
        stored->principal_id
        != FOEDUS_PRINCIPAL_SOPHIA
    )
        return -1;

    if (
        stored->cgroup_id
        != cgroup_id
    )
        return -1;

    if (
        stored->generation
        != generation
    )
        return -1;

    if (
        stored->expires_boottime_ns
        <= now
    )
        return -1;

    if (
        !(stored->allow_mask
          & FOEDUS_EFFECT_EXEC_TOOL)
    )
        return -1;

    if (
        stored->deny_mask
        & FOEDUS_EFFECT_EXEC_TOOL
    )
        return -1;

    if (
        stored->absolute_deny_mask
        != FOEDUS_ABSOLUTE_DENY_MASK
    )
        return -1;

    if (
        stored->allow_mask
        & stored->absolute_deny_mask
    )
        return -1;

    return 0;
}


/* ============================================================
 * P3.1E QUALIFICATION SAFETY GATE
 *
 * This map exists ONLY in the qualification sibling.
 *
 * Every LSM hook returns the inherited result unless the
 * current cgroup exactly matches the configured test cgroup.
 * ============================================================ */

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);

    __type(key, __u32);
    __type(value, __u64);

} foedus_qualification_cgroup_map SEC(".maps");


static __always_inline int
foedus_qualification_cgroup_selected(void)
{
    __u32 zero = 0;

    __u64 *selected;

    __u64 current =
        bpf_get_current_cgroup_id();

    selected = bpf_map_lookup_elem(
        &foedus_qualification_cgroup_map,
        &zero
    );

    if (!selected)
        return 0;

    if (*selected == 0)
        return 0;

    if (*selected != current)
        return 0;

    return 1;
}


SEC("lsm/bprm_check_security")
int BPF_PROG(arda_sovereign_ignition, struct linux_binprm *bprm, int ret)
{
    if (ret != 0) return ret;

    /* P3.1E qualification containment. */
    if (!foedus_qualification_cgroup_selected())
        return ret;

    struct arda_identity key = {};
    __u32 index = 0;
    __u32 *state = bpf_map_lookup_elem(&arda_state_map, &index);
    __u32 *lockdown = bpf_map_lookup_elem(&arda_lockdown_map, &index);
    struct arda_policy_state *policy_state = bpf_map_lookup_elem(&arda_policy_state_map, &index);
    struct arda_last_deny_event deny_event = {};
    __u64 cgroup_id = 0;
    __u32 deny_reason = 0;

    if (!bprm->file) return 0;

    if (lockdown && *lockdown == ARDA_LOCKDOWN_DENY_ALL) {
        deny_reason = ARDA_DENY_REASON_LOCKDOWN;
        goto veto;
    }
    /*
     * REDLINE_PRESENT records that constitutional redline rules exist.
     * It is metadata and must coexist with strict measured execution.
     *
     * REDLINE_TRIGGERED is the fail-closed runtime emergency condition.
     * Only an explicitly triggered redline may veto execution here.
     */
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

        // Scoped mode only enforces explicitly enrolled cgroups.
        if (*state == ARDA_MODE_SCOPED_STRICT && !active_generation)
            return 0;

        if (!active_generation) {
            deny_reason = ARDA_DENY_REASON_MISSING_ACTIVE_GENERATION;
            goto veto;
        }
        if (*active_generation == 0) {
            deny_reason = ARDA_DENY_REASON_ZERO_ACTIVE_GENERATION;
            goto veto;
        }

        struct arda_measured_exec_key measured_key = {};
        measured_key.cgroup_id = cgroup_id;
        measured_key.generation = *active_generation;
        measured_key.inode = key.inode;
        measured_key.dev = key.dev;
        __u32 *is_measured = bpf_map_lookup_elem(&arda_measured_exec_map, &measured_key);
        if (is_measured && *is_measured != 0) {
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
            struct arda_verity_identity_key digest_key = {};
            digest_key.cgroup_id = cgroup_id;
            digest_key.generation = measured_key.generation;
            digest_key.algorithm_id = actual->algorithm;
            digest_key.digest_size = actual->size;
            __builtin_memcpy(digest_key.digest, actual->digest, 64);
            __u32 *digest_allowed = bpf_map_lookup_elem(&arda_verity_identity_map, &digest_key);
            if (digest_allowed && *digest_allowed != 0) {
                __u64 *current = bpf_map_lookup_elem(&arda_active_generation_map, &cgroup_id);
                if (current && *current == measured_key.generation) {
                    /*
                     * Existing CONCORDIA admission has succeeded.
                     *
                     * P3.1E3 now requires lawful Foedus EXEC_TOOL
                     * authority before this selected qualification
                     * cgroup may complete exec.
                     */
                    if (
                        foedus_enforce_admit_current_task(
                            cgroup_id,
                            measured_key.generation
                        ) != 0
                    )
                        return -1; /* -EPERM */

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
        return -1; // -EPERM
    }
}



/*
 * P3.1B runtime carrier consumer.
 *
 * AUDIT ONLY:
 * every path returns the inherited LSM result.
 */
SEC("lsm/file_open")
int BPF_PROG(
    foedus_file_open_audit,
    struct file *file,
    int ret
)
{
    struct task_struct *task;
    struct foedus_task_identity_v1 *identity;

    __u64 cgroup_id;
    __u64 now;

    if (ret != 0)
        return ret;

    /* P3.1E qualification containment. */
    if (!foedus_qualification_cgroup_selected())
        return ret;

    task = bpf_get_current_task_btf();

    if (!task)
        return ret;

    identity = bpf_task_storage_get(
        &foedus_task_identity_map,
        task,
        0,
        0
    );

    if (!identity)
        return ret;

    cgroup_id =
        bpf_get_current_cgroup_id();

    now =
        bpf_ktime_get_boot_ns();

    /*
     * P3.1B observes these invariants only.
     * No failure becomes -EPERM yet.
     */
    if (
        identity->magic
        != FOEDUS_TASK_MAGIC
    )
        return ret;

    if (
        identity->principal_id
        != FOEDUS_PRINCIPAL_SOPHIA
    )
        return ret;

    if (
        identity->cgroup_id
        != cgroup_id
    )
        return ret;

    if (
        identity->expires_boottime_ns
        <= now
    )
        return ret;

    if (
        identity->allow_mask
        & identity->absolute_deny_mask
    )
        return ret;

    {
        volatile __u64 sink;

        sink =
            identity->generation ^
            identity->allow_mask ^
            identity->deny_mask ^
            identity->absolute_deny_mask;

        (void)sink;
    }

    return ret;
}


char LICENSE[] SEC("license") = "GPL";
