#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define ARDA_MODE_AUDIT 0
#define ARDA_MODE_LEGACY_INODE 1
#define ARDA_MODE_FSVERITY_STRICT 2
#define ARDA_LOCKDOWN_DISABLED 0
#define ARDA_LOCKDOWN_DENY_ALL 1
#define ARDA_POLICY_FLAG_REDLINE 1
#define ARDA_DENY_REASON_LOCKDOWN 1
#define ARDA_DENY_REASON_REDLINE 2
#define ARDA_DENY_REASON_MISSING_ACTIVE_GENERATION 3
#define ARDA_DENY_REASON_ZERO_ACTIVE_GENERATION 4
#define ARDA_DENY_REASON_MEASURED_EXEC_MISS 5
#define ARDA_DENY_REASON_INVALID_MODE 6
#define ARDA_DENY_REASON_HARMONY_MISS 7
#define ARDA_DENY_REASON_FSVERITY_NOT_ENABLED 8
#define ARDA_DENY_REASON_LOCKDOWN_WRITE 9
#define ARDA_DENY_REASON_LOCKDOWN_CONNECT 10
#define ARDA_MAY_WRITE 0x00000002
/* FS_VERITY_FL (include/linux/fs.h): inode has fs-verity enabled, so its
 * contents are immutable and hash-verified by the kernel against the
 * Merkle root measured at enrolment. Strict mode requires this flag:
 * without it, an enrolled inode could be modified in place after
 * projection (same inode/dev) and still pass the map check. */
#define ARDA_FS_VERITY_FL 0x00200000U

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

struct arda_audit_event {
    __u64 ts_ns;
    __u32 pid_tgid;
    __u32 deny_reason;
    __u64 inode;
    __u32 dev;
    __u32 enforcement_mode;
    char comm[16];
};

/* Structured deny telemetry (Tetragon-style ring-buffer events).
 * Best-effort: ring-buffer full => event dropped, deny still enforced.
 * Userspace consumers account loss via reserve failures (see the gen18
 * audit-ringbuf consumer schema: arda.audit.ringbuf-event.v1). */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} arda_events SEC(".maps");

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
    __uint(max_entries, 4096);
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
    __uint(max_entries, 4096);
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

static __always_inline void arda_emit_deny(struct arda_last_deny_event *ev, __u32 deny_reason)
{
    struct arda_audit_event *event = bpf_ringbuf_reserve(&arda_events, sizeof(*event), 0);
    if (!event)
        return;
    __builtin_memset(event, 0, sizeof(*event));
    event->ts_ns = bpf_ktime_get_boottime_ns();
    event->pid_tgid = bpf_get_current_pid_tgid();
    event->deny_reason = deny_reason;
    event->inode = ev->inode;
    event->dev = ev->dev;
    event->enforcement_mode = ev->enforcement_mode;
    bpf_get_current_comm(event->comm, sizeof(event->comm));
    bpf_ringbuf_submit(event, 0);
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

    if (!bprm->file) return 0;

    if (lockdown && *lockdown == ARDA_LOCKDOWN_DENY_ALL) {
        deny_reason = ARDA_DENY_REASON_LOCKDOWN;
        goto veto;
    }
    if (policy_state && (policy_state->projection_flags & ARDA_POLICY_FLAG_REDLINE)) {
        if (policy_state->redline_rule_count > 0 && (!state || *state != ARDA_MODE_AUDIT)) {
            deny_reason = ARDA_DENY_REASON_REDLINE;
            goto veto;
        }
    }

    if (!state || *state == ARDA_MODE_AUDIT) {
        return 0;
    }
    key.inode = bprm->file->f_inode->i_ino;
    key.dev = bprm->file->f_inode->i_sb->s_dev;
    cgroup_id = bpf_get_current_cgroup_id();

    if (*state == ARDA_MODE_FSVERITY_STRICT) {
        if (!(bprm->file->f_inode->i_flags & ARDA_FS_VERITY_FL)) {
            deny_reason = ARDA_DENY_REASON_FSVERITY_NOT_ENABLED;
            goto veto;
        }
        __u64 *active_generation = bpf_map_lookup_elem(&arda_active_generation_map, &cgroup_id);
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
            return 0;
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
        if (state && *state == ARDA_MODE_FSVERITY_STRICT && cgroup_id != 0) {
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
        arda_emit_deny(&deny_event, deny_reason);
        return -1; // -EPERM
    }
}


/* KubeArmor-style default-posture enforcement (Block posture):
 * in lockdown, writes and outbound connects are denied kernel-side.
 * Per-workload path/protocol rules live in userspace
 * (services/kubearmor_policy.py) and the TracingPolicy plane; these
 * hooks enforce the hard posture floor that cannot be bypassed by a
 * compromised userspace evaluator. Hook signatures match
 * security_file_permission / security_socket_connect in vmlinux.h. */
SEC("lsm/file_permission")
int BPF_PROG(arda_file_permission, struct file *file, int mask, int ret)
{
    if (ret != 0) return ret;
    __u32 index = 0;
    __u32 *lockdown = bpf_map_lookup_elem(&arda_lockdown_map, &index);
    if (!lockdown || *lockdown != ARDA_LOCKDOWN_DENY_ALL)
        return 0;
    if (!(mask & ARDA_MAY_WRITE))
        return 0;
    __u64 *deny_count = bpf_map_lookup_elem(&arda_deny_count, &index);
    if (deny_count)
        __sync_fetch_and_add(deny_count, 1);
    struct arda_last_deny_event ev = {};
    ev.inode = file->f_inode->i_ino;
    ev.dev = file->f_inode->i_sb->s_dev;
    ev.deny_reason = ARDA_DENY_REASON_LOCKDOWN_WRITE;
    arda_emit_deny(&ev, ARDA_DENY_REASON_LOCKDOWN_WRITE);
    return -1; /* -EPERM */
}

SEC("lsm/socket_connect")
int BPF_PROG(arda_socket_connect, struct socket *sock, struct sockaddr *address,
             int addrlen, int ret)
{
    if (ret != 0) return ret;
    __u32 index = 0;
    __u32 *lockdown = bpf_map_lookup_elem(&arda_lockdown_map, &index);
    if (!lockdown || *lockdown != ARDA_LOCKDOWN_DENY_ALL)
        return 0;
    __u64 *deny_count = bpf_map_lookup_elem(&arda_deny_count, &index);
    if (deny_count)
        __sync_fetch_and_add(deny_count, 1);
    struct arda_last_deny_event ev = {};
    ev.deny_reason = ARDA_DENY_REASON_LOCKDOWN_CONNECT;
    arda_emit_deny(&ev, ARDA_DENY_REASON_LOCKDOWN_CONNECT);
    return -1; /* -EPERM */
}

char LICENSE[] SEC("license") = "GPL";
