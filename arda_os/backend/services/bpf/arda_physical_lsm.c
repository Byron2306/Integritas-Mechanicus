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

/* S_VERITY (include/linux/fs.h, Linux 6.12: (1 << 16) = 0x00010000U):
 * internal kernel inode->i_flags bit indicating fs-verity is enabled, so
 * its contents are immutable and hash-verified by the kernel against the
 * Merkle root measured at enrolment.
 *
 * Do NOT confuse with userspace FS_VERITY_FL (0x00100000U, FS_IOC_GETFLAGS)
 * or FS_EA_INODE_FL (0x00200000U). Verified against Valinor 6.12.111
 * include/linux/fs.h:2325 and live kernel BTF (inode.i_flags is unsigned int). */
#define ARDA_S_VERITY_FL  0x00010000U
#define ARDA_FS_VERITY_FL ARDA_S_VERITY_FL

/* Host-safe lockdown exemptions (verified against Linux 6.12 headers):
 *   PF_KTHREAD = 0x00200000 (include/linux/sched.h)
 *   AF_UNIX    = 1          (include/linux/socket.h)
 *   AF_NETLINK = 16         (include/linux/socket.h) */
#define ARDA_PF_KTHREAD 0x00200000U
#define ARDA_AF_UNIX    1U
#define ARDA_AF_NETLINK 16U

/* Authoritative Gen18 Wave 1 (P3) Audit RingBuf ABI v1 constants.
 * Matches bpf/arda_physical_lsm.foedus-gen18.c and
 * gen18/audit-ringbuf/arda_ringbuf_consumer.py (AUDIT_EVENT_STRUCT = "<5Q10I16s"). */
#define ARDA_AUDIT_ABI_VERSION          1U
#define ARDA_AUDIT_SRC_BPRM             1U
#define ARDA_AUDIT_SRC_FILE_OPEN        2U
#define ARDA_AUDIT_SRC_INODE_UNLINK     3U
#define ARDA_AUDIT_SRC_INODE_RENAME     4U
#define ARDA_AUDIT_SRC_SOCKET_CONNECT   5U
#define ARDA_AUDIT_SRC_MMAP_FILE        6U
#define ARDA_AUDIT_SRC_BPF_SYSCALL      7U

#define ARDA_AUDIT_FLAG_ENFORCED        (1U << 0)
#define ARDA_AUDIT_FLAG_FOEDUS_ENROLLED (1U << 1)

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

/* Authoritative 96-byte versioned audit record (Gen18 ABI v1, "<5Q10I16s").
 * Little-endian, 8-byte aligned, zero implicit padding. */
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
    __u32 enforcement_mode;   /* ARDA_MODE_* */
    __u32 deny_reason;        /* ARDA_DENY_REASON_* */
    __u32 abi_version;        /* ARDA_AUDIT_ABI_VERSION (1) */
    __u32 flags;              /* bit 0: enforced (-EPERM), bit 1: foedus_enrolled */
    char  comm[16];           /* bpf_get_current_comm() */
};

_Static_assert(sizeof(struct arda_audit_event_v1) == 96, "arda_audit_event_v1 ABI drift");

/* Gen18 Wave 1 (P3) loss-counted Audit RingBuf maps.
 * Pinned by arda_lsm_loader at /sys/fs/bpf/arda/{arda_audit_ringbuf,arda_audit_seq,arda_audit_loss_counters}. */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24); /* 16 MiB -- matches Gen18 & BEAST X1 */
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

static __always_inline int arda_is_lockdown_exempt_task(void)
{
    struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
    if (task && (task->flags & ARDA_PF_KTHREAD)) {
        return 1;
    }
    /* Exempt root (UID 0) so systemd/journald/dbus/ARDA recovery daemons
     * cannot deadlock the host when ARDA_LOCKDOWN_DENY_ALL is activated. */
    if ((__u32)bpf_get_current_uid_gid() == 0) {
        return 1;
    }
    return 0;
}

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
        if (loss) {
            *loss += 1;
        }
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
        if (!(bprm->file->f_inode->i_flags & ARDA_S_VERITY_FL)) {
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
        deny_event.cgroup_id = cgroup_id ? cgroup_id : bpf_get_current_cgroup_id();
        deny_event.active_generation = 0;
        if (state && *state == ARDA_MODE_FSVERITY_STRICT && deny_event.cgroup_id != 0) {
            __u64 *active_generation = bpf_map_lookup_elem(&arda_active_generation_map, &deny_event.cgroup_id);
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
            deny_event.cgroup_id,
            deny_event.active_generation,
            deny_event.inode,
            deny_event.dev,
            ARDA_AUDIT_SRC_BPRM,
            deny_event.enforcement_mode,
            deny_reason,
            ARDA_AUDIT_FLAG_ENFORCED
        );
        return -1; // -EPERM
    }
}

/* KubeArmor-style default-posture enforcement (Block posture):
 * in lockdown, non-exempt writes and external outbound connects are denied
 * kernel-side. Kernel threads (PF_KTHREAD), root (UID 0), and local IPC
 * (AF_UNIX / AF_NETLINK) are exempt so systemd, journald, dbus, and ARDA
 * recovery daemons cannot deadlock the host during emergency lockdown. */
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
    if (arda_is_lockdown_exempt_task())
        return 0;

    __u64 *deny_count = bpf_map_lookup_elem(&arda_deny_count, &index);
    if (deny_count)
        __sync_fetch_and_add(deny_count, 1);

    __u32 *state = bpf_map_lookup_elem(&arda_state_map, &index);
    __u64 cgroup_id = bpf_get_current_cgroup_id();
    __u64 ino = file && file->f_inode ? file->f_inode->i_ino : 0;
    __u32 dev = (file && file->f_inode && file->f_inode->i_sb) ? file->f_inode->i_sb->s_dev : 0;
    __u32 mode = state ? *state : ARDA_MODE_AUDIT;

    arda_emit_audit_event(
        cgroup_id,
        0,
        ino,
        dev,
        ARDA_AUDIT_SRC_FILE_OPEN,
        mode,
        ARDA_DENY_REASON_LOCKDOWN_WRITE,
        ARDA_AUDIT_FLAG_ENFORCED
    );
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

    __u16 family = 0;
    if (address) {
        family = address->sa_family;
        if (family == ARDA_AF_UNIX || family == ARDA_AF_NETLINK)
            return 0;
    }
    if (arda_is_lockdown_exempt_task())
        return 0;

    __u64 *deny_count = bpf_map_lookup_elem(&arda_deny_count, &index);
    if (deny_count)
        __sync_fetch_and_add(deny_count, 1);

    __u32 *state = bpf_map_lookup_elem(&arda_state_map, &index);
    __u64 cgroup_id = bpf_get_current_cgroup_id();
    __u32 mode = state ? *state : ARDA_MODE_AUDIT;

    arda_emit_audit_event(
        cgroup_id,
        0,
        0,
        (__u32)family,
        ARDA_AUDIT_SRC_SOCKET_CONNECT,
        mode,
        ARDA_DENY_REASON_LOCKDOWN_CONNECT,
        ARDA_AUDIT_FLAG_ENFORCED
    );
    return -1; /* -EPERM */
}

char LICENSE[] SEC("license") = "GPL";
