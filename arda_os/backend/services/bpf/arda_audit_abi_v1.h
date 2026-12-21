/* SPDX-License-Identifier: GPL-2.0
 *
 * ARDA R25E2 CONCORDIA SEMANTICA — Canonical Shared Audit RingBuf ABI v1
 *
 * Single source of truth shared by:
 *   - BPF LSM producer: arda_os/backend/services/bpf/arda_physical_lsm.c
 *   - Host C serialization parity tests (gcc)
 *   - Python consumer & AETERNITAS/HeadAuth validator:
 *     arda_os/backend/services/arda_audit_abi.py
 *   - Machine-readable semantic spec:
 *     arda_os/backend/services/bpf/arda_audit_abi_v1.json
 *
 * Struct layout: little-endian, 96 bytes, 8-byte aligned, zero implicit padding.
 * Python struct format: "<5Q10I16s"
 */
#ifndef ARDA_AUDIT_ABI_V1_H
#define ARDA_AUDIT_ABI_V1_H

#ifndef __VMLINUX_H__
#include <linux/types.h>
#endif

#define ARDA_AUDIT_ABI_VERSION          1U

/* Enforcement modes (arda_state_map / enforcement_mode field) */
#define ARDA_MODE_AUDIT                 0U
#define ARDA_MODE_LEGACY_INODE          1U
#define ARDA_MODE_FSVERITY_STRICT       2U
#define ARDA_MODE_SCOPED_STRICT         3U

/* Hook sources (hook_source field) */
#define ARDA_AUDIT_SRC_BPRM             1U
#define ARDA_AUDIT_SRC_FILE_OPEN        2U
#define ARDA_AUDIT_SRC_INODE_UNLINK     3U
#define ARDA_AUDIT_SRC_INODE_RENAME     4U
#define ARDA_AUDIT_SRC_SOCKET_CONNECT   5U
#define ARDA_AUDIT_SRC_MMAP_FILE        6U
#define ARDA_AUDIT_SRC_BPF_SYSCALL      7U

/* Event flags bitmask (flags field) */
#define ARDA_AUDIT_FLAG_ENFORCED        (1U << 0)
#define ARDA_AUDIT_FLAG_FOEDUS_ENROLLED (1U << 1)

/* Non-colliding ARDA baseline / lockdown / verity deny reason codes (1..13).
 * Codes 1..10 preserve exact Gen18 Wave 1 (P3) assignments;
 * codes 11..13 extend for PR #25 fs-verity strict & lockdown hooks without collision. */
#define ARDA_DENY_REASON_LOCKDOWN                   1U
#define ARDA_DENY_REASON_REDLINE                    2U
#define ARDA_DENY_REASON_MISSING_ACTIVE_GENERATION  3U
#define ARDA_DENY_REASON_ZERO_ACTIVE_GENERATION     4U
#define ARDA_DENY_REASON_MEASURED_EXEC_MISS         5U
#define ARDA_DENY_REASON_INVALID_MODE               6U
#define ARDA_DENY_REASON_HARMONY_MISS               7U
#define ARDA_DENY_REASON_VERITY_UNAVAILABLE         8U
#define ARDA_DENY_REASON_VERITY_DIGEST_MISS         9U
#define ARDA_DENY_REASON_SELECTOR_CHANGED           10U
#define ARDA_DENY_REASON_FSVERITY_NOT_ENABLED       11U
#define ARDA_DENY_REASON_LOCKDOWN_WRITE             12U
#define ARDA_DENY_REASON_LOCKDOWN_CONNECT           13U

/* FOEDUS-enrolled deny reason codes (1..15), active when ARDA_AUDIT_FLAG_FOEDUS_ENROLLED
 * is set (except BPRM verity/selector codes 8..10 which remain ARDA_DENY_REASON_*). */
#define FOEDUS_DENY_NOT_PROJECTED       1U
#define FOEDUS_DENY_BAD_PROJECTION      2U
#define FOEDUS_DENY_NO_EXEC_TOOL        3U
#define FOEDUS_DENY_EXPIRED             4U
#define FOEDUS_DENY_TASK_IDENTITY       5U
#define FOEDUS_DENY_BAD_ENROLMENT       6U
#define FOEDUS_DENY_NO_ARDA_SCOPE       7U
#define FOEDUS_DENY_PROTECTED_INODE     8U
#define FOEDUS_DENY_NO_READ             9U
#define FOEDUS_DENY_NO_WRITE            10U
#define FOEDUS_DENY_UNLINK_PROTECTED    11U
#define FOEDUS_DENY_RENAME_PROTECTED    12U
#define FOEDUS_DENY_NET_EGRESS_MODEL    13U
#define FOEDUS_DENY_MMAP_UNMEASURED     14U
#define FOEDUS_DENY_BPF_MAP_MUTATION    15U

/* Authoritative 96-byte versioned audit record (Gen18 ABI v1, "<5Q10I16s"). */
struct arda_audit_event_v1 {
    __u64 ts_boottime_ns;     /* offset  0: bpf_ktime_get_boot_ns() */
    __u64 seq;                /* offset  8: per-CPU monotonic sequence (arda_audit_seq) */
    __u64 cgroup_id;          /* offset 16: bpf_get_current_cgroup_id() */
    __u64 generation;         /* offset 24: active ARDA generation */
    __u64 inode;              /* offset 32: target inode (or dst port/map_id) */
    __u32 dev;                /* offset 40: kernel s_dev (or dst family) */
    __u32 cpu;                /* offset 44: bpf_get_smp_processor_id() */
    __u32 pid;                /* offset 48: lower 32 bits of pid_tgid */
    __u32 tgid;               /* offset 52: upper 32 bits of pid_tgid */
    __u32 uid;                /* offset 56: lower 32 bits of uid_gid */
    __u32 hook_source;        /* offset 60: ARDA_AUDIT_SRC_* */
    __u32 enforcement_mode;   /* offset 64: ARDA_MODE_* */
    __u32 deny_reason;        /* offset 68: ARDA_DENY_REASON_* or FOEDUS_DENY_* */
    __u32 abi_version;        /* offset 72: ARDA_AUDIT_ABI_VERSION (1) */
    __u32 flags;              /* offset 76: ARDA_AUDIT_FLAG_* bitmask */
    char  comm[16];           /* offset 80: bpf_get_current_comm(), NUL-terminated */
};

_Static_assert(sizeof(struct arda_audit_event_v1) == 96, "arda_audit_event_v1 ABI drift");

#endif /* ARDA_AUDIT_ABI_V1_H */
