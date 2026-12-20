/* Host-side shim replacing vmlinux.h for the gen15 decision model. Only what the ARDA/FOEDUS sources use. */
#pragma once
#include <stdint.h>
#include <string.h>
typedef uint8_t __u8; typedef uint16_t __u16; typedef uint32_t __u32; typedef uint64_t __u64;
typedef int32_t __s32; typedef int64_t __s64;
enum { BPF_MAP_TYPE_HASH = 1, BPF_MAP_TYPE_ARRAY = 2, BPF_MAP_TYPE_PERCPU_ARRAY = 6, BPF_MAP_TYPE_TASK_STORAGE = 29 };
enum { BPF_ANY = 0 };
enum { BPF_F_NO_PREALLOC = 1 };
enum { BPF_LOCAL_STORAGE_GET_F_CREATE = 1 };
struct super_block { unsigned int s_dev; };
struct inode { unsigned long i_ino; struct super_block *i_sb; unsigned short i_mode; };
struct file { struct inode *f_inode; unsigned int f_mode; unsigned int f_flags; };
struct linux_binprm { struct file *file; };
struct task_struct { int pid; };
struct bpf_dynptr { void *data; __u32 size; };
void *bpf_map_lookup_elem(void *map, const void *key);
long bpf_map_update_elem(void *map, const void *key, const void *value, __u64 flags);
__u64 bpf_get_current_cgroup_id(void);
__u64 bpf_ktime_get_boot_ns(void);
struct task_struct *bpf_get_current_task_btf(void);
void *bpf_task_storage_get(void *map, struct task_struct *task, void *value, __u64 flags);
long bpf_task_storage_delete(void *map, struct task_struct *task);
long bpf_dynptr_from_mem(void *data, __u32 size, __u64 flags, struct bpf_dynptr *ptr);
int bpf_get_fsverity_digest(struct file *file, struct bpf_dynptr *digest_p);
