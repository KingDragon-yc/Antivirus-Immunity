// SPDX-License-Identifier: GPL-2.0

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

#define EVENT_PROCESS_EXEC 1
#define EVENT_PROCESS_EXIT 2
#define EXEC_INODE_UNLINKED 1
#define EXEC_PATH_TRUNCATED 2
#define EXEC_FILE_ID_PRESENT 4
#define TASK_COMM_LEN 16
#define PATH_LEN 256
#define CORE_STAT_EVENTS_EMITTED 0
#define CORE_STAT_RINGBUF_DROPPED 1
#define CORE_STAT_MAX 2

/*
 * Stable kernel/userspace wire ABI. Keep fields fixed-width and decode them
 * from bytes in Rust; never cast an arbitrary ring-buffer slice to this type.
 * The explicitly padded size is 328 bytes on all supported architectures.
 */
struct event {
    __u64 timestamp_ns;
    __u64 cgroup_id;
    __u32 pid;
    __u32 ppid;
    __u32 uid;
    __u32 gid;
    __u32 ns_pid;
    __u32 event_type;
    __u32 arg0;
    __u32 arg1;
    __u16 port;
    __u16 reserved;
    char comm[TASK_COMM_LEN];
    char path[PATH_LEN];
    __u32 tail_padding;
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, CORE_STAT_MAX);
    __type(key, __u32);
    __type(value, __u64);
} core_stats SEC(".maps");

static __always_inline void increment_core_stat(__u32 index)
{
    __u64 *value = bpf_map_lookup_elem(&core_stats, &index);
    if (value)
        *value += 1;
}

static __always_inline void fill_header(struct event *event, __u32 event_type)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u64 uid_gid = bpf_get_current_uid_gid();
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct task_struct *parent = NULL;

    event->timestamp_ns = bpf_ktime_get_ns();
    event->cgroup_id = bpf_get_current_cgroup_id();
    event->pid = pid_tgid >> 32;
    event->uid = (__u32)uid_gid;
    event->gid = uid_gid >> 32;
    event->ns_pid = event->pid;
    event->event_type = event_type;
    event->arg0 = 0;
    event->arg1 = 0;
    event->port = 0;
    event->reserved = 0;
    event->tail_padding = 0;
    event->path[0] = '\0';
    bpf_get_current_comm(event->comm, sizeof(event->comm));

    BPF_CORE_READ_INTO(&parent, task, real_parent);
    if (parent) {
        __u32 ppid = 0;
        BPF_CORE_READ_INTO(&ppid, parent, tgid);
        event->ppid = ppid;
    } else {
        event->ppid = 0;
    }
}

SEC("tracepoint/sched/sched_process_exec")
int handle_process_exec(struct trace_event_raw_sched_process_exec *ctx)
{
    struct event *event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) {
        increment_core_stat(CORE_STAT_RINGBUF_DROPPED);
        return 0;
    }

    fill_header(event, EVENT_PROCESS_EXEC);
    /* A tracepoint filename can be missing or name a descriptor. Inspect the
     * executed inode for deletion independently of the filename spelling. */
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct inode *inode = BPF_CORE_READ(task, mm, exe_file, f_inode);
    if (inode) {
        unsigned int links;
        if (bpf_core_field_exists(struct inode, i_nlink) &&
            !BPF_CORE_READ_INTO(&links, inode, i_nlink) && links == 0)
            event->arg0 |= EXEC_INODE_UNLINKED;

        unsigned long ino;
        unsigned int dev;
        if (bpf_core_field_exists(struct inode, i_ino) &&
            bpf_core_field_exists(struct super_block, s_dev) &&
            !BPF_CORE_READ_INTO(&ino, inode, i_ino) &&
            !BPF_CORE_READ_INTO(&dev, inode, i_sb, s_dev)) {
            /* These fields carry protocol/guard data only on other event types. */
            event->arg1 = (__u32)ino;
            event->tail_padding = (__u32)((__u64)ino >> 32);
            event->port = (__u16)dev;
            event->reserved = (__u16)(dev >> 16);
            event->arg0 |= EXEC_FILE_ID_PRESENT;
        }
    }
    /* sched_process_exec fires only after a successful exec. The data_loc
     * low 16 bits are the filename offset inside the tracepoint record. */
    __u32 filename_offset = ctx->__data_loc_filename & 0xffff;
    long path_len = bpf_probe_read_kernel_str(event->path, sizeof(event->path),
                                              (const char *)ctx + filename_offset);
    if (path_len >= (long)sizeof(event->path))
        event->arg0 |= EXEC_PATH_TRUNCATED;
    bpf_ringbuf_submit(event, 0);
    increment_core_stat(CORE_STAT_EVENTS_EMITTED);
    return 0;
}

SEC("tracepoint/sched/sched_process_exit")
int handle_process_exit(void *ctx)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();

    /* Ignore individual thread exits; userspace models process lifetimes. */
    if ((__u32)pid_tgid != (__u32)(pid_tgid >> 32))
        return 0;

    struct event *event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) {
        increment_core_stat(CORE_STAT_RINGBUF_DROPPED);
        return 0;
    }

    fill_header(event, EVENT_PROCESS_EXIT);
    bpf_ringbuf_submit(event, 0);
    increment_core_stat(CORE_STAT_EVENTS_EMITTED);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
