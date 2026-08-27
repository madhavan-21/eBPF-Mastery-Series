// Series 19: CO-RE & BTF for Portable Programs
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

#define TASK_COMM_LEN 16
#define MAX_FILENAME_LEN 64

// The event we ship to user space. Layout is a fixed ABI shared with the Go
// loader — no kernel types leak across the boundary, so the loader never needs
// kernel headers either.
struct exec_event {
    __u32 pid;                     // thread-group id (the "PID" users see)
    __u32 ppid;                    // parent thread-group id
    char  comm[TASK_COMM_LEN];     // executable short name
    char  filename[MAX_FILENAME_LEN]; // path passed to execve()
};

// Ring buffer: lock-free MPSC channel to user space (kernel 5.8+).
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} events SEC(".maps");

// Per-CPU metrics: index 0 = execs seen, index 1 = ring-buffer drops.
enum metric_idx {
    M_EXEC = 0,
    M_DROP = 1,
    M_MAX  = 2,
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, M_MAX);
    __type(key, __u32);
    __type(value, __u64);
} metrics SEC(".maps");

static __always_inline void inc_metric(__u32 idx)
{
    __u64 *v = bpf_map_lookup_elem(&metrics, &idx);
    if (v)
        __sync_fetch_and_add(v, 1);
}

// This ONE object runs on any BTF-enabled kernel. Every field access below is
// emitted as a BTF relocation; libbpf rewrites the byte offsets at load time to
// match the running kernel's actual task_struct layout.
SEC("tp/sched/sched_process_exec")
int handle_exec(struct trace_event_raw_sched_process_exec *ctx)
{
    // bpf_get_current_task() returns a u64 pointer to the running task_struct.
    // (On 5.11+ you could use bpf_get_current_task_btf() for a typed pointer.)
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();

    struct exec_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        inc_metric(M_DROP);
        return 0;
    }

    // CO-RE relocated reads. BPF_CORE_READ walks task->tgid and
    // task->real_parent->tgid using __builtin_preserve_access_index, so the
    // compiled offsets are placeholders resolved against the target kernel.
    e->pid  = BPF_CORE_READ(task, tgid);
    e->ppid = BPF_CORE_READ(task, real_parent, tgid);

    bpf_get_current_comm(&e->comm, sizeof(e->comm));

    // The tracepoint carries the exec path as a __data_loc field: the low 16
    // bits are the byte offset of the string from the start of the record.
    unsigned int fname_off = ctx->__data_loc_filename & 0xFFFF;
    bpf_probe_read_kernel_str(&e->filename, sizeof(e->filename),
                              (char *)ctx + fname_off);

    inc_metric(M_EXEC);
    bpf_ringbuf_submit(e, 0);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
