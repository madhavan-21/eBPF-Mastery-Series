// Series 02: Tracepoint-Based Execve Auditor
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

struct trace_event_raw_sys_enter {
    unsigned short common_type;
    unsigned char common_flags;
    unsigned char common_preempt_count;
    int common_pid;
    int __syscall_nr;
    unsigned long args[6];
};

struct task_struct {
    struct task_struct *real_parent;
    int tgid;
} __attribute__((preserve_access_index));

struct event_t {
	__u32 pid;
	__u32 ppid;
	__u32 uid;
	__u32 _pad;
	char  comm[16];
	char  filename[256];
};

#define CTR_TOTAL   0
#define CTR_EMITTED 1
#define CTR_FILTERED 2

struct {
	__uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
	__uint(key_size, sizeof(__u32));
	__uint(value_size, sizeof(__u32));
} events SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__type(key, __u32);
	__type(value, __u8);
} uid_filter SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 3);
	__type(key, __u32);
	__type(value, __u64);
} counters SEC(".maps");

static __always_inline void inc_counter(__u32 idx) {
	__u64 *count = bpf_map_lookup_elem(&counters, &idx);
	if (count)
		*count += 1;
}

SEC("tracepoint/syscalls/sys_enter_execve")
int trace_execve(struct trace_event_raw_sys_enter *ctx)
{
	inc_counter(CTR_TOTAL);

	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u32 pid = pid_tgid >> 32;
	__u32 uid = (__u32)bpf_get_current_uid_gid();

	__u8 *filter_val = bpf_map_lookup_elem(&uid_filter, &uid);
	__u32 sentinel = 0xFFFFFFFF;
	__u8 *active = bpf_map_lookup_elem(&uid_filter, &sentinel);
	if (active && !filter_val) {
		inc_counter(CTR_FILTERED);
		return 0;
	}

	struct event_t event = {};
	event.pid = pid;
	event.uid = uid;

	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	event.ppid = BPF_CORE_READ(task, real_parent, tgid);
	bpf_get_current_comm(&event.comm, sizeof(event.comm));

	const char *filename_ptr = (const char *)ctx->args[0];
	bpf_probe_read_user_str(&event.filename, sizeof(event.filename), filename_ptr);

	int ret = bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &event, sizeof(event));
	if (ret == 0)
		inc_counter(CTR_EMITTED);

	return 0;
}

char _license[] SEC("license") = "GPL";
