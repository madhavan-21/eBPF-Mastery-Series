#include <vmlinux.h>
#include <bpf/bpf_helpers.h>

SEC("iter/task")
int list_tasks(struct bpf_iter__task *ctx)
{
    struct task_struct *task = ctx->task;
    if (!task) return 0;

    BPF_SEQ_PRINTF(ctx->meta->seq, "PID: %-6d TGID: %-6d COMM: %s\n",
                   task->pid, task->tgid, task->comm);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
