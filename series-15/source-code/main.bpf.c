// Series 15: LSM Hooks for Runtime Security Policies
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

// vmlinux.h does not carry userspace errno definitions.
#define EPERM 1

// Per-CPU metric slots.
#define M_ALLOWED 0
#define M_DENIED  1

// Denied-exec event delivered to user space over the ring buffer.
struct event {
    __u64 ino;      // inode number of the blocked binary
    __u32 pid;      // process that attempted the exec
    char  comm[16]; // command name of the caller
};

// Blocklist of banned binaries. Key = inode number, value = 1 (blocked).
// User space populates this after stat()-ing the target binary.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u64);
    __type(value, __u8);
} blocklist SEC(".maps");

// Lockless per-CPU counters: [0] = allowed execs, [1] = denied execs.
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 2);
    __type(key, __u32);
    __type(value, __u64);
} metrics SEC(".maps");

// Ring buffer carrying denied-exec events to user space.
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} events SEC(".maps");

static __always_inline void inc_metric(__u32 idx)
{
    __u64 *v = bpf_map_lookup_elem(&metrics, &idx);
    if (v)
        __sync_fetch_and_add(v, 1);
}

// bprm_check_security fires once per execve, after the binary has been
// opened and the credentials computed, but before control transfers to
// the new program image. Returning a negative errno here aborts the exec.
SEC("lsm/bprm_check_security")
int BPF_PROG(bprm_check, struct linux_binprm *bprm, int ret)
{
    // Honour a denial already issued by an earlier LSM/BPF program in the
    // chain. Never turn a "deny" into an "allow".
    if (ret != 0)
        return ret;

    // CO-RE walk: linux_binprm -> file -> f_inode -> i_ino. The relocations
    // are resolved against the running kernel's BTF at load time, so this
    // object is portable across kernel versions without recompilation.
    __u64 ino = BPF_CORE_READ(bprm, file, f_inode, i_ino);

    __u8 *blocked = bpf_map_lookup_elem(&blocklist, &ino);
    if (!blocked) {
        inc_metric(M_ALLOWED);
        return 0; // allow the exec
    }

    inc_metric(M_DENIED);

    // Report the denial to user space. Reserve/submit is wait-free and never
    // blocks the exec path; if the buffer is full we simply skip the event.
    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (e) {
        e->ino = ino;
        e->pid = bpf_get_current_pid_tgid() >> 32;
        bpf_get_current_comm(&e->comm, sizeof(e->comm));
        bpf_ringbuf_submit(e, 0);
    }

    // Block the exec. The kernel propagates -EPERM back to execve(2).
    return -EPERM;
}

char LICENSE[] SEC("license") = "GPL";
