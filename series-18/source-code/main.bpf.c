// Series 18: Tail Calls & Program Chaining
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

// Tail-call jump-table indices. These must match the slots the Go loader
// populates in jmp_table BEFORE the entry program is attached.
#define PROG_IPV4 0
#define PROG_IPV6 1

// Per-protocol stats indices.
#define STAT_IPV4  0
#define STAT_IPV6  1
#define STAT_OTHER 2

// The program array (a.k.a. "jump table"). Each slot holds a file descriptor
// of another XDP program. bpf_tail_call(ctx, &jmp_table, i) transfers control
// to the program stored at slot i, reusing the SAME stack frame. It never
// returns to the caller on success. Slots start empty; an empty slot makes
// bpf_tail_call a no-op and execution simply falls through.
struct {
    __uint(type, BPF_MAP_TYPE_PROG_ARRAY);
    __uint(max_entries, 8);
    __type(key, __u32);
    __type(value, __u32); // stores a program FD
} jmp_table SEC(".maps");

// Per-CPU protocol counters. PERCPU means each CPU gets its own copy, so the
// fast path never contends on a shared cache line; user space sums the copies.
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 3);
    __type(key, __u32);
    __type(value, __u64);
} stats SEC(".maps");

static __always_inline void inc_stat(__u32 idx)
{
    __u64 *v = bpf_map_lookup_elem(&stats, &idx);
    if (v)
        __sync_fetch_and_add(v, 1);
}

// ── Entry program ────────────────────────────────────────────────────────────
// Parses the Ethernet header and dispatches to a protocol-specific handler via
// a tail call. This is the only program that gets attached to the interface.
SEC("xdp")
int xdp_dispatch(struct xdp_md *ctx)
{
    void *data     = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_PASS;

    __u16 h_proto = eth->h_proto;

    // A successful tail call does NOT return here — control jumps into the
    // callee and the callee's return value becomes this program's verdict.
    if (h_proto == bpf_htons(ETH_P_IP)) {
        bpf_tail_call(ctx, &jmp_table, PROG_IPV4);
    } else if (h_proto == bpf_htons(ETH_P_IPV6)) {
        bpf_tail_call(ctx, &jmp_table, PROG_IPV6);
    }

    // We reach this line only when:
    //   (a) the EtherType is neither IPv4 nor IPv6, or
    //   (b) the target slot is empty (loader has not populated it yet).
    inc_stat(STAT_OTHER);
    return XDP_PASS;
}

// ── Tail callee: IPv4 ────────────────────────────────────────────────────────
SEC("xdp/ipv4")
int handle_ipv4(struct xdp_md *ctx)
{
    void *data     = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    // The tail call reuses the same context, so we re-derive the pointers and
    // MUST re-validate every bound — the verifier does not carry bounds across
    // a tail call.
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_PASS;

    struct iphdr *iph = (void *)(eth + 1);
    if ((void *)(iph + 1) > data_end)
        return XDP_PASS;

    inc_stat(STAT_IPV4);
    return XDP_PASS;
}

// ── Tail callee: IPv6 ────────────────────────────────────────────────────────
SEC("xdp/ipv6")
int handle_ipv6(struct xdp_md *ctx)
{
    void *data     = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_PASS;

    struct ipv6hdr *ip6h = (void *)(eth + 1);
    if ((void *)(ip6h + 1) > data_end)
        return XDP_PASS;

    inc_stat(STAT_IPV6);
    return XDP_PASS;
}

char LICENSE[] SEC("license") = "GPL";
