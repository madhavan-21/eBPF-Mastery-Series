// Series 17: BPF Timers for Autonomous Map Cleanup
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

// CLOCK_MONOTONIC and ETH_P_IP are plain macros, not part of BTF,
// so vmlinux.h does not carry them. Define them ourselves.
#define CLOCK_MONOTONIC 1
#define ETH_P_IP        0x0800

// Time-to-live for an idle connection entry, in nanoseconds (10 seconds).
// When a source IP goes silent for this long, its in-kernel timer fires
// and the entry deletes itself — no user-space garbage collector required.
#define TTL_NS (10ULL * 1000000000ULL)

// Per-CPU metric indices.
#define METRIC_PACKETS 0  // Total packets observed on the XDP hook
#define METRIC_CREATED 1  // New conntrack entries created (and timers armed)

// The value stored per source IP. It carries connection metadata AND an
// embedded struct bpf_timer. Because the timer lives inside the map value,
// the map MUST have BTF — which the modern SEC(".maps") layout provides.
struct conn_val {
    __u64 last_seen;      // bpf_ktime_get_ns() of the most recent packet
    __u64 packets;        // packets seen from this source IP
    struct bpf_timer timer;
};

// The self-cleaning connection-tracking table, keyed by source IPv4 address.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);            // src IP (network byte order)
    __type(value, struct conn_val);
} conns SEC(".maps");

// Lockless per-CPU counters for observability.
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 2);
    __type(key, __u32);
    __type(value, __u64);
} metrics SEC(".maps");

static __always_inline void inc_metric(__u32 idx)
{
    __u64 *v = bpf_map_lookup_elem(&metrics, &idx);
    if (v)
        __sync_fetch_and_add(v, 1);
}

// The timer callback. The kernel invokes this from softirq context when the
// TTL expires. It deletes the owning entry from the map — autonomous cleanup
// with NO user-space GC loop. Deleting the element also frees the timer.
//
// The callback signature is fixed by the kernel: (map, key, value).
static int cleanup_cb(void *map, __u32 *key, struct conn_val *val)
{
    bpf_map_delete_elem(&conns, key);
    return 0;
}

SEC("xdp")
int xdp_conntrack(struct xdp_md *ctx)
{
    void *data     = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    // Parse the Ethernet header with an explicit bounds check.
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_PASS;
    if (eth->h_proto != bpf_htons(ETH_P_IP))
        return XDP_PASS; // Not IPv4 — pass to the stack untouched.

    // Parse the IPv4 header with an explicit bounds check.
    struct iphdr *iph = (void *)(eth + 1);
    if ((void *)(iph + 1) > data_end)
        return XDP_PASS;

    __u32 src_ip = iph->saddr;
    __u64 now    = bpf_ktime_get_ns();

    inc_metric(METRIC_PACKETS);

    struct conn_val *val = bpf_map_lookup_elem(&conns, &src_ip);
    if (val) {
        // Known flow: refresh metadata and re-arm the timer. Re-arming
        // pushes the expiry TTL_NS into the future — a sliding TTL, so an
        // active connection never times out while traffic keeps flowing.
        val->last_seen = now;
        __sync_fetch_and_add(&val->packets, 1);
        bpf_timer_start(&val->timer, TTL_NS, 0);
        return XDP_PASS;
    }

    // New flow: insert a fresh entry. The timer field starts zeroed, which
    // is required before bpf_timer_init().
    struct conn_val newval = {};
    newval.last_seen = now;
    newval.packets   = 1;
    bpf_map_update_elem(&conns, &src_ip, &newval, BPF_ANY);

    // Re-look-up to obtain a pointer to the value actually stored in the map.
    // The timer must be initialized against the in-map copy, never a stack
    // copy, or the verifier rejects the program.
    val = bpf_map_lookup_elem(&conns, &src_ip);
    if (!val)
        return XDP_PASS;

    // Arm the self-destruct: init the timer against its owning map, wire the
    // callback, then start it counting down TTL_NS.
    bpf_timer_init(&val->timer, &conns, CLOCK_MONOTONIC);
    bpf_timer_set_callback(&val->timer, cleanup_cb);
    bpf_timer_start(&val->timer, TTL_NS, 0);

    inc_metric(METRIC_CREATED);
    return XDP_PASS;
}

char LICENSE[] SEC("license") = "GPL";
