// Series 16: XDP Load Balancer with Consistent Hashing
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define MAX_BACKENDS 256
#define LUT_SIZE     251   // Prime number of Maglev lookup-table slots

// Metric indices for the per-CPU counter array
#define METRIC_TOTAL       0   // Every packet the hook observed
#define METRIC_REROUTED    1   // Packets DNAT'ed and XDP_TX'ed to a backend
#define METRIC_PASSTHROUGH 2   // Packets handed back to the stack (XDP_PASS)

// A single real server behind the virtual IP.
// daddr is stored in network byte order, exactly as it appears on the wire,
// so we can copy it straight into iph->daddr with no conversion.
struct backend {
    __u32 daddr;             // Backend IPv4 address (network byte order)
    unsigned char mac[6];    // Backend L2 destination MAC
};

// backends[backend_id] -> real server. Filled from user space.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, MAX_BACKENDS);
    __type(key, __u32);
    __type(value, struct backend);
} backends SEC(".maps");

// maglev_lut[hash_slot] -> backend_id. This is the consistent-hashing
// lookup table. User space fills all LUT_SIZE slots with the Maglev
// permutation so that flows map to backends evenly and stably.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, LUT_SIZE);
    __type(key, __u32);
    __type(value, __u32);
} maglev_lut SEC(".maps");

// Lockless per-CPU counters aggregated by the Go loader.
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 3);
    __type(key, __u32);
    __type(value, __u64);
} metrics SEC(".maps");

static __always_inline void inc_metric(__u32 idx)
{
    __u64 *v = bpf_map_lookup_elem(&metrics, &idx);
    if (v)
        __sync_fetch_and_add(v, 1);
}

// Fold a 32-bit accumulator into a 16-bit one's-complement checksum.
static __always_inline __u16 csum_fold(__u32 csum)
{
    csum = (csum & 0xffff) + (csum >> 16);
    csum = (csum & 0xffff) + (csum >> 16);
    return (__u16)~csum;
}

// Incremental IPv4 header checksum update (RFC 1624):
//   HC' = ~(~HC + ~m + m')
// Only the 32-bit destination address changes, so we back out its two
// 16-bit halves and fold the new ones in — no full-header rescan needed.
static __always_inline void set_ipv4_daddr(struct iphdr *iph, __be32 new_daddr)
{
    __be32 old = iph->daddr;
    __u32 sum = (__u16)~iph->check;      // ~HC
    sum += (__u16)~(old & 0xffff);        // ~m (low half)
    sum += (__u16)~((old >> 16) & 0xffff);// ~m (high half)
    sum += (new_daddr & 0xffff);          // m' (low half)
    sum += ((new_daddr >> 16) & 0xffff);  // m' (high half)
    iph->check = csum_fold(sum);
    iph->daddr = new_daddr;
}

// FNV-1a-style mixing over the connection 5-tuple. It does not need to be
// cryptographic — only well distributed and stable per flow so that every
// packet of a connection lands in the same LUT slot (connection affinity).
static __always_inline __u32 hash_5tuple(__be32 saddr, __be32 daddr,
                                         __be16 sport, __be16 dport, __u8 proto)
{
    __u32 h = 2166136261U;                 // FNV offset basis
    h = (h ^ saddr) * 16777619U;           // FNV prime
    h = (h ^ daddr) * 16777619U;
    h = (h ^ (((__u32)sport << 16) | dport)) * 16777619U;
    h = (h ^ proto) * 16777619U;
    return h;
}

SEC("xdp")
int xdp_lb(struct xdp_md *ctx)
{
    void *data     = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    inc_metric(METRIC_TOTAL);

    // 1. Ethernet header
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        goto pass;
    if (eth->h_proto != bpf_htons(ETH_P_IP))
        goto pass;

    // 2. IPv4 header (lab assumes no IP options: ihl == 5)
    struct iphdr *iph = (void *)(eth + 1);
    if ((void *)(iph + 1) > data_end)
        goto pass;
    if (iph->ihl != 5)
        goto pass;

    // 3. L4 ports for the 5-tuple
    __u8 proto = iph->protocol;
    __be16 sport = 0, dport = 0;
    if (proto == IPPROTO_TCP) {
        struct tcphdr *tcp = (void *)(iph + 1);
        if ((void *)(tcp + 1) > data_end)
            goto pass;
        sport = tcp->source;
        dport = tcp->dest;
    } else if (proto == IPPROTO_UDP) {
        struct udphdr *udp = (void *)(iph + 1);
        if ((void *)(udp + 1) > data_end)
            goto pass;
        sport = udp->source;
        dport = udp->dest;
    } else {
        goto pass;   // Only TCP/UDP are load-balanced
    }

    // 4. Consistent hash: 5-tuple -> LUT slot -> backend id
    __u32 h = hash_5tuple(iph->saddr, iph->daddr, sport, dport, proto);
    __u32 slot = h % LUT_SIZE;

    __u32 *bidx = bpf_map_lookup_elem(&maglev_lut, &slot);
    if (!bidx)
        goto pass;

    struct backend *be = bpf_map_lookup_elem(&backends, bidx);
    if (!be || be->daddr == 0)
        goto pass;   // Unpopulated slot — let the stack handle it

    // 5. DNAT: rewrite destination IP + fix the checksum incrementally
    set_ipv4_daddr(iph, be->daddr);

    // 6. L2 rewrite: source MAC becomes our NIC (old dest), dest MAC the backend
    __builtin_memcpy(eth->h_source, eth->h_dest, 6);
    __builtin_memcpy(eth->h_dest, be->mac, 6);

    // 7. Bounce the packet straight back out of this NIC
    inc_metric(METRIC_REROUTED);
    return XDP_TX;

pass:
    inc_metric(METRIC_PASSTHROUGH);
    return XDP_PASS;
}

char LICENSE[] SEC("license") = "GPL";
