// Series 12: Cgroup-Based Resource Accounting
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

struct conn_key {
    __u32 local_ip;
    __u32 remote_ip;
    __u16 local_port;
    __u16 remote_port;
};

struct conn_stats {
    __u64 packets;
    __u64 bytes;
    __u64 events;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, struct conn_key);
    __type(value, struct conn_stats);
} conn_stats SEC(".maps");

SEC("sockops")
int track_connections(struct bpf_sock_ops *skops)
{
    if (skops->op == BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB ||
        skops->op == BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB) {

        struct conn_key key = {
            .local_ip    = skops->local_ip4,
            .remote_ip   = skops->remote_ip4,
            .local_port  = skops->local_port,
            .remote_port = bpf_ntohl(skops->remote_port) >> 16,
        };

        struct conn_stats stats = { .packets = 0, .bytes = 0, .events = 1 };
        bpf_map_update_elem(&conn_stats, &key, &stats, BPF_NOEXIST);
    }

    return 1;
}

char LICENSE[] SEC("license") = "GPL";
