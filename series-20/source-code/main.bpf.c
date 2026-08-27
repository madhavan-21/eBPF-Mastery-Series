// Series 20: BPF Struct Ops for Custom TCP Congestion Control
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "GPL";

// ---------------------------------------------------------------------------
// struct_ops plumbing
//
// BPF_STRUCT_OPS wires a callback function into the "struct_ops/<name>" ELF
// section AND generates the BPF_PROG trampoline so the kernel can invoke it
// with the native tcp_congestion_ops argument list. It is the same macro the
// in-tree kernel selftests (bpf_cubic.c / bpf_dctcp.c) use.
// ---------------------------------------------------------------------------
#define BPF_STRUCT_OPS(name, args...) \
	SEC("struct_ops/" #name)      \
	BPF_PROG(name, ##args)

// Allow unprivileged sockets to select this algorithm via setsockopt().
// (mirrors include/net/tcp.h; not exported through BTF, so we define it here)
#define TCP_CONG_NON_RESTRICTED 0x1

#define max(a, b) ((a) > (b) ? (a) : (b))
#define min(a, b) ((a) < (b) ? (a) : (b))

// struct tcp_sock embeds struct sock as its first member, so a plain cast is
// the same container_of() the kernel's tcp_sk() helper performs.
static __always_inline struct tcp_sock *tcp_sk(const struct sock *sk)
{
	return (struct tcp_sock *)sk;
}

// ---------------------------------------------------------------------------
// Per-CPU metrics — lockless counters, one slot per callback. User space sums
// across CPUs to see how often each hook fires.
// ---------------------------------------------------------------------------
#define M_INIT        0
#define M_SSTHRESH    1
#define M_CONG_AVOID  2
#define M_UNDO        3
#define M_SET_STATE   4
#define M_SLOTS       5

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, M_SLOTS);
	__type(key, __u32);
	__type(value, __u64);
} metrics SEC(".maps");

static __always_inline void inc_metric(__u32 idx)
{
	__u64 *v = bpf_map_lookup_elem(&metrics, &idx);
	if (v)
		__sync_fetch_and_add(v, 1);
}

// ---------------------------------------------------------------------------
// .init — called once when a socket adopts this algorithm. A Reno-style CCA
// needs no private state, so we only account the event. Real algorithms
// (CUBIC/BBR) allocate their model state in icsk_ca_priv here.
// ---------------------------------------------------------------------------
void BPF_STRUCT_OPS(bpf_lesson20_init, struct sock *sk)
{
	inc_metric(M_INIT);
}

// ---------------------------------------------------------------------------
// .ssthresh — the "MD" of AIMD. On a loss signal TCP asks the CCA for the new
// slow-start threshold. We halve the congestion window (floor of 2 segments),
// which is exactly tcp_reno_ssthresh().
// ---------------------------------------------------------------------------
__u32 BPF_STRUCT_OPS(bpf_lesson20_ssthresh, struct sock *sk)
{
	struct tcp_sock *tp = tcp_sk(sk);

	inc_metric(M_SSTHRESH);
	return max(tp->snd_cwnd >> 1, 2U);
}

// ---------------------------------------------------------------------------
// .cong_avoid — the "AI" of AIMD, called on every ACK that advances snd_una.
//   * Below ssthresh  -> slow start: grow cwnd by the number of ACKed segments
//                        (exponential per RTT), capped at ssthresh.
//   * Above ssthresh  -> congestion avoidance: accumulate ACKed segments in
//                        snd_cwnd_cnt and raise cwnd by one segment once a full
//                        window has been acknowledged (linear, +1 per RTT).
// Both branches respect snd_cwnd_clamp so we never exceed the receiver/route.
// ---------------------------------------------------------------------------
void BPF_STRUCT_OPS(bpf_lesson20_cong_avoid, struct sock *sk, __u32 ack, __u32 acked)
{
	struct tcp_sock *tp = tcp_sk(sk);
	__u32 cwnd  = tp->snd_cwnd;
	__u32 clamp = tp->snd_cwnd_clamp;

	inc_metric(M_CONG_AVOID);

	// Only grow the window when the flow is actually cwnd-limited; an
	// application-limited flow must not inflate cwnd it never used.
	if (!tp->is_cwnd_limited)
		return;

	if (cwnd < tp->snd_ssthresh) {
		// Slow start (exponential): +acked per ACK, do not overshoot ssthresh.
		__u32 headroom = tp->snd_ssthresh - cwnd;
		__u32 inc = min(acked, headroom);
		cwnd += inc;
		tp->snd_cwnd = min(cwnd, clamp);
	} else {
		// Congestion avoidance (linear): +1 segment per RTT.
		__u32 cnt = tp->snd_cwnd_cnt + acked;
		if (cnt >= cwnd) {
			__u32 delta = cnt / cwnd;
			cnt -= delta * cwnd;
			cwnd += delta;
			tp->snd_cwnd = min(cwnd, clamp);
		}
		tp->snd_cwnd_cnt = cnt;
	}
}

// ---------------------------------------------------------------------------
// .undo_cwnd — called when TCP decides a loss was spurious (e.g. a reordering
// event undone by DSACK). We restore the larger of the current or the
// pre-reduction window. Matches tcp_reno_undo_cwnd().
// ---------------------------------------------------------------------------
__u32 BPF_STRUCT_OPS(bpf_lesson20_undo_cwnd, struct sock *sk)
{
	struct tcp_sock *tp = tcp_sk(sk);

	inc_metric(M_UNDO);
	return max(tp->snd_cwnd, tp->prior_cwnd);
}

// ---------------------------------------------------------------------------
// .set_state — optional. TCP notifies the CCA of TCP_CA_* state transitions
// (Open/Disorder/Recovery/Loss). We only account it here, but a real algorithm
// would reset its epoch on entry to TCP_CA_Loss.
// ---------------------------------------------------------------------------
void BPF_STRUCT_OPS(bpf_lesson20_set_state, struct sock *sk, __u8 new_state)
{
	inc_metric(M_SET_STATE);
}

// ---------------------------------------------------------------------------
// The instance. Creating the BPF_MAP_TYPE_STRUCT_OPS map from this variable is
// what registers "bpf_lesson20" with the kernel's TCP congestion framework —
// no kernel module, no reboot. name[] must be <= 15 chars + NUL.
// ---------------------------------------------------------------------------
SEC(".struct_ops")
struct tcp_congestion_ops bpf_lesson20 = {
	.init       = (void *)bpf_lesson20_init,
	.ssthresh   = (void *)bpf_lesson20_ssthresh,
	.cong_avoid = (void *)bpf_lesson20_cong_avoid,
	.undo_cwnd  = (void *)bpf_lesson20_undo_cwnd,
	.set_state  = (void *)bpf_lesson20_set_state,
	.flags      = TCP_CONG_NON_RESTRICTED,
	.name       = "bpf_lesson20",
};
