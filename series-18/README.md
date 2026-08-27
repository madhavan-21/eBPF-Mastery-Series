# Series 18: Tail Calls & Program Chaining

[![PDF Guide](https://img.shields.io/badge/PDF-Download-red?logo=adobe-acrobat-reader)](./series-18.pdf)
[![eBPF](https://img.shields.io/badge/eBPF-Kernel_Hook-orange)](https://ebpf.io/)

## What You Will Build

A modular XDP packet-processing pipeline composed with `bpf_tail_call`. A tiny entry program parses the Ethernet header and jumps — via a `BPF_MAP_TYPE_PROG_ARRAY` jump table — into independent per-protocol handlers (`handle_ipv4`, `handle_ipv6`), each counting packets in a per-CPU stats map. The Go loader fills the jump table before attaching, then prints per-protocol counts on a ticker.

## Real-World Usage

Used in production by: **Cilium (tail-call datapath), Meta Katran, Cloudflare L4 packet pipeline**

## BPF Hook

```
XDP (eXpress Data Path) — composed via BPF_MAP_TYPE_PROG_ARRAY tail calls
```

## Files

| File | Description |
|:-----|:------------|
| `series-18.pdf` | Full lesson PDF with architecture diagrams, code walkthrough, debugging guide |
| `source-code/main.bpf.c` | eBPF kernel-space program (C, compiled with `clang -target bpf`) |
| `source-code/main.go` | Go user-space loader using `github.com/cilium/ebpf` |
| `source-code/Makefile` | Build rules for the eBPF object file and Go binary |
| `source-code/go.mod` | Go module dependencies |

## Prerequisites

```bash
# Kernel 4.8+ (XDP; tail calls since 4.2)
uname -r

# Install build tools (Ubuntu/Debian)
sudo apt-get install -y clang llvm libbpf-dev linux-headers-$(uname -r) golang-go make
```

## Build & Run

```bash
cd source-code

# Step 1: Compile eBPF C → .o object + Go loader binary
make

# Step 2: Run (requires root); attaches ONLY the entry program to the iface
sudo ./loader -iface lo

# Step 3: In another terminal, drive both IPv4 and IPv6 traffic
ping -c 5 127.0.0.1
ping6 -c 5 ::1
# Watch the per-protocol counters: the IPv4/IPv6 counts are incremented
# INSIDE the tail-called handlers, proving the jump fired.
```

## Read the Full Lesson

Open [series-18.pdf](./series-18.pdf) for:
- Complete concept explanations from first principles
- Architecture and sequence diagrams
- Line-by-line code walkthrough
- bpftool debugging commands
- Verifier error reference
- Performance benchmarks
- Common mistakes & best practices

---

**Madhavan S** — SDE at Atatus | [LinkedIn](https://www.linkedin.com/in/madhavan-s21/) | [GitHub](https://github.com/madhavan-21)
