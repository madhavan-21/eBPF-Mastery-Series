# Series 20: BPF Struct Ops for Custom TCP Congestion Control

[![PDF Guide](https://img.shields.io/badge/PDF-Download-red?logo=adobe-acrobat-reader)](./series-20.pdf)
[![eBPF](https://img.shields.io/badge/eBPF-Kernel_Hook-orange)](https://ebpf.io/)

## What You Will Build

Implement a real, custom TCP congestion control algorithm — `bpf_lesson20`, a correct Reno-style AIMD controller — entirely in eBPF via `struct tcp_congestion_ops`. Load it into a running kernel through BPF `struct_ops` with no kernel module and no reboot, then enable it with a single `sysctl` and watch the congestion window respond to loss in real time.

## Real-World Usage

Used in production by: **Google BBR (google.com / YouTube), Meta (pluggable congestion control at scale), and academic CCA research (Copa, PCC, Pantheon)**

## BPF Hook

```
struct_ops (BPF_PROG_TYPE_STRUCT_OPS / BPF_MAP_TYPE_STRUCT_OPS — tcp_congestion_ops)
```

## Files

| File | Description |
|:-----|:------------|
| `series-20.pdf` | Full lesson PDF with architecture diagrams, code walkthrough, debugging guide |
| `source-code/main.bpf.c` | eBPF kernel-space program (C, compiled with `clang -target bpf`) |
| `source-code/main.go` | Go user-space loader using `github.com/cilium/ebpf` |
| `source-code/Makefile` | Build rules for the eBPF object file and Go binary |
| `source-code/go.mod` | Go module dependencies |

## Prerequisites

```bash
# Kernel 5.6+ with BTF enabled (struct_ops + TCP congestion ops from BPF)
ls /sys/kernel/btf/vmlinux   # Must exist

# Install build tools (Ubuntu/Debian)
sudo apt-get install -y clang llvm libbpf-dev linux-tools-common linux-headers-$(uname -r) golang-go make
```

## Build & Run

```bash
cd source-code

# Step 1: Generate vmlinux.h, compile eBPF C → .o object, build the Go loader
make

# Step 2: Register the algorithm.
# Recommended path (bpftool uses libbpf and fully supports struct_ops):
sudo bpftool struct_ops register main.bpf.o
sudo bpftool struct_ops list

# Alternatively run the Go loader (holds the registration until Ctrl-C):
sudo ./loader

# Step 3: Use it and verify
sysctl net.ipv4.tcp_available_congestion_control        # bpf_lesson20 appears
sudo sysctl -w net.ipv4.tcp_congestion_control=bpf_lesson20
# ...or per-socket: setsockopt(fd, IPPROTO_TCP, TCP_CONGESTION, "bpf_lesson20", 12)

# Step 4: Unregister when done
sudo bpftool struct_ops unregister name bpf_lesson20
```

> Note: this module pins `cilium/ebpf v0.12.3`, which does not yet parse the `.struct_ops` section into a map, so registration is done via `bpftool struct_ops register` (or bump to cilium/ebpf ≥ v0.15). The kernel object itself is correct on any 5.6+ BTF kernel — see the lesson's "Common Mistakes" section.

## Read the Full Lesson

Open [series-20.pdf](./series-20.pdf) for:
- Complete concept explanations from first principles
- Architecture and sequence diagrams
- Line-by-line code walkthrough
- bpftool debugging commands
- Verifier error reference
- Performance benchmarks
- Common mistakes & best practices

---

**Madhavan S** — SDE at Atatus | [LinkedIn](https://www.linkedin.com/in/madhavan-s21/) | [GitHub](https://github.com/madhavan-21)
