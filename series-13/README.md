# Series 13: Fentry/Fexit for Zero-Overhead Function Tracing

[![PDF Guide](https://img.shields.io/badge/PDF-Download-red?logo=adobe-acrobat-reader)](./series-13.pdf)
[![eBPF](https://img.shields.io/badge/eBPF-Kernel_Hook-orange)](https://ebpf.io/)

## What You Will Build

A high-performance kernel function tracer that attaches to `tcp_connect` using BTF-powered BPF trampolines. The fentry hook timestamps every outbound TCP connection attempt at function entry, and the fexit hook computes end-to-end latency while reading both the arguments and the return value. Latency, PID, and process name stream to a Go user-space monitor through a 256KB ring buffer — at roughly one-tenth the per-call overhead of an equivalent kprobe.

## Real-World Usage

Used in production by: **Meta retsnoop, bpftrace, Datadog kernel tracer**

## BPF Hook

```
fentry/fexit (BPF trampoline hooks)
```

## Files

| File | Description |
|:-----|:------------|
| `series-13.pdf` | Full lesson PDF with architecture diagrams, code walkthrough, debugging guide |
| `source-code/main.bpf.c` | eBPF kernel-space program (C, compiled with `clang -target bpf`) |
| `source-code/main.go` | Go user-space loader using `github.com/cilium/ebpf` |
| `source-code/Makefile` | Build rules for the eBPF object file and Go binary |
| `source-code/go.mod` | Go module dependencies |

## Prerequisites

```bash
# Kernel 5.5+ with BTF enabled (fentry/fexit require BPF trampoline support)
ls /sys/kernel/btf/vmlinux   # Must exist

# Install build tools (Ubuntu/Debian)
sudo apt-get install -y clang llvm libbpf-dev linux-headers-$(uname -r) golang-go make
```

## Build & Run

```bash
cd source-code

# Step 1: Compile eBPF C → .o object + Go loader binary
make

# Step 2: Run (requires root)
sudo ./loader

# Step 3: In another terminal, generate outbound TCP connections
curl https://example.com
curl https://httpbin.org/get
# The loader prints PID, COMM, and tcp_connect latency for each attempt
```

## Read the Full Lesson

Open [series-13.pdf](./series-13.pdf) for:
- Complete concept explanations from first principles
- Architecture and sequence diagrams
- Line-by-line code walkthrough
- bpftool debugging commands
- Verifier error reference
- Performance benchmarks
- Common mistakes & best practices

---

**Madhavan S** — SDE at Atatus | [LinkedIn](https://www.linkedin.com/in/madhavan-s21/) | [GitHub](https://github.com/madhavan-21)
