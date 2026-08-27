# Series 12: Cgroup-Based Resource Accounting

[![PDF Guide](https://img.shields.io/badge/PDF-Download-red?logo=adobe-acrobat-reader)](./series-12.pdf)
[![eBPF](https://img.shields.io/badge/eBPF-Kernel_Hook-orange)](https://ebpf.io/)

## What You Will Build

A container-native network accounting system that attaches a `sock_ops` eBPF program to the cgroup v2 hierarchy and tracks per-container TCP connections. Every time a process inside a cgroup establishes an inbound or outbound connection, the kernel fires the hook with full socket metadata (local/remote IP and ports) — no packet parsing, no sidecar proxy. Connections are keyed by their 4-tuple in a BPF hash map and streamed to user space by a Go loader.

## Real-World Usage

Used in production by: **Cilium Hubble (identity-aware flow observability), Datadog (container bandwidth monitoring)**

## BPF Hook

```
cgroup/sock_ops (Socket Operations, attached to a cgroup v2 hierarchy)
```

## Files

| File | Description |
|:-----|:------------|
| `series-12.pdf` | Full lesson PDF with architecture diagrams, code walkthrough, debugging guide |
| `source-code/main.bpf.c` | eBPF kernel-space program (C, compiled with `clang -target bpf`) |
| `source-code/main.go` | Go user-space loader using `github.com/cilium/ebpf` |
| `source-code/Makefile` | Build rules for the eBPF object file and Go binary |
| `source-code/go.mod` | Go module dependencies |

## Prerequisites

```bash
# Kernel 5.15+ with BTF enabled
ls /sys/kernel/btf/vmlinux   # Must exist

# cgroup v2 is required for cgroup eBPF attachment
mount | grep cgroup2         # Must show the cgroup2 filesystem

# Install build tools (Ubuntu/Debian)
sudo apt-get install -y clang llvm libbpf-dev linux-headers-$(uname -r) golang-go make
```

## Build & Run

```bash
cd source-code

# Step 1: Compile eBPF C → .o object + Go loader binary
make

# Step 2: Run (requires root — attaches sock_ops to /sys/fs/cgroup)
sudo ./loader

# Step 3: In another terminal, generate some connections
curl https://httpbin.org/get
curl https://google.com

# The loader prints per-connection LOCAL / REMOTE / EVENTS every few seconds
```

## Read the Full Lesson

Open [series-12.pdf](./series-12.pdf) for:
- Complete concept explanations from first principles
- Architecture and sequence diagrams
- Line-by-line code walkthrough
- bpftool debugging commands
- Verifier error reference
- Performance benchmarks
- Common mistakes & best practices

---

**Madhavan S** — SDE at Atatus | [LinkedIn](https://www.linkedin.com/in/madhavan-s21/) | [GitHub](https://github.com/madhavan-21)
