# Series 17: BPF Timers for Autonomous Map Cleanup

[![PDF Guide](https://img.shields.io/badge/PDF-Download-red?logo=adobe-acrobat-reader)](./series-17.pdf)
[![eBPF](https://img.shields.io/badge/eBPF-Kernel_Hook-orange)](https://ebpf.io/)

## What You Will Build

A self-cleaning connection-tracking map. An XDP program feeds a BPF hash map keyed by source IP, where every value embeds its own `struct bpf_timer`. When a flow goes idle past a 10-second TTL, an in-kernel timer callback deletes the entry itself — no user-space garbage-collection loop. The Go loader only reads and prints the live table, so you can watch entries appear on traffic and vanish on their own.

## Real-World Usage

Used in production by: **Cilium (conntrack garbage collection), Meta Katran (LRU flow tables)**

## BPF Hook

```
XDP (eXpress Data Path) + in-kernel bpf_timer callbacks
```

## Files

| File | Description |
|:-----|:------------|
| `series-17.pdf` | Full lesson PDF with architecture diagrams, code walkthrough, debugging guide |
| `source-code/main.bpf.c` | eBPF kernel-space program (C, compiled with `clang -target bpf`) |
| `source-code/main.go` | Go user-space loader using `github.com/cilium/ebpf` |
| `source-code/Makefile` | Build rules for the eBPF object file and Go binary |
| `source-code/go.mod` | Go module dependencies |

## Prerequisites

```bash
# Kernel 5.15+ with BTF enabled (bpf_timer was added in 5.15)
ls /sys/kernel/btf/vmlinux   # Must exist

# Install build tools (Ubuntu/Debian)
sudo apt-get install -y clang llvm libbpf-dev linux-headers-$(uname -r) golang-go make bpftool
```

## Build & Run

```bash
cd source-code

# Step 1: Generate vmlinux.h, compile eBPF C → .o object, build the Go loader
make

# Step 2: Run (requires root). Attaches XDP to the given interface.
sudo ./loader -iface lo

# Step 3: In another terminal, create some flows
ping -c 3 127.0.0.1
# Watch the loader print the entry, then remove it on its own after ~10s.
# Confirm the kernel did it — the loader never deletes:
sudo bpftool map dump name conns
```

## Read the Full Lesson

Open [series-17.pdf](./series-17.pdf) for:
- Complete concept explanations from first principles
- Architecture and sequence diagrams
- Line-by-line code walkthrough
- bpftool debugging commands
- Verifier error reference
- Performance benchmarks
- Common mistakes & best practices

---

**Madhavan S** — SDE at Atatus | [LinkedIn](https://www.linkedin.com/in/madhavan-s21/) | [GitHub](https://github.com/madhavan-21)
