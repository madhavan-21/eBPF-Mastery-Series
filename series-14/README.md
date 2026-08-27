# Series 14: BPF Iterator for /proc Replacement

[![PDF Guide](https://img.shields.io/badge/PDF-Download-red?logo=adobe-acrobat-reader)](./series-14.pdf)
[![eBPF](https://img.shields.io/badge/eBPF-Kernel_Hook-orange)](https://ebpf.io/)

## What You Will Build

Replace `/proc` file parsing with an in-kernel BPF iterator. An `iter/task` program walks the entire kernel `task_struct` list and streams PID, TGID and comm through seq_file. The Go loader attaches the iterator and drains the whole process table with a single `read()` — no per-process syscalls, no text parsing.

## Real-World Usage

Used in production by: **bpftool (prog/map list), Meta (bpf_iter authors), Cilium**

## BPF Hook

```
BPF Iterator (iter/task)
```

## Files

| File | Description |
|:-----|:------------|
| `series-14.pdf` | Full lesson PDF with architecture diagrams, code walkthrough, debugging guide |
| `source-code/main.bpf.c` | eBPF kernel-space program (C, compiled with `clang -target bpf`) |
| `source-code/main.go` | Go user-space loader using `github.com/cilium/ebpf` |
| `source-code/Makefile` | Build rules for the eBPF object file and Go binary |
| `source-code/go.mod` | Go module dependencies |

## Prerequisites

```bash
# Kernel 5.8+ with BTF enabled (bpf_iter requires 5.8+)
ls /sys/kernel/btf/vmlinux   # Must exist

# Install build tools (Ubuntu/Debian)
sudo apt-get install -y clang llvm libbpf-dev linux-headers-$(uname -r) golang-go make
```

## Build & Run

```bash
cd source-code

# Step 1: Compile eBPF C → .o object + Go loader binary
make

# Step 2: Run (requires root) — dumps the full process table via iter/task
sudo ./loader

# Compare the iterator output against the traditional /proc view:
ps -eo pid,tgid,comm | head

# Optional: pin the iterator and cat it like a file
sudo bpftool prog list | grep iter
sudo bpftool iter pin id <ID> /sys/fs/bpf/my_iter
cat /sys/fs/bpf/my_iter
```

## Read the Full Lesson

Open [series-14.pdf](./series-14.pdf) for:
- Complete concept explanations from first principles
- Architecture and sequence diagrams
- Line-by-line code walkthrough
- bpftool debugging commands
- Verifier error reference
- Performance benchmarks
- Common mistakes & best practices

---

**Madhavan S** — SDE at Atatus | [LinkedIn](https://www.linkedin.com/in/madhavan-s21/) | [GitHub](https://github.com/madhavan-21)
