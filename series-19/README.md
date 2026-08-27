# Series 19: CO-RE & BTF for Portable Programs

[![PDF Guide](https://img.shields.io/badge/PDF-Download-red?logo=adobe-acrobat-reader)](./series-19.pdf)
[![eBPF](https://img.shields.io/badge/eBPF-Kernel_Hook-orange)](https://ebpf.io/)

## What You Will Build

A portable process-execution tracer that is the poster child for CO-RE (Compile Once, Run Everywhere). It hooks the `sched_process_exec` tracepoint and reads pid, ppid (`real_parent->tgid`), comm, and the exec filename off `task_struct` using `BPF_CORE_READ` — BTF-relocated field accesses so one compiled object runs across kernels with different struct layouts. Events stream to user space through a `BPF_MAP_TYPE_RINGBUF`, and the Go loader resolves the relocations against the running kernel's BTF at load time — no kernel headers required.

## Real-World Usage

Used in production by: **the BCC→libbpf-tools migration, Cilium Tetragon, Parca, Pixie**

## BPF Hook

```
Tracepoint + CO-RE/BTF
```

## Files

| File | Description |
|:-----|:------------|
| `series-19.pdf` | Full lesson PDF with architecture diagrams, code walkthrough, debugging guide |
| `source-code/main.bpf.c` | eBPF kernel-space program (C, compiled with `clang -target bpf`) |
| `source-code/main.go` | Go user-space loader using `github.com/cilium/ebpf` |
| `source-code/Makefile` | Build rules for the eBPF object file and Go binary |
| `source-code/go.mod` | Go module dependencies |

## Prerequisites

```bash
# Kernel 5.8+ with BTF enabled (CONFIG_DEBUG_INFO_BTF=y)
ls /sys/kernel/btf/vmlinux   # Must exist

# Install build tools (Ubuntu/Debian)
sudo apt-get install -y clang llvm libbpf-dev linux-tools-common linux-tools-$(uname -r) golang-go make
```

## Build & Run

```bash
cd source-code

# Step 1: Generate vmlinux.h from BTF, compile eBPF C → .o object + Go loader
# (the Makefile's vmlinux.h target runs bpftool for you)
make

# Step 2: Run system-wide (requires root)
sudo ./loader
# Then in another terminal, trigger some exec() events:
# ls -la
# uname -a
```

## Read the Full Lesson

Open [series-19.pdf](./series-19.pdf) for:
- Complete concept explanations from first principles
- Architecture and sequence diagrams
- Line-by-line code walkthrough
- bpftool debugging commands
- Verifier error reference
- Performance benchmarks
- Common mistakes & best practices

---

**Madhavan S** — SDE at Atatus | [LinkedIn](https://www.linkedin.com/in/madhavan-s21/) | [GitHub](https://github.com/madhavan-21)
