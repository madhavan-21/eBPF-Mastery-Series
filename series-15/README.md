# Series 15: LSM Hooks for Runtime Security Policies

[![PDF Guide](https://img.shields.io/badge/PDF-Download-red?logo=adobe-acrobat-reader)](./series-15.pdf)
[![eBPF](https://img.shields.io/badge/eBPF-Kernel_Hook-orange)](https://ebpf.io/)

## What You Will Build

Enforce a runtime execution-control policy in the kernel using the BPF LSM `bprm_check_security` hook. The eBPF program reads the target binary's inode via CO-RE, checks it against a hot-updatable BPF hash-map blocklist, and returns `-EPERM` to abort the `execve` before the process image is replaced. Denied events (pid, comm, inode) stream to user space over a ring buffer, with lockless per-CPU allow/deny counters.

## Real-World Usage

Used in production by: **Google KRSI, Cilium Tetragon, and the eBPF tooling behind Falco**

## BPF Hook

```
BPF LSM (lsm/bprm_check_security)
```

## Files

| File | Description |
|:-----|:------------|
| `series-15.pdf` | Full lesson PDF with architecture diagrams, code walkthrough, debugging guide |
| `source-code/main.bpf.c` | eBPF kernel-space program (C, compiled with `clang -target bpf`) |
| `source-code/main.go` | Go user-space loader using `github.com/cilium/ebpf` |
| `source-code/Makefile` | Build rules for the eBPF object file and Go binary |
| `source-code/go.mod` | Go module dependencies |

## Prerequisites

```bash
# Kernel 5.7+ with CONFIG_BPF_LSM=y and BTF enabled
ls /sys/kernel/btf/vmlinux          # Must exist (CO-RE needs BTF)

# 'bpf' must be an active LSM
grep -o bpf /sys/kernel/security/lsm   # Must print "bpf"
# If it is missing, add lsm=...,bpf to the kernel cmdline and reboot.

# Install build tools (Ubuntu/Debian)
sudo apt-get install -y clang llvm libbpf-dev linux-headers-$(uname -r) golang-go make bpftool
```

## Build & Run

```bash
cd source-code

# Step 1: Generate vmlinux.h (CO-RE types), compile eBPF C → .o + Go loader
make

# Step 2: Run (requires root). Blocks execve of the given binary by inode.
sudo ./loader -block /bin/false

# Step 3: In another terminal, prove the policy is enforced:
/bin/false ; echo "exit=$?"
# bash: /bin/false: Permission denied   (exit=126)
# Every other binary still runs normally.
```

## Read the Full Lesson

Open [series-15.pdf](./series-15.pdf) for:
- Complete concept explanations from first principles
- Architecture and sequence diagrams
- Line-by-line code walkthrough
- bpftool debugging commands
- Verifier error reference
- Performance benchmarks
- Common mistakes & best practices

---

**Madhavan S** — SDE at Atatus | [LinkedIn](https://www.linkedin.com/in/madhavan-s21/) | [GitHub](https://github.com/madhavan-21)
