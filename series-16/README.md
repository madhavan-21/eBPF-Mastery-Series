# Series 16: XDP Load Balancer with Consistent Hashing

[![PDF Guide](https://img.shields.io/badge/PDF-Download-red?logo=adobe-acrobat-reader)](./series-16.pdf)
[![eBPF](https://img.shields.io/badge/eBPF-Kernel_Hook-orange)](https://ebpf.io/)

## What You Will Build

A Layer-4 load balancer that runs at NIC speed with XDP. It hashes each packet's 5-tuple into a prime-sized **Maglev lookup table** to pick a backend, DNATs the destination IP (with an incremental IPv4 checksum fix), rewrites the Ethernet MACs, and `XDP_TX`es the frame to the backend — statelessly, with connection affinity and minimal disruption when the pool scales.

## Real-World Usage

Used in production by: **Meta Katran, Google Maglev, Cloudflare Unimog**

## BPF Hook

```
XDP (eXpress Data Path)
```

## Files

| File | Description |
|:-----|:------------|
| `series-16.pdf` | Full lesson PDF with architecture diagrams, code walkthrough, debugging guide |
| `source-code/main.bpf.c` | eBPF kernel-space program (C, compiled with `clang -target bpf`) |
| `source-code/main.go` | Go user-space loader using `github.com/cilium/ebpf` |
| `source-code/Makefile` | Build rules for the eBPF object file and Go binary |
| `source-code/go.mod` | Go module dependencies |

## Prerequisites

```bash
# Kernel 5.4+ with BTF enabled
ls /sys/kernel/btf/vmlinux   # Must exist

# Install build tools (Ubuntu/Debian)
sudo apt-get install -y clang llvm libbpf-dev linux-headers-$(uname -r) golang-go make
```

## Build & Run

```bash
cd source-code

# Step 1: Compile eBPF C → .o object + Go loader binary
make

# Step 2: Run (requires root). Default interface is lo for load/verify.
sudo ./loader -iface lo

# The loader prints the Maglev slot distribution across backends, then metrics.
# NOTE: XDP_TX is a no-op on loopback — for real DNAT + forwarding, attach to a
# physical NIC (or a veth pair) that supports driver/native XDP:
#   sudo ./loader -iface eth0
```

## Read the Full Lesson

Open [series-16.pdf](./series-16.pdf) for:
- Complete concept explanations from first principles
- Architecture and sequence diagrams
- Line-by-line code walkthrough
- bpftool debugging commands
- Verifier error reference
- Performance benchmarks
- Common mistakes & best practices

---

**Madhavan S** — SDE at Atatus | [LinkedIn](https://www.linkedin.com/in/madhavan-s21/) | [GitHub](https://github.com/madhavan-21)
