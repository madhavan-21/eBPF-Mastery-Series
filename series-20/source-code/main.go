package main

import (
	"fmt"
	"log"
	"os"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
)

// Metric slot layout — must match the M_* indices in main.bpf.c.
var metricLabels = []string{
	"init()        calls",
	"ssthresh()    calls (loss / MD events)",
	"cong_avoid()  calls (ACKs processed)",
	"undo_cwnd()   calls",
	"set_state()   calls",
}

func main() {
	log.Println("=================================================")
	log.Println("  eBPF Mastery: Lesson 20 — TCP CC via struct_ops")
	log.Println("=================================================")

	// struct_ops maps hold in-kernel state; lift the memlock rlimit first.
	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatalf("memlock: %v", err)
	}

	spec, err := ebpf.LoadCollectionSpec("main.bpf.o")
	if err != nil {
		log.Fatalf("Load spec: %v", err)
	}

	// Detect whether the toolchain parsed the `.struct_ops` instance into a
	// STRUCT_OPS map. Older cilium/ebpf (this module pins v0.12.3) does not
	// classify the `.struct_ops` ELF section, so no such map appears — see the
	// runtime caveat printed below and the lesson's "Common Mistakes".
	var structOpsSpec string
	for name, m := range spec.Maps {
		if m.Type == ebpf.StructOpsMap {
			structOpsSpec = name
		}
	}

	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		log.Printf("NewCollection: %v", err)
		log.Println("--------------------------------------------------")
		log.Println("Registering a TCP congestion algorithm requires:")
		log.Println("  * root / CAP_SYS_ADMIN (struct_ops load is privileged)")
		log.Println("  * a kernel with BTF (/sys/kernel/btf/vmlinux)")
		log.Println("  * a cilium/ebpf that parses `.struct_ops` (>= v0.15).")
		log.Println("With the pinned v0.12.3 you can still register the object")
		log.Println("with bpftool instead:")
		log.Println("  sudo bpftool struct_ops register main.bpf.o")
		log.Println("  sudo bpftool struct_ops list")
		log.Fatalln("--------------------------------------------------")
	}
	defer coll.Close()

	// Locate the created struct_ops map. If cilium/ebpf built and inserted it,
	// the algorithm is now registered and visible in
	// /proc/sys/net/ipv4/tcp_available_congestion_control.
	var structOps *ebpf.Map
	for _, m := range coll.Maps {
		if m.Type() == ebpf.StructOpsMap {
			structOps = m
		}
	}

	switch {
	case structOps != nil:
		// Pin so the registration survives even a loader crash; unpin on exit.
		pin := "/sys/fs/bpf/bpf_lesson20"
		_ = os.Remove(pin)
		if err := structOps.Pin(pin); err != nil {
			log.Printf("pin struct_ops map: %v", err)
		} else {
			defer os.Remove(pin)
		}
		log.Println("Registered TCP congestion algorithm: bpf_lesson20")
		log.Println("Enable it system-wide:")
		log.Println("  sudo sysctl -w net.ipv4.tcp_congestion_control=bpf_lesson20")
		log.Println("Verify it is available:")
		log.Println("  sysctl net.ipv4.tcp_available_congestion_control")
	case structOpsSpec != "":
		log.Printf("struct_ops map %q was parsed but not created — check kernel support.", structOpsSpec)
	default:
		log.Println("NOTE: this cilium/ebpf build did not create a struct_ops map.")
		log.Println("The callbacks loaded, but registration must be completed with:")
		log.Println("  sudo bpftool struct_ops register main.bpf.o")
	}

	metrics := coll.Maps["metrics"]
	numCPUs := runtime.NumCPU()

	log.Println("Holding registration. Press Ctrl-C to unregister and exit.")

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			printMetrics(metrics, numCPUs)
		case <-sig:
			fmt.Println("\nUnregistering bpf_lesson20 (freeing struct_ops map). Goodbye!")
			return
		}
	}
}

// printMetrics sums each per-CPU counter across all CPUs.
func printMetrics(m *ebpf.Map, n int) {
	if m == nil {
		return
	}
	fmt.Println("\n── Congestion-Control Callback Metrics ──")
	for i, label := range metricLabels {
		idx := uint32(i)
		perCPU := make([]uint64, n)
		if err := m.Lookup(&idx, &perCPU); err != nil {
			continue
		}
		var total uint64
		for _, v := range perCPU {
			total += v
		}
		fmt.Printf("  %-42s: %d\n", label, total)
	}
}
