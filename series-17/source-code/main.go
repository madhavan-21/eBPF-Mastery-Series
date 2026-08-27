package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

// TTL_NS mirrors the value armed in main.bpf.c (10 seconds). The loader only
// uses it to display how long each entry has left before the KERNEL deletes
// it — the loader itself never deletes anything.
const ttlNs = uint64(10 * 1000000000)

// connVal mirrors `struct conn_val` in main.bpf.c byte-for-byte.
// last_seen (8) + packets (8) + bpf_timer (16) = 32 bytes.
type connVal struct {
	LastSeen uint64
	Packets  uint64
	Timer    [2]uint64
}

func main() {
	ifaceName := flag.String("iface", "lo", "Network interface to attach the XDP program to")
	flag.Parse()

	log.Println("=====================================================")
	log.Println("  eBPF Mastery: Lesson 17 — Self-Cleaning Conntrack  ")
	log.Println("=====================================================")

	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatalf("Failed to remove memlock limit: %v", err)
	}

	spec, err := ebpf.LoadCollectionSpec("main.bpf.o")
	if err != nil {
		log.Fatalf("Load spec: %v\nHave you run 'make' first?", err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		log.Fatalf("Collection: %v", err)
	}
	defer coll.Close()

	prog := coll.Programs["xdp_conntrack"]
	if prog == nil {
		log.Fatal("Program xdp_conntrack not found in object")
	}
	connsMap := coll.Maps["conns"]
	metricsMap := coll.Maps["metrics"]

	iface, err := net.InterfaceByName(*ifaceName)
	if err != nil {
		log.Fatalf("Find interface %s: %v", *ifaceName, err)
	}

	// Generic mode attaches everywhere, including loopback and containers.
	l, err := link.AttachXDP(link.XDPOptions{
		Program:   prog,
		Interface: iface.Index,
		Flags:     link.XDPGenericMode,
	})
	if err != nil {
		log.Fatalf("Attach XDP to %s: %v", *ifaceName, err)
	}
	defer l.Close()

	log.Printf("XDP conntrack attached to %s (index %d). TTL = 10s.", iface.Name, iface.Index)
	log.Println("The kernel timer expires idle entries on its own — this loader NEVER deletes.")
	log.Printf("Generate traffic, e.g.:  ping -c 3 127.0.0.1")
	log.Println("-----------------------------------------------------")

	numCPUs := runtime.NumCPU()

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			showMetrics(metricsMap, numCPUs)
			showConntrack(connsMap)
		case <-sigChan:
			fmt.Println("\nDetaching XDP program. Goodbye!")
			return
		}
	}
}

func showMetrics(m *ebpf.Map, n int) {
	labels := []string{"Total packets seen", "Entries created"}
	fmt.Println("\n── Metrics ──")
	for i, label := range labels {
		idx := uint32(i)
		vals := make([]uint64, n)
		if err := m.Lookup(&idx, &vals); err != nil {
			continue
		}
		var total uint64
		for _, v := range vals {
			total += v
		}
		fmt.Printf("  %-20s: %d\n", label, total)
	}
}

// showConntrack prints the LIVE table only. It reads; it does not delete.
// Watch entries appear on traffic and then vanish on their own after 10s.
func showConntrack(m *ebpf.Map) {
	now := monotonicNs()
	fmt.Println("── Live Conntrack Table (kernel-managed) ──")

	var key uint32
	var val connVal
	count := 0
	iter := m.Iterate()
	for iter.Next(&key, &val) {
		count++
		ip := make(net.IP, 4)
		binary.LittleEndian.PutUint32(ip, key)

		var ageNs uint64
		if now > val.LastSeen {
			ageNs = now - val.LastSeen
		}
		expiresIn := "expired (pending)"
		if ageNs < ttlNs {
			expiresIn = fmt.Sprintf("~%.1fs left", float64(ttlNs-ageNs)/1e9)
		}
		fmt.Printf("  %-15s  packets=%-6d  idle=%.1fs  %s\n",
			ip.String(), val.Packets, float64(ageNs)/1e9, expiresIn)
	}
	if err := iter.Err(); err != nil {
		fmt.Printf("  iterate error: %v\n", err)
	}
	if count == 0 {
		fmt.Println("  (empty — all connections have timed out and self-deleted)")
	}
}

// monotonicNs returns nanoseconds since boot, matching bpf_ktime_get_ns()
// under CLOCK_MONOTONIC. Reading /proc/uptime avoids extra dependencies.
func monotonicNs() uint64 {
	b, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(b))
	if len(fields) == 0 {
		return 0
	}
	secs, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return 0
	}
	return uint64(secs * 1e9)
}
