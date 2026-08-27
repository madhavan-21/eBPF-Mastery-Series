package main

import (
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

// Jump-table slots. These MUST match the PROG_IPV4 / PROG_IPV6 indices
// declared in main.bpf.c.
const (
	progIPv4 = 0
	progIPv6 = 1
)

// Stats indices. These MUST match STAT_* in main.bpf.c.
const (
	statIPv4  = 0
	statIPv6  = 1
	statOther = 2
)

func main() {
	ifaceName := flag.String("iface", "lo", "Network interface to attach the XDP entry program to")
	flag.Parse()

	log.Println("=====================================================")
	log.Println("  eBPF Mastery: Lesson 18 — Tail Calls & Chaining    ")
	log.Println("=====================================================")

	// 1. Lift the RLIMIT_MEMLOCK ceiling so map/prog allocation is not capped
	//    (required on kernels before 5.11).
	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatalf("remove memlock: %v", err)
	}

	// 2. Load the compiled ELF, which contains three XDP programs plus the
	//    jmp_table (PROG_ARRAY) and stats (PERCPU_ARRAY) maps.
	spec, err := ebpf.LoadCollectionSpec("main.bpf.o")
	if err != nil {
		log.Fatalf("load spec: %v (did you run 'make'?)", err)
	}

	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		log.Fatalf("new collection: %v", err)
	}
	defer coll.Close()

	// 3. Grab the three programs by their C function names, plus the two maps.
	entry := coll.Programs["xdp_dispatch"]
	handleIPv4 := coll.Programs["handle_ipv4"]
	handleIPv6 := coll.Programs["handle_ipv6"]
	if entry == nil || handleIPv4 == nil || handleIPv6 == nil {
		log.Fatal("could not find all three XDP programs in the collection")
	}

	jmpTable := coll.Maps["jmp_table"]
	statsMap := coll.Maps["stats"]
	if jmpTable == nil || statsMap == nil {
		log.Fatal("could not find jmp_table and/or stats maps")
	}

	// 4. Populate the jump table BEFORE attaching the entry program. Each Put
	//    writes the callee program's FD into a PROG_ARRAY slot. Until a slot is
	//    filled, bpf_tail_call to it is a no-op and the entry program falls
	//    through to XDP_PASS. Doing this first avoids dropping the callees.
	if err := jmpTable.Put(uint32(progIPv4), handleIPv4); err != nil {
		log.Fatalf("jmp_table[%d] = handle_ipv4: %v", progIPv4, err)
	}
	if err := jmpTable.Put(uint32(progIPv6), handleIPv6); err != nil {
		log.Fatalf("jmp_table[%d] = handle_ipv6: %v", progIPv6, err)
	}
	log.Println("jmp_table populated: [0]=handle_ipv4, [1]=handle_ipv6")

	// 5. Attach ONLY the entry program to the interface. The callees are reached
	//    exclusively through tail calls, so they are never attached directly.
	iface, err := net.InterfaceByName(*ifaceName)
	if err != nil {
		log.Fatalf("interface %q: %v", *ifaceName, err)
	}

	l, err := link.AttachXDP(link.XDPOptions{
		Program:   entry,
		Interface: iface.Index,
		// Generic mode works everywhere, including loopback and containers.
		Flags: link.XDPGenericMode,
	})
	if err != nil {
		log.Fatalf("attach XDP to %s: %v", iface.Name, err)
	}
	defer func() {
		log.Println("detaching XDP entry program...")
		l.Close()
	}()

	log.Printf("entry program attached to %s (ifindex %d)", iface.Name, iface.Index)
	log.Println("generate traffic, e.g.: ping -c3 127.0.0.1 && ping6 -c3 ::1")
	log.Println("press Ctrl-C to detach.")

	numCPU := runtime.NumCPU()

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)

	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			printStats(statsMap, numCPU)
		case <-sigChan:
			fmt.Println("\nsignal received — shutting down. Goodbye!")
			return
		}
	}
}

// printStats reads the PERCPU_ARRAY. Each Lookup returns one value per CPU, so
// we sum the slice to get the global count for that index.
func printStats(m *ebpf.Map, numCPU int) {
	labels := map[int]string{
		statIPv4:  "IPv4",
		statIPv6:  "IPv6",
		statOther: "Other",
	}

	fmt.Println("\n── Per-Protocol Packet Stats ──")
	for idx := statIPv4; idx <= statOther; idx++ {
		perCPU := make([]uint64, numCPU)
		if err := m.Lookup(uint32(idx), &perCPU); err != nil {
			fmt.Printf("  %-6s: <lookup error: %v>\n", labels[idx], err)
			continue
		}
		var total uint64
		for _, v := range perCPU {
			total += v
		}
		fmt.Printf("  %-6s: %d packets\n", labels[idx], total)
	}
}
