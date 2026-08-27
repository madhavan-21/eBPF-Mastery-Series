package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"hash/fnv"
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

// LUTSize must match LUT_SIZE in main.bpf.c (a prime for even distribution).
const LUTSize = 251

// Backend mirrors `struct backend` in main.bpf.c.
// The trailing padding keeps the Go layout at 12 bytes so it matches the
// C struct's alignment (a __u32 forces 4-byte alignment on the 6-byte MAC).
type Backend struct {
	Daddr uint32   // Backend IPv4 in network byte order
	Mac   [6]byte  // Backend destination MAC
	_     [2]byte  // Explicit padding to match the C struct size (12 bytes)
}

// The virtual backend pool. On a real deployment these are your app servers;
// here they are fake addresses/MACs so the lab runs without extra hosts.
var backendPool = []struct {
	IP  string
	MAC string
}{
	{"10.0.0.101", "02:00:00:00:00:01"},
	{"10.0.0.102", "02:00:00:00:00:02"},
	{"10.0.0.103", "02:00:00:00:00:03"},
}

func main() {
	ifaceName := flag.String("iface", "lo", "Interface to attach the XDP load balancer to")
	flag.Parse()

	log.Println("=====================================================")
	log.Println("  eBPF Mastery: Lesson 16 — XDP Maglev Load Balancer  ")
	log.Println("=====================================================")

	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatalf("memlock: %v", err)
	}

	spec, err := ebpf.LoadCollectionSpec("main.bpf.o")
	if err != nil {
		log.Fatalf("Load spec: %v (did you run 'make' first?)", err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		log.Fatalf("Collection: %v", err)
	}
	defer coll.Close()

	prog := coll.Programs["xdp_lb"]
	backendsMap := coll.Maps["backends"]
	lutMap := coll.Maps["maglev_lut"]
	metMap := coll.Maps["metrics"]

	// 1. Build the backend structs from the pool.
	backends := make([]Backend, len(backendPool))
	for i, b := range backendPool {
		ip := net.ParseIP(b.IP).To4()
		if ip == nil {
			log.Fatalf("bad backend IP: %s", b.IP)
		}
		mac, err := net.ParseMAC(b.MAC)
		if err != nil {
			log.Fatalf("bad backend MAC: %s: %v", b.MAC, err)
		}
		// LittleEndian.Uint32 of the network-order bytes yields a uint32 whose
		// in-memory (LE) representation is exactly the network-order bytes the
		// kernel needs to write straight into iph->daddr.
		backends[i].Daddr = binary.LittleEndian.Uint32(ip)
		copy(backends[i].Mac[:], mac)
	}

	// 2. Populate the backends array map.
	for i := range backends {
		if err := backendsMap.Put(uint32(i), backends[i]); err != nil {
			log.Fatalf("write backend %d: %v", i, err)
		}
	}

	// 3. Build the Maglev lookup table in user space and push it to the kernel.
	table := buildMaglev(backends, LUTSize)
	for slot := uint32(0); slot < LUTSize; slot++ {
		if err := lutMap.Put(slot, table[slot]); err != nil {
			log.Fatalf("write LUT slot %d: %v", slot, err)
		}
	}

	// 4. Report how evenly the LUT spread across the backend pool.
	dist := make([]int, len(backends))
	for _, id := range table {
		dist[id]++
	}
	log.Printf("Maglev LUT built: %d slots across %d backends", LUTSize, len(backends))
	for i, b := range backendPool {
		log.Printf("  backend[%d] %-15s %s  ->  %d slots (%.1f%%)",
			i, b.IP, b.MAC, dist[i], 100*float64(dist[i])/float64(LUTSize))
	}

	// 5. Attach the XDP program to the interface.
	iface, err := net.InterfaceByName(*ifaceName)
	if err != nil {
		log.Fatalf("interface %s: %v", *ifaceName, err)
	}
	l, err := link.AttachXDP(link.XDPOptions{
		Program:   prog,
		Interface: iface.Index,
		Flags:     link.XDPGenericMode, // Generic mode works on lo and in containers
	})
	if err != nil {
		log.Fatalf("attach XDP to %s: %v", *ifaceName, err)
	}
	defer l.Close()

	log.Printf("XDP load balancer attached to %s (index %d)", iface.Name, iface.Index)
	log.Println("NOTE: 'lo' is for load/verify only — XDP_TX on loopback is a no-op.")
	log.Println("      Real use needs a physical NIC (or veth) with driver/native XDP.")
	log.Println("Press Ctrl-C to detach.")

	numCPU := runtime.NumCPU()
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			printMetrics(metMap, numCPU)
		case <-sigChan:
			fmt.Println("\nDetaching XDP load balancer. Goodbye!")
			return
		}
	}
}

// printMetrics sums the per-CPU counters and prints the running totals.
func printMetrics(m *ebpf.Map, numCPU int) {
	labels := []string{"Total packets", "Load-balanced (TX)", "Passed to stack"}
	fmt.Println("\n── XDP Load Balancer Metrics ──")
	for i, label := range labels {
		idx := uint32(i)
		perCPU := make([]uint64, numCPU)
		if err := m.Lookup(&idx, &perCPU); err != nil {
			fmt.Printf("  %-22s: <err %v>\n", label, err)
			continue
		}
		var total uint64
		for _, v := range perCPU {
			total += v
		}
		fmt.Printf("  %-22s: %d\n", label, total)
	}
}

// buildMaglev implements the classic Maglev permutation-and-population
// algorithm (Google, NSDI 2016). Each backend proposes a preference
// permutation of the LUT slots; we then fill the table round-robin so every
// backend claims a near-equal, stable share of the slots.
func buildMaglev(backends []Backend, m uint32) []uint32 {
	n := len(backends)
	if n == 0 {
		return make([]uint32, m)
	}

	// permutation[i][j] = (offset_i + j*skip_i) mod m
	permutation := make([][]uint32, n)
	for i := 0; i < n; i++ {
		offset := offsetHash(backends[i]) % m
		skip := skipHash(backends[i])%(m-1) + 1 // 1..m-1, guarantees full coverage
		row := make([]uint32, m)
		for j := uint32(0); j < m; j++ {
			row[j] = (offset + j*skip) % m
		}
		permutation[i] = row
	}

	entry := make([]int32, m)
	for i := range entry {
		entry[i] = -1
	}
	next := make([]uint32, n)

	var filled uint32
	for {
		for i := 0; i < n; i++ {
			c := permutation[i][next[i]]
			for entry[c] >= 0 { // slot taken — try this backend's next choice
				next[i]++
				c = permutation[i][next[i]]
			}
			entry[c] = int32(i)
			next[i]++
			filled++
			if filled == m {
				out := make([]uint32, m)
				for k := range entry {
					out[k] = uint32(entry[k])
				}
				return out
			}
		}
	}
}

// offsetHash / skipHash derive the two Maglev seeds from a backend's identity
// (its IP + MAC) using two independently seeded FNV-1a hashes.
func offsetHash(b Backend) uint32 {
	h := fnv.New32a()
	h.Write(backendKey(b))
	return h.Sum32()
}

func skipHash(b Backend) uint32 {
	h := fnv.New32a()
	h.Write([]byte{0xa5}) // distinct seed so skip != offset
	h.Write(backendKey(b))
	return h.Sum32()
}

func backendKey(b Backend) []byte {
	key := make([]byte, 0, 10)
	var ip [4]byte
	binary.LittleEndian.PutUint32(ip[:], b.Daddr)
	key = append(key, ip[:]...)
	key = append(key, b.Mac[:]...)
	return key
}
