package main

import (
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

type ConnKey struct {
	LocalIP    uint32
	RemoteIP   uint32
	LocalPort  uint16
	RemotePort uint16
}

type ConnStats struct {
	Packets uint64
	Bytes   uint64
	Events  uint64
}

func ip4(n uint32) string {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, n)
	return net.IP(b).String()
}

func main() {
	log.Println("=================================================")
	log.Println("  eBPF Mastery: Lesson 12 — Cgroup Accounting    ")
	log.Println("=================================================")

	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatalf("memlock: %v", err)
	}

	spec, err := ebpf.LoadCollectionSpec("main.bpf.o")
	if err != nil {
		log.Fatalf("Load: %v", err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		log.Fatalf("Collection: %v", err)
	}
	defer coll.Close()

	cgroupPath := "/sys/fs/cgroup"
	l, err := link.AttachCgroup(link.CgroupOptions{
		Path:    cgroupPath,
		Attach:  ebpf.AttachCGroupSockOps,
		Program: coll.Programs["track_connections"],
	})
	if err != nil {
		log.Fatalf("Attach cgroup: %v", err)
	}
	defer l.Close()

	connMap := coll.Maps["conn_stats"]
	log.Println("Tracking cgroup connections. Ctrl-C to exit.")

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			showConnections(connMap)
		case <-sigChan:
			fmt.Println("\nGoodbye!")
			return
		}
	}
}

func showConnections(m *ebpf.Map) {
	fmt.Printf("\n%-22s %-22s %-8s\n", "LOCAL", "REMOTE", "EVENTS")
	var k ConnKey
	var v ConnStats
	iter := m.Iterate()
	count := 0
	for iter.Next(&k, &v) && count < 20 {
		local := fmt.Sprintf("%s:%d", ip4(k.LocalIP), k.LocalPort)
		remote := fmt.Sprintf("%s:%d", ip4(k.RemoteIP), k.RemotePort)
		fmt.Printf("%-22s %-22s %-8d\n", local, remote, v.Events)
		count++
	}
}
