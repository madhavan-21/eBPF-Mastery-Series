package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

type Event struct {
	PID       uint32
	LatencyNs uint64
	Comm      [16]byte
}

func main() {
	log.Println("=================================================")
	log.Println("  eBPF Mastery: Lesson 13 — Fentry/Fexit Tracing ")
	log.Println("=================================================")

	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatalf("memlock: %v", err)
	}

	spec, err := ebpf.LoadCollectionSpec("main.bpf.o")
	if err != nil { log.Fatalf("Load: %v", err) }
	coll, err := ebpf.NewCollection(spec)
	if err != nil { log.Fatalf("Collection: %v", err) }
	defer coll.Close()

	feLink, err := link.AttachTracing(link.TracingOptions{
		Program: coll.Programs["trace_tcp_connect_entry"],
	})
	if err != nil { log.Fatalf("Attach fentry: %v", err) }
	defer feLink.Close()

	fxLink, err := link.AttachTracing(link.TracingOptions{
		Program: coll.Programs["trace_tcp_connect_exit"],
	})
	if err != nil { log.Fatalf("Attach fexit: %v", err) }
	defer fxLink.Close()

	rd, err := ringbuf.NewReader(coll.Maps["events"])
	if err != nil { log.Fatalf("Ring reader: %v", err) }
	defer rd.Close()

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)
	go func() { <-sigChan; rd.Close() }()

	log.Println("Tracing tcp_connect. Generate connections with curl.")
	fmt.Printf("%-8s %-16s %-15s\n", "PID", "COMM", "LATENCY")

	for {
		rec, err := rd.Read()
		if err != nil { return }
		var ev Event
		if err := binary.Read(bytes.NewReader(rec.RawSample), binary.LittleEndian, &ev); err != nil {
			continue
		}
		comm := string(bytes.TrimRight(ev.Comm[:], "\x00"))
		lat := fmt.Sprintf("%.1fus", float64(ev.LatencyNs)/1000)
		fmt.Printf("%-8d %-16s %-15s\n", ev.PID, comm, lat)
	}
}
