package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"os"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

// execEvent mirrors `struct exec_event` in main.bpf.c byte-for-byte.
// Field order, sizes and padding must match the C layout exactly.
type execEvent struct {
	PID      uint32
	PPID     uint32
	Comm     [16]byte
	Filename [64]byte
}

// Metric indices — must match enum metric_idx in main.bpf.c.
const (
	mExec = 0
	mDrop = 1
)

func main() {
	log.Println("=================================================")
	log.Println("  eBPF Mastery: Lesson 19 — CO-RE Exec Tracer    ")
	log.Println("=================================================")

	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatalf("memlock: %v", err)
	}

	// LoadCollectionSpec parses the CO-RE object. The BTF relocations baked
	// into main.bpf.o are resolved by the loader against the running kernel's
	// BTF at NewCollection() time — no kernel headers required at runtime.
	spec, err := ebpf.LoadCollectionSpec("main.bpf.o")
	if err != nil {
		log.Fatalf("Load spec: %v", err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		log.Fatalf("Collection (CO-RE relocation failed?): %v", err)
	}
	defer coll.Close()

	// Attach the program to the sched_process_exec tracepoint.
	tp, err := link.Tracepoint("sched", "sched_process_exec",
		coll.Programs["handle_exec"], nil)
	if err != nil {
		log.Fatalf("Attach tracepoint: %v", err)
	}
	defer tp.Close()

	rd, err := ringbuf.NewReader(coll.Maps["events"])
	if err != nil {
		log.Fatalf("Ring reader: %v", err)
	}
	defer rd.Close()

	metMap := coll.Maps["metrics"]
	numCPUs := runtime.NumCPU()

	// SIGINT/SIGTERM: close the reader to unblock rd.Read() and detach cleanly.
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigChan
		fmt.Println("\nDetaching. Goodbye!")
		rd.Close()
	}()

	// Print a metrics summary every 5s alongside the live event stream.
	go func() {
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for range ticker.C {
			showMetrics(metMap, numCPUs)
		}
	}()

	log.Println("Tracing process exec() system-wide. Run any command to see it.")
	fmt.Printf("%-8s %-8s %-16s %s\n", "PID", "PPID", "COMM", "FILENAME")

	for {
		rec, err := rd.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				return
			}
			log.Printf("read: %v", err)
			continue
		}

		var ev execEvent
		if err := binary.Read(bytes.NewReader(rec.RawSample), binary.LittleEndian, &ev); err != nil {
			continue
		}

		comm := string(bytes.TrimRight(ev.Comm[:], "\x00"))
		fname := string(bytes.TrimRight(ev.Filename[:], "\x00"))
		fmt.Printf("%-8d %-8d %-16s %s\n", ev.PID, ev.PPID, comm, fname)
	}
}

// showMetrics sums the per-CPU counters across all CPUs and prints them.
func showMetrics(m *ebpf.Map, n int) {
	labels := map[int]string{mExec: "Execs traced", mDrop: "Ringbuf drops"}
	fmt.Println("\n── CO-RE Tracer Metrics ──")
	for idx := 0; idx <= mDrop; idx++ {
		key := uint32(idx)
		vals := make([]uint64, n)
		if err := m.Lookup(&key, &vals); err != nil {
			continue
		}
		var total uint64
		for _, v := range vals {
			total += v
		}
		fmt.Printf("  %-16s: %d\n", labels[idx], total)
	}
	fmt.Println()
}
