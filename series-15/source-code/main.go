package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

// event mirrors `struct event` in main.bpf.c. Field order and sizes must
// match the C layout exactly so the ring-buffer bytes decode correctly.
type event struct {
	Ino  uint64
	Pid  uint32
	Comm [16]byte
}

func main() {
	blockPath := flag.String("block", "/bin/false", "path to the binary whose execve should be blocked")
	interval := flag.Duration("interval", 5*time.Second, "how often to print allow/deny metrics")
	flag.Parse()

	log.Println("=================================================")
	log.Println("  eBPF Mastery: Lesson 15 — BPF LSM Exec Guard   ")
	log.Println("=================================================")

	if err := checkLSM(); err != nil {
		log.Printf("WARNING: %v", err)
	}

	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatalf("remove memlock: %v", err)
	}

	spec, err := ebpf.LoadCollectionSpec("main.bpf.o")
	if err != nil {
		log.Fatalf("load spec: %v", err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		log.Fatalf("new collection: %v", err)
	}
	defer coll.Close()

	prog := coll.Programs["bprm_check"]
	blocklist := coll.Maps["blocklist"]
	metrics := coll.Maps["metrics"]
	eventsMap := coll.Maps["events"]

	// Resolve the target binary's inode number and add it to the blocklist.
	// The kernel program keys purely on the inode, so a path rename cannot
	// bypass the policy.
	var st syscall.Stat_t
	if err := syscall.Stat(*blockPath, &st); err != nil {
		log.Fatalf("stat %s: %v", *blockPath, err)
	}
	ino := uint64(st.Ino)
	if err := blocklist.Put(ino, uint8(1)); err != nil {
		log.Fatalf("blocklist put: %v", err)
	}
	log.Printf("Policy: deny execve of %s (inode %d)", *blockPath, ino)

	// Attach the LSM program to the bprm_check_security hook.
	lnk, err := link.AttachLSM(link.LSMOptions{Program: prog})
	if err != nil {
		log.Fatalf("attach LSM (needs kernel 5.7+ with CONFIG_BPF_LSM and bpf in active LSMs): %v", err)
	}
	defer lnk.Close()
	log.Println("LSM program attached to bprm_check_security. Enforcement is live.")

	// Consume denied-exec events from the ring buffer.
	rd, err := ringbuf.NewReader(eventsMap)
	if err != nil {
		log.Fatalf("ringbuf reader: %v", err)
	}
	defer rd.Close()

	go func() {
		var ev event
		for {
			rec, err := rd.Read()
			if err != nil {
				if errors.Is(err, ringbuf.ErrClosed) {
					return
				}
				log.Printf("ringbuf read: %v", err)
				continue
			}
			if err := binary.Read(bytes.NewReader(rec.RawSample), binary.LittleEndian, &ev); err != nil {
				log.Printf("decode event: %v", err)
				continue
			}
			fmt.Printf("[DENIED] execve blocked  pid=%-7d comm=%-16s inode=%d\n",
				ev.Pid, commStr(ev.Comm[:]), ev.Ino)
		}
	}()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	ticker := time.NewTicker(*interval)
	defer ticker.Stop()

	numCPU := runtime.NumCPU()
	for {
		select {
		case <-ticker.C:
			printMetrics(metrics, numCPU)
		case <-sig:
			fmt.Println("\nDetaching LSM policy. Goodbye!")
			rd.Close()
			return
		}
	}
}

// printMetrics sums the per-CPU allow/deny counters across every CPU.
func printMetrics(m *ebpf.Map, numCPU int) {
	allowed := readMetric(m, M_ALLOWED, numCPU)
	denied := readMetric(m, M_DENIED, numCPU)
	fmt.Println("\n── LSM Exec Metrics ──")
	fmt.Printf("  Allowed execs : %d\n", allowed)
	fmt.Printf("  Denied  execs : %d\n", denied)
}

const (
	M_ALLOWED uint32 = 0
	M_DENIED  uint32 = 1
)

func readMetric(m *ebpf.Map, idx uint32, numCPU int) uint64 {
	vals := make([]uint64, numCPU)
	if err := m.Lookup(&idx, &vals); err != nil {
		return 0
	}
	var sum uint64
	for _, v := range vals {
		sum += v
	}
	return sum
}

// commStr trims a fixed-size, NUL-padded kernel comm buffer to a Go string.
func commStr(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

// checkLSM verifies that the BPF LSM is actually enabled in the running
// kernel. Without "bpf" in the active LSM list, AttachLSM will fail.
func checkLSM() error {
	data, err := os.ReadFile("/sys/kernel/security/lsm")
	if err != nil {
		return fmt.Errorf("cannot read /sys/kernel/security/lsm: %v (is securityfs mounted?)", err)
	}
	active := strings.TrimSpace(string(data))
	for _, m := range strings.Split(active, ",") {
		if m == "bpf" {
			return nil
		}
	}
	return fmt.Errorf("'bpf' is not in the active LSM list (%s); boot with lsm=...,bpf on the kernel cmdline", active)
}
