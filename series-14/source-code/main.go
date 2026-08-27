package main

import (
	"fmt"
	"io"
	"log"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

func main() {
	log.Println("=================================================")
	log.Println("  eBPF Mastery: Lesson 14 — BPF Iterator         ")
	log.Println("=================================================")

	if err := rlimit.RemoveMemlock(); err != nil { log.Fatalf("memlock: %v", err) }

	spec, err := ebpf.LoadCollectionSpec("main.bpf.o")
	if err != nil { log.Fatalf("Load: %v", err) }
	coll, err := ebpf.NewCollection(spec)
	if err != nil { log.Fatalf("Collection: %v", err) }
	defer coll.Close()

	it, err := link.AttachIter(link.IterOptions{
		Program: coll.Programs["list_tasks"],
	})
	if err != nil { log.Fatalf("Attach iter: %v", err) }
	defer it.Close()

	rd, err := it.Open()
	if err != nil { log.Fatalf("Open iter: %v", err) }
	defer rd.Close()

	data, err := io.ReadAll(rd)
	if err != nil { log.Fatalf("Read: %v", err) }

	fmt.Println("=== Process List via BPF Iterator ===")
	fmt.Println(string(data))
}
