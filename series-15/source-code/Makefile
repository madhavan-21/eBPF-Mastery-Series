CLANG ?= clang
BPFTOOL ?= bpftool
CFLAGS ?= -O2 -g -target bpf -D__TARGET_ARCH_x86

.PHONY: all clean

all: main.bpf.o loader

# Generate CO-RE kernel type definitions from the running kernel's BTF.
# Regenerated on each machine so the types match the local kernel.
vmlinux.h:
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h

main.bpf.o: main.bpf.c vmlinux.h
	$(CLANG) $(CFLAGS) -c $< -o $@

loader: main.go
	go build -o loader main.go

clean:
	rm -f main.bpf.o loader vmlinux.h
