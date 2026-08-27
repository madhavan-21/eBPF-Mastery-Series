CLANG    ?= clang
BPFTOOL  ?= bpftool
CFLAGS   ?= -O2 -g -target bpf -D__TARGET_ARCH_x86
VMLINUX  ?= /sys/kernel/btf/vmlinux

.PHONY: all clean

all: main.bpf.o loader

# Generate the CO-RE header from the running kernel's BTF. This is what makes
# the object portable: it captures the target struct layouts at build time and
# libbpf relocates them against the actual kernel at load time.
vmlinux.h:
	$(BPFTOOL) btf dump file $(VMLINUX) format c > vmlinux.h

main.bpf.o: main.bpf.c vmlinux.h
	$(CLANG) $(CFLAGS) -c $< -o $@

loader: main.go
	go build -o loader main.go

clean:
	rm -f main.bpf.o loader vmlinux.h
