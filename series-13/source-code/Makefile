CLANG ?= clang
CFLAGS ?= -O2 -g -target bpf -D__TARGET_ARCH_x86 -I.
BPFTOOL ?= bpftool

.PHONY: all clean

all: main.bpf.o loader

# Generate the CO-RE kernel type header from the running kernel's BTF.
# main.bpf.c includes <vmlinux.h>; -I. lets clang resolve it from this dir.
vmlinux.h:
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h

main.bpf.o: main.bpf.c vmlinux.h
	$(CLANG) $(CFLAGS) -c $< -o $@

loader: main.go
	go build -o loader main.go

clean:
	rm -f main.bpf.o loader vmlinux.h
