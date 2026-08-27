CLANG ?= clang
BPFTOOL ?= bpftool
CFLAGS ?= -O2 -g -target bpf -D__TARGET_ARCH_x86

.PHONY: all clean

all: main.bpf.o loader

# struct_ops needs CO-RE/BTF, so generate vmlinux.h from the running kernel.
vmlinux.h:
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h

main.bpf.o: main.bpf.c vmlinux.h
	$(CLANG) $(CFLAGS) -c $< -o $@

loader: main.go
	go build -o loader main.go

clean:
	rm -f main.bpf.o loader vmlinux.h
