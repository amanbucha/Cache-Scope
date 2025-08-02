CLANG = clang
LLC = llc
ARCH = $(shell uname -m | sed 's/x86_64/x86/')

# Directories
LIBBPF_DIR = /usr/include
VMLINUX_H = vmlinux.h

# Targets
TARGET = cache_loader
BPF_OBJ = cache_profiler.bpf.o
SKEL = cache_profiler.skel.h

# Flags
CFLAGS = -g -O2 -Wall -I$(LIBBPF_DIR)
BPF_CFLAGS = -g -O2 -target bpf -D__TARGET_ARCH_$(ARCH)

.PHONY: all clean vmlinux

all: $(TARGET)

# Generate vmlinux.h (contains kernel types)
$(VMLINUX_H):
	@if ! command -v bpftool >/dev/null 2>&1; then \
		echo "bpftool not found. Installing..."; \
		sudo apt-get update && sudo apt-get install -y linux-tools-common linux-tools-generic; \
	fi
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > $(VMLINUX_H) || \
	echo "/* Minimal vmlinux.h fallback */" > $(VMLINUX_H)

# Compile BPF program
$(BPF_OBJ): cache_profiler.bpf.c $(VMLINUX_H)
	$(CLANG) $(BPF_CFLAGS) -c cache_profiler.bpf.c -o $(BPF_OBJ)

# Generate BPF skeleton
$(SKEL): $(BPF_OBJ)
	bpftool gen skeleton $(BPF_OBJ) > $(SKEL)

# Compile userspace program
$(TARGET): cache_loader.cpp $(SKEL)
	g++ $(CFLAGS) cache_loader.cpp -o $(TARGET) -lbpf -lelf

clean:
	rm -f $(TARGET) $(BPF_OBJ) $(SKEL) $(VMLINUX_H)

install-deps:
	@echo "Installing dependencies (Ubuntu/Debian):"
	sudo apt-get update
	sudo apt-get install -y \
		clang \
		llvm \
		libbpf-dev \
		libelf-dev \
		linux-tools-common \
		linux-tools-generic \
		linux-headers-$$(uname -r)

help:
	@echo "Usage:"
	@echo "  make install-deps  - Install required dependencies"
	@echo "  make              - Build the project"
	@echo "  make clean        - Clean build files"
	@echo ""
	@echo "Run example:"
	@echo "  sudo ./cache_loader /usr/bin/ls main"