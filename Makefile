# ─────────────────────────────────────────────────────────────────────
# dc-monitoring — Makefile (for local development on Linux)
#
# PRIMARY DEPLOYMENT PATH: docker compose up
# ─────────────────────────────────────────────────────────────────────
# The recommended way to build and run this project is via Docker:
#
#   docker compose up
#
# This Makefile is provided for developers who want to build and run
# the collector natively on a Linux workstation.  It requires:
#
#   clang ≥ 14, llvm, llvm-strip, bpftool, gcc, libbpf-dev, libelf-dev
#
# Supported: Ubuntu, Debian, Fedora, Rocky/Alma, RHEL, Arch Linux
# Supported architectures: x86_64, aarch64, armv7l, riscv64, s390x, ppc64le
# ─────────────────────────────────────────────────────────────────────

# ── Toolchain ─────────────────────────────────────────────────────────
CLANG      := clang
LLC        := llc
LLVM_STRIP := llvm-strip
BPFTOOL    := bpftool
CC         := gcc
PKG_CONFIG := pkg-config

# ── Directories ───────────────────────────────────────────────────────
EBPF_DIR  := ebpf
SRC_DIR   := src
INC_DIR   := include
BUILD_DIR := build
SKEL_DIR  := $(BUILD_DIR)/skel

# ── vmlinux.h ─────────────────────────────────────────────────────────
VMLINUX_H := $(INC_DIR)/vmlinux.h

# ── eBPF programs ─────────────────────────────────────────────────────
EBPF_SRCS := $(wildcard $(EBPF_DIR)/*.bpf.c)
EBPF_OBJS := $(patsubst $(EBPF_DIR)/%.bpf.c, $(BUILD_DIR)/%.bpf.o, $(EBPF_SRCS))
EBPF_SKELS:= $(patsubst $(EBPF_DIR)/%.bpf.c, $(SKEL_DIR)/%.skel.h,  $(EBPF_SRCS))

# ── Userspace sources ─────────────────────────────────────────────────
SRCS   := $(wildcard $(SRC_DIR)/*.c)
OBJS   := $(patsubst $(SRC_DIR)/%.c, $(BUILD_DIR)/%.o, $(SRCS))
TARGET := $(BUILD_DIR)/dc_monitor

# ── Auto-detect host architecture ─────────────────────────────────────
# Maps uname -m output to the BPF D-flag and the system include path.
HOST_ARCH := $(shell uname -m)

ifeq ($(HOST_ARCH),x86_64)
    BPF_ARCH      := x86
    MULTIARCH_INC := /usr/include/x86_64-linux-gnu
else ifeq ($(HOST_ARCH),aarch64)
    BPF_ARCH      := arm64
    MULTIARCH_INC := /usr/include/aarch64-linux-gnu
else ifeq ($(HOST_ARCH),armv7l)
    BPF_ARCH      := arm
    MULTIARCH_INC := /usr/include/arm-linux-gnueabihf
else ifeq ($(HOST_ARCH),riscv64)
    BPF_ARCH      := riscv64
    MULTIARCH_INC := /usr/include/riscv64-linux-gnu
else ifeq ($(HOST_ARCH),s390x)
    BPF_ARCH      := s390
    MULTIARCH_INC := /usr/include/s390x-linux-gnu
else ifeq ($(HOST_ARCH),ppc64le)
    BPF_ARCH      := powerpc
    MULTIARCH_INC := /usr/include/powerpc64le-linux-gnu
else
    # Unknown arch: default to x86 and warn
    BPF_ARCH      := x86
    MULTIARCH_INC := /usr/include
    $(warning Unknown architecture $(HOST_ARCH), defaulting BPF_ARCH to x86)
endif

# Only add multiarch include if the directory exists
MULTIARCH_FLAG := $(if $(wildcard $(MULTIARCH_INC)),-I$(MULTIARCH_INC),)

# ── eBPF compile flags ────────────────────────────────────────────────
EBPF_CFLAGS := \
    -g -O2 -Wall          \
    -target bpf           \
    -D__TARGET_ARCH_$(BPF_ARCH) \
    -I$(INC_DIR)          \
    $(MULTIARCH_FLAG)     \
    -mcpu=v3

# ── Userspace compile flags ───────────────────────────────────────────
CFLAGS := \
    -g -O2 -Wall -Wextra -Werror \
    -I$(INC_DIR)          \
    -I$(SKEL_DIR)         \
    $(MULTIARCH_FLAG)

# ── Linker flags ──────────────────────────────────────────────────────
LDFLAGS := -lbpf -lelf -lz -lpthread

# ─────────────────────────────────────────────────────────────────────
# Default target
# ─────────────────────────────────────────────────────────────────────
.PHONY: all clean ebpf userspace vmlinux dirs deps docker-build help

all: dirs vmlinux ebpf userspace

# ── Create directories ────────────────────────────────────────────────
dirs:
	@mkdir -p $(BUILD_DIR) $(SKEL_DIR)

# ── Generate vmlinux.h ────────────────────────────────────────────────
vmlinux: $(VMLINUX_H)

$(VMLINUX_H):
	@echo "  [BTF]  Generating vmlinux.h from running kernel"
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@
	@echo "  [BTF]  Done → $@ ($$(wc -l < $@) lines)"

# ── Compile eBPF C → BPF ELF ─────────────────────────────────────────
ebpf: dirs vmlinux $(EBPF_SKELS)

$(BUILD_DIR)/%.bpf.o: $(EBPF_DIR)/%.bpf.c $(VMLINUX_H)
	@echo "  [eBPF] $< (arch=$(BPF_ARCH))"
	$(CLANG) $(EBPF_CFLAGS) -c $< -o $@
	$(LLVM_STRIP) -g $@

# ── Generate skeleton headers ─────────────────────────────────────────
$(SKEL_DIR)/%.skel.h: $(BUILD_DIR)/%.bpf.o
	@echo "  [SKEL] $@"
	$(BPFTOOL) gen skeleton $< > $@

# ── Compile userspace ─────────────────────────────────────────────────
userspace: $(TARGET)

$(BUILD_DIR)/%.o: $(SRC_DIR)/%.c $(EBPF_SKELS)
	@echo "  [CC]   $<"
	$(CC) $(CFLAGS) -c $< -o $@

$(TARGET): $(OBJS)
	@echo "  [LD]   $@"
	$(CC) $(OBJS) $(LDFLAGS) -o $@
	@echo ""
	@echo "  ✓  Binary ready: $@"
	@echo "  ✓  Run:  sudo $@ -p 9900"
	@echo "  ✓  Interface will be auto-detected (or use: sudo $@ -i <iface>)"
	@echo ""

# ── Clean ─────────────────────────────────────────────────────────────
clean:
	@echo "  [CLEAN] removing build/"
	rm -rf $(BUILD_DIR)
	rm -f  $(VMLINUX_H)

# ── Install build dependencies ────────────────────────────────────────
# Supports apt-based (Ubuntu/Debian) and dnf-based (Fedora/RHEL/Rocky/Alma)
deps:
	@echo "  [DEPS] Detecting package manager..."
	@if command -v apt-get >/dev/null 2>&1; then \
	    echo "  [DEPS] Using apt-get (Debian/Ubuntu)"; \
	    apt-get update -qq; \
	    apt-get install -y \
	        clang llvm llvm-dev \
	        libelf-dev libbpf-dev \
	        linux-headers-$(shell uname -r) \
	        linux-tools-$(shell uname -r) \
	        linux-tools-generic \
	        bpftool iproute2 \
	        build-essential pkg-config \
	        curl wget git; \
	elif command -v dnf >/dev/null 2>&1; then \
	    echo "  [DEPS] Using dnf (Fedora/RHEL/Rocky/Alma)"; \
	    dnf install -y \
	        clang llvm \
	        elfutils-libelf-devel libbpf-devel \
	        kernel-headers kernel-devel \
	        bpftool iproute \
	        gcc make pkg-config \
	        curl wget git; \
	elif command -v yum >/dev/null 2>&1; then \
	    echo "  [DEPS] Using yum (CentOS/older RHEL)"; \
	    yum install -y \
	        clang llvm \
	        elfutils-libelf-devel libbpf-devel \
	        kernel-headers kernel-devel \
	        bpftool iproute \
	        gcc make pkg-config; \
	elif command -v pacman >/dev/null 2>&1; then \
	    echo "  [DEPS] Using pacman (Arch Linux)"; \
	    pacman -Sy --noconfirm \
	        clang llvm \
	        libelf libbpf \
	        linux-headers \
	        bpf iproute2 \
	        base-devel; \
	else \
	    echo "  [DEPS] Unknown package manager – install manually:"; \
	    echo "         clang llvm libelf-dev libbpf-dev bpftool gcc make"; \
	fi
	@echo "  [DEPS] Done"

# ── Docker build ──────────────────────────────────────────────────────
docker-build:
	docker compose build

docker-up:
	docker compose up -d

docker-down:
	docker compose down -v

# ── Help ──────────────────────────────────────────────────────────────
help:
	@echo ""
	@echo "dc-monitoring build targets:"
	@echo ""
	@echo "  PRIMARY WORKFLOW (recommended):"
	@echo "    docker compose up       Build + run full stack (no host tools needed)"
	@echo ""
	@echo "  NATIVE BUILD (requires clang, gcc, bpftool, libbpf-dev):"
	@echo "    make all          Build everything"
	@echo "    make ebpf         Build only eBPF objects + skeletons"
	@echo "    make userspace    Build only userspace binary"
	@echo "    make vmlinux      Generate include/vmlinux.h from running kernel"
	@echo "    make clean        Remove build/"
	@echo "    make deps         Install build dependencies (apt/dnf/yum/pacman)"
	@echo ""
	@echo "  DOCKER HELPERS:"
	@echo "    make docker-build Build Docker images only"
	@echo "    make docker-up    Start full stack (detached)"
	@echo "    make docker-down  Stop full stack"
	@echo ""
	@echo "  Detected host arch: $(HOST_ARCH) → BPF_ARCH=$(BPF_ARCH)"
	@echo ""
