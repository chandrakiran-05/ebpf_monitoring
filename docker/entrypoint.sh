#!/bin/sh
# entrypoint.sh – runtime bootstrap for dc-monitoring container
#
# Responsibilities
# ────────────────
# 1. Verify that the host has exposed /sys/kernel/btf/vmlinux (required for
#    eBPF CO-RE).
# 2. Auto-detect the default outgoing network interface from the host routing
#    table (visible because the container uses network_mode: host).
# 3. Allow the operator to override the interface via MONITOR_IFACE env var.
# 4. Allow the operator to override the port via MONITOR_PORT env var.
# 5. Launch dc_monitor with the resolved arguments.
#
# Environment variables (all optional)
# ──────────────────────────────────────
#   MONITOR_IFACE   – network interface to monitor (default: auto-detect)
#   MONITOR_PORT    – Prometheus export port        (default: 9900)
#   MONITOR_POLL_MS – map poll interval in ms       (default: 1000)
#   MONITOR_VERBOSE – set to "1" for debug logging  (default: off)

set -e

MONITOR_PORT="${MONITOR_PORT:-9900}"
MONITOR_POLL_MS="${MONITOR_POLL_MS:-1000}"

# ── 1. BTF check ──────────────────────────────────────────────────────
if [ ! -f /sys/kernel/btf/vmlinux ]; then
    echo "[WARN] /sys/kernel/btf/vmlinux not found."
    echo "[WARN] The host kernel may lack BTF support (CONFIG_DEBUG_INFO_BTF=y)."
    echo "[WARN] eBPF CO-RE programs may fail to load."
else
    echo "[INFO] BTF: /sys/kernel/btf/vmlinux found ($(wc -c < /sys/kernel/btf/vmlinux) bytes)"
fi

# ── 2. Interface resolution ───────────────────────────────────────────
if [ -n "${MONITOR_IFACE}" ]; then
    IFACE="${MONITOR_IFACE}"
    echo "[INFO] Interface: using override MONITOR_IFACE=${IFACE}"
else
    # Parse /proc/net/route: find the row with Destination=00000000 (default)
    # Columns: Iface Destination Gateway Flags RefCnt Use Metric Mask ...
    IFACE=""
    if [ -f /proc/net/route ]; then
        IFACE=$(awk 'NR>1 && $2=="00000000" && $8=="00000000" { print $1; exit }' /proc/net/route)
    fi

    if [ -z "${IFACE}" ]; then
        echo "[WARN] Could not detect default interface from /proc/net/route."
        echo "[WARN] Trying common interface names as fallback..."
        for candidate in eth0 ens3 ens4 enp0s3 enp1s0 eno1 bond0 em1; do
            if ip link show "${candidate}" > /dev/null 2>&1; then
                IFACE="${candidate}"
                echo "[WARN] Fallback interface selected: ${IFACE}"
                break
            fi
        done
    else
        echo "[INFO] Auto-detected interface: ${IFACE}"
    fi

    if [ -z "${IFACE}" ]; then
        echo "[WARN] No interface found. Collector will attempt auto-detection internally."
        # Do not pass -i; let the C-level auto-detection handle it.
    fi
fi

# ── 3. Log kernel info ────────────────────────────────────────────────
KVER=$(uname -r 2>/dev/null || echo "unknown")
ARCH=$(uname -m 2>/dev/null || echo "unknown")
echo "[INFO] Kernel: ${KVER}  Arch: ${ARCH}"
echo "[INFO] Exporter port: ${MONITOR_PORT}"

# ── 4. Build argument list ────────────────────────────────────────────
ARGS="-p ${MONITOR_PORT} -I ${MONITOR_POLL_MS}"

if [ -n "${IFACE}" ]; then
    ARGS="${ARGS} -i ${IFACE}"
fi

if [ "${MONITOR_VERBOSE}" = "1" ]; then
    ARGS="${ARGS} -v"
fi

# ── 5. Launch collector ───────────────────────────────────────────────
echo "[INFO] Launching: dc_monitor ${ARGS}"
exec /usr/local/bin/dc_monitor ${ARGS}
