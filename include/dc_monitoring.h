#ifndef DC_MONITORING_H
#define DC_MONITORING_H

/*
 * __u64, __u32, __u16 are Linux kernel integer types.
 *
 * eBPF context: vmlinux.h (always the first include in *.bpf.c files)
 *   defines __VMLINUX_H__ and provides ALL kernel types.  Including
 *   <linux/types.h> on top would cause typedef redefinition errors.
 *
 * Userspace context: vmlinux.h is never included, so __VMLINUX_H__
 *   is not defined and we pull in <linux/types.h> explicitly.
 *
 * The guard __VMLINUX_H__ is the canonical signal: bpftool-generated
 * vmlinux.h always opens with:  #ifndef __VMLINUX_H__ / #define __VMLINUX_H__
 */
#ifndef __VMLINUX_H__
#include <linux/types.h>
#endif

/* ─────────────────────────────────────────────
 * Network metrics – per-CPU accumulated counters
 * ───────────────────────────────────────────── */
struct net_stats {
    __u64 tx_packets;
    __u64 rx_packets;
    __u64 tx_bytes;
    __u64 rx_bytes;
    __u64 drops;
};

/* ─────────────────────────────────────────────
 * TCP retransmission event (sent via ring buffer)
 * ───────────────────────────────────────────── */
struct tcp_retrans_event {
    __u32 pid;
    __u32 saddr;
    __u32 daddr;
    __u16 sport;
    __u16 dport;
    __u64 ts_ns;
};

/* ─────────────────────────────────────────────
 * Network latency
 * ───────────────────────────────────────────── */
struct latency_key {
    __u64 sock_cookie;
};

struct latency_val {
    __u64 ts_ns;
};

struct latency_event {
    __u64 sock_cookie;
    __u64 latency_ns;
    __u32 pid;
    __u32 pad;
};

/* ─────────────────────────────────────────────
 * CPU stats
 * ───────────────────────────────────────────── */
struct cpu_stat {
    __u64 run_ns;
    __u64 idle_ns;
    __u64 nr_switches;
};

/* ─────────────────────────────────────────────
 * Memory stats
 * ───────────────────────────────────────────── */
struct mem_stat {
    __u64 page_faults_minor;
    __u64 page_faults_major;
    __u64 alloc_bytes;
};

/* ─────────────────────────────────────────────
 * Constants
 * ───────────────────────────────────────────── */
#define MAX_CPUS        512
#define MAX_NET_DEVS    64
#define RETRANS_RB_SIZE (1 << 20)
#define LATENCY_RB_SIZE (1 << 20)

#endif /* DC_MONITORING_H */
