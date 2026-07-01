// SPDX-License-Identifier: GPL-2.0
// Net collector: TX/RX packets + bytes, packet drops
// Hooks: XDP (ingress) | TC (egress) | tracepoint/skb/kfree_skb (drops)

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include "dc_monitoring.h"
#ifndef TC_ACT_OK
#define TC_ACT_OK 0
#endif

/* ── Maps ─────────────────────────────────────────────────────────── */

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, MAX_NET_DEVS);
    __type(key,   __u32);
    __type(value, struct net_stats);
} net_stats_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key,   __u32);
    __type(value, __u64);
} drop_map SEC(".maps");

/* ── Helpers ──────────────────────────────────────────────────────── */

static __always_inline __u32 dev_key(__u32 ifindex)
{
    return ifindex % MAX_NET_DEVS;
}

/* ── XDP: RX ingress ─────────────────────────────────────────────── */

SEC("xdp")
int xdp_rx_count(struct xdp_md *ctx)
{
    __u32 key = dev_key(ctx->ingress_ifindex);
    struct net_stats *s = bpf_map_lookup_elem(&net_stats_map, &key);
    if (!s)
        return XDP_PASS;

    __u64 len = (__u64)(ctx->data_end - ctx->data);
    __sync_fetch_and_add(&s->rx_packets, 1);
    __sync_fetch_and_add(&s->rx_bytes,   len);
    return XDP_PASS;
}

/* ── TC: TX egress ───────────────────────────────────────────────── */

SEC("tc")
int tc_tx_count(struct __sk_buff *skb)
{
    __u32 key = dev_key(skb->ifindex);
    struct net_stats *s = bpf_map_lookup_elem(&net_stats_map, &key);
    if (!s)
        return TC_ACT_OK;

    __sync_fetch_and_add(&s->tx_packets, 1);
    __sync_fetch_and_add(&s->tx_bytes,   (__u64)skb->len);
    return TC_ACT_OK;
}

/* ── Tracepoint: kfree_skb (drops) ──────────────────────────────── */

SEC("tracepoint/skb/kfree_skb")
int tp_kfree_skb(struct trace_event_raw_kfree_skb *ctx)
{
    __u32 key = 0;
    __u64 *d  = bpf_map_lookup_elem(&drop_map, &key);
    if (d)
        __sync_fetch_and_add(d, 1);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
