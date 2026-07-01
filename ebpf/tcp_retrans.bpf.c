// SPDX-License-Identifier: GPL-2.0
// TCP retransmission collector
// Hook: tracepoint/tcp/tcp_retransmit_skb
// Events → ring buffer; total count → PERCPU_ARRAY

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include "dc_monitoring.h"

/* ── Maps ─────────────────────────────────────────────────────────── */

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, RETRANS_RB_SIZE);
} retrans_events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key,   __u32);
    __type(value, __u64);
} retrans_count SEC(".maps");

/* ── Tracepoint ──────────────────────────────────────────────────── */

SEC("tracepoint/tcp/tcp_retransmit_skb")
int tp_tcp_retransmit(struct trace_event_raw_tcp_retransmit_skb *ctx)
{
    struct tcp_retrans_event *e;
    e = bpf_ringbuf_reserve(&retrans_events, sizeof(*e), 0);
    if (!e)
        return 0;

    e->pid   = bpf_get_current_pid_tgid() >> 32;
    e->ts_ns = bpf_ktime_get_ns();

    struct sock *sk = (struct sock *)ctx->skaddr;
    if (sk) {
        e->saddr = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);
        e->daddr = BPF_CORE_READ(sk, __sk_common.skc_daddr);
        e->sport = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_num));
        e->dport = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
    } else {
        e->saddr = e->daddr = e->sport = e->dport = 0;
    }

    bpf_ringbuf_submit(e, 0);

    __u32 key = 0;
    __u64 *cnt = bpf_map_lookup_elem(&retrans_count, &key);
    if (cnt)
        __sync_fetch_and_add(cnt, 1);

    return 0;
}

char LICENSE[] SEC("license") = "GPL";

