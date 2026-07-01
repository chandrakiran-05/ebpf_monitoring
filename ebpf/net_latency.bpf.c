// SPDX-License-Identifier: GPL-2.0
// Network latency: fentry/tcp_sendmsg → fexit/tcp_recvmsg delta
// CO-RE BTF-based hooks

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "dc_monitoring.h"

/* ── Maps ─────────────────────────────────────────────────────────── */

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key,   __u64);   /* socket cookie */
    __type(value, __u64);   /* send ktime_ns  */
} inflight_ts SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, LATENCY_RB_SIZE);
} latency_events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 20);
    __type(key,   __u32);
    __type(value, __u64);
} latency_hist SEC(".maps");

/* ── Helpers ──────────────────────────────────────────────────────── */

static __always_inline __u32 hist_bucket(__u64 ns)
{
    __u64 us = ns / 1000ULL;
    if (!us) return 0;
#pragma unroll
    for (int i = 19; i >= 1; i--) {
        if (us >= (1ULL << i))
            return (__u32)i;
    }
    return 0;
}

/* ── fentry: tcp_sendmsg ─────────────────────────────────────────── */

SEC("fentry/tcp_sendmsg")
int BPF_PROG(fentry_tcp_sendmsg,
             struct sock *sk, struct msghdr *msg, size_t size)
{
    __u64 cookie = bpf_get_socket_cookie(sk);
    __u64 ts     = bpf_ktime_get_ns();
    bpf_map_update_elem(&inflight_ts, &cookie, &ts, BPF_ANY);
    return 0;
}

/* ── fexit: tcp_recvmsg ──────────────────────────────────────────── */

SEC("fexit/tcp_recvmsg")
int BPF_PROG(fexit_tcp_recvmsg,
             struct sock *sk, struct msghdr *msg,
             size_t len, int flags, int *addr_len, int ret)
{
    if (ret <= 0)
        return 0;

    __u64 cookie   = bpf_get_socket_cookie(sk);
    __u64 *send_ts = bpf_map_lookup_elem(&inflight_ts, &cookie);
    if (!send_ts)
        return 0;

    __u64 now     = bpf_ktime_get_ns();
    __u64 latency = now - *send_ts;
    bpf_map_delete_elem(&inflight_ts, &cookie);

    /* histogram */
    __u32 b   = hist_bucket(latency);
    __u64 *hb = bpf_map_lookup_elem(&latency_hist, &b);
    if (hb)
        __sync_fetch_and_add(hb, 1);

    /* ring buffer event */
    struct latency_event *e =
        bpf_ringbuf_reserve(&latency_events, sizeof(*e), 0);
    if (e) {
        e->sock_cookie = cookie;
        e->latency_ns  = latency;
        e->pid         = bpf_get_current_pid_tgid() >> 32;
        e->pad         = 0;
        bpf_ringbuf_submit(e, 0);
    }
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
