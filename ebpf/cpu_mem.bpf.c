// SPDX-License-Identifier: GPL-2.0
// CPU + Memory + Page Fault collector
//
// Hooks (all architectures):
//   tracepoint/sched/sched_switch        → CPU run/idle ns + context switches
//
// Hooks (x86/x86_64 only — guarded by __TARGET_ARCH_x86):
//   tracepoint/exceptions/page_fault_user   → minor page faults
//   tracepoint/exceptions/page_fault_kernel → major page faults
//
// The page-fault tracepoint struct (trace_event_raw_x86_exceptions) is
// x86-specific.  On ARM/AArch64/RISC-V the tracepoint name and raw-args
// struct are different, so we compile those hooks only on x86 to avoid
// build failures on other architectures.  The mem_stats_map is always
// present so the userspace poll code does not need to be conditioned.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "dc_monitoring.h"

/* ── Maps ─────────────────────────────────────────────────────────── */

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, MAX_CPUS);
    __type(key,   __u32);
    __type(value, struct cpu_stat);
} cpu_stats_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, MAX_CPUS);
    __type(key,   __u32);
    __type(value, __u64);   /* last switch timestamp per CPU */
} last_switch_ts SEC(".maps");

/*
 * mem_stats_map is always present (even on non-x86) so the userspace
 * side can always do a map lookup without a NULL-skeleton guard.
 * On non-x86 the page fault counters will simply remain zero.
 */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key,   __u32);
    __type(value, struct mem_stat);
} mem_stats_map SEC(".maps");

/* ── sched_switch: CPU time (all architectures) ──────────────────── */

SEC("tracepoint/sched/sched_switch")
int tp_sched_switch(struct trace_event_raw_sched_switch *ctx)
{
    __u32 cpu = bpf_get_smp_processor_id();
    __u64 now = bpf_ktime_get_ns();

    __u64 *last = bpf_map_lookup_elem(&last_switch_ts, &cpu);
    if (last && *last > 0) {
        __u64 delta = now - *last;
        struct cpu_stat *s = bpf_map_lookup_elem(&cpu_stats_map, &cpu);
        if (s) {
            __u32 prev_pid = BPF_CORE_READ(ctx, prev_pid);
            if (prev_pid == 0)
                __sync_fetch_and_add(&s->idle_ns, delta);
            else
                __sync_fetch_and_add(&s->run_ns, delta);
            __sync_fetch_and_add(&s->nr_switches, 1);
        }
    }

    bpf_map_update_elem(&last_switch_ts, &cpu, &now, BPF_ANY);
    return 0;
}

/* ── Page faults (x86 / x86_64 only) ────────────────────────────── */

/*
 * trace_event_raw_x86_exceptions only exists in vmlinux.h generated from
 * an x86 kernel.  Guard these programs so they are compiled only when
 * targeting x86.  The Makefile / Dockerfile sets -D__TARGET_ARCH_x86
 * automatically on x86 hosts; on aarch64 it sets __TARGET_ARCH_arm64, etc.
 */
#ifdef __TARGET_ARCH_x86

SEC("tracepoint/exceptions/page_fault_user")
int tp_page_fault_user(struct trace_event_raw_x86_exceptions *ctx)
{
    __u32 key = 0;
    struct mem_stat *m = bpf_map_lookup_elem(&mem_stats_map, &key);
    if (m)
        __sync_fetch_and_add(&m->page_faults_minor, 1);
    return 0;
}

SEC("tracepoint/exceptions/page_fault_kernel")
int tp_page_fault_kernel(struct trace_event_raw_x86_exceptions *ctx)
{
    __u32 key = 0;
    struct mem_stat *m = bpf_map_lookup_elem(&mem_stats_map, &key);
    if (m)
        __sync_fetch_and_add(&m->page_faults_major, 1);
    return 0;
}

#endif /* __TARGET_ARCH_x86 */

/* ── kmem/mm_page_alloc (disabled – kept for reference) ─────────── */
#if 0
struct {
    unsigned long long pad;
    unsigned long      page;
    unsigned int       order;
    unsigned int       gfp_flags;
    int                migratetype;
} mm_page_alloc_args_t;

SEC("tracepoint/kmem/mm_page_alloc")
int tp_mm_page_alloc(struct mm_page_alloc_args_t *args)
{
    __u32 key = 0;
    struct mem_stat *m = bpf_map_lookup_elem(&mem_stats_map, &key);
    if (m) {
        __u64 bytes = (1ULL << args->order) * 4096ULL;
        __sync_fetch_and_add(&m->alloc_bytes, bytes);
    }
    return 0;
}
#endif

char LICENSE[] SEC("license") = "GPL";
