// collector.c – loads all eBPF skeletons, attaches hooks, polls maps
//
// Portability notes:
//  • All four eBPF modules load independently; failure of one module logs a
//    warning and disables only that module — the collector continues.
//  • Network interface is auto-detected from /proc/net/route when not
//    supplied by the caller.
//  • Every map access is guarded by a non-NULL skeleton check.
//  • Every ring-buffer poll/free is guarded by a non-NULL pointer check.
//  • A startup diagnostic banner is printed before eBPF loading begins.

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>   /* va_list used in libbpf_print */
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include <time.h>
#include <sys/utsname.h>
#include <sys/stat.h>
#include <net/if.h>
#include <linux/if_link.h>

#include <bpf/libbpf.h>
#include <bpf/bpf.h>

/* Generated skeletons (built by the Dockerfile) */
#include "net_collector.skel.h"
#include "tcp_retrans.skel.h"
#include "net_latency.skel.h"
#include "cpu_mem.skel.h"

#include "collector.h"
#include "metrics.h"
#include "logger.h"
#include "dc_monitoring.h"

/* ── Internal state ─────────────────────────────────────────────── */

static struct {
    struct net_collector_bpf *net_skel;
    struct tcp_retrans_bpf   *tcp_skel;
    struct net_latency_bpf   *lat_skel;
    struct cpu_mem_bpf       *cpu_skel;

    struct ring_buffer *retrans_rb;
    struct ring_buffer *latency_rb;

    int      xdp_ifindex;   /* > 0 means XDP was successfully attached */
    uint32_t ifindex;
    uint32_t poll_ms;
    volatile int running;

    /* Detected interface name (for banner) */
    char iface_name[IF_NAMESIZE];

    /* Previous CPU snapshot for utilisation delta */
    struct cpu_stat prev_cpu[MAX_CPUS];
    uint64_t        prev_ts_ns;
} C;

/* ── Network interface auto-detection ───────────────────────────── */

/*
 * detect_default_iface – finds the default outgoing network interface by
 * scanning /proc/net/route for the entry with Destination == 0 (default
 * gateway).  The interface name is copied into buf (max IF_NAMESIZE bytes).
 * Returns 0 on success, -1 if no default route is found.
 *
 * /proc/net/route columns (tab-separated):
 *   Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT
 */
static int detect_default_iface(char *buf, size_t bufsz)
{
    FILE *f = fopen("/proc/net/route", "r");
    if (!f)
        return -1;

    char line[256];
    /* Skip header */
    if (!fgets(line, sizeof(line), f)) {
        fclose(f);
        return -1;
    }

    while (fgets(line, sizeof(line), f)) {
        char   iface[IF_NAMESIZE];
        unsigned int dest, gw, flags, refcnt, use, metric, mask, mtu, win, irtt;
        int n = sscanf(line, "%15s %X %X %X %d %d %d %X %d %d %d",
                       iface, &dest, &gw, &flags,
                       &refcnt, &use, &metric, &mask,
                       &mtu, &win, &irtt);
        if (n < 8)
            continue;
        /* Default route: Destination == 0 and mask == 0 */
        if (dest == 0 && mask == 0) {
            snprintf(buf, bufsz, "%s", iface);
            fclose(f);
            return 0;
        }
    }
    fclose(f);
    return -1;
}

/*
 * resolve_iface – resolve the interface to use:
 *   1. Use opt->iface if it was explicitly set.
 *   2. Auto-detect from /proc/net/route.
 *   3. Try a list of common interface names as last-resort fallback.
 * Returns 0 on success (iface_name is populated), -1 if nothing works.
 */
static int resolve_iface(const collector_opts_t *opts)
{
    /* Explicit interface requested */
    if (opts->iface && opts->iface[0] != '\0') {
        snprintf(C.iface_name, sizeof(C.iface_name), "%s", opts->iface);
        C.ifindex = if_nametoindex(C.iface_name);
        if (!C.ifindex) {
            LOG_ERR("requested interface '%s' not found: %s",
                    C.iface_name, strerror(errno));
            return -1;
        }
        return 0;
    }

    /* Auto-detect via /proc/net/route */
    if (detect_default_iface(C.iface_name, sizeof(C.iface_name)) == 0) {
        C.ifindex = if_nametoindex(C.iface_name);
        if (C.ifindex) {
            LOG_INF("auto-detected interface: %s (ifindex=%u)",
                    C.iface_name, C.ifindex);
            return 0;
        }
        LOG_WRN("detected interface '%s' but if_nametoindex failed: %s",
                C.iface_name, strerror(errno));
    }

    /* Last-resort: try common interface names */
    static const char *const fallbacks[] = {
        "eth0", "ens3", "ens4", "enp0s3", "enp1s0",
        "eno1", "bond0", "em1", NULL
    };
    for (int i = 0; fallbacks[i]; i++) {
        uint32_t idx = if_nametoindex(fallbacks[i]);
        if (idx) {
            snprintf(C.iface_name, sizeof(C.iface_name), "%s", fallbacks[i]);
            C.ifindex = idx;
            LOG_WRN("fallback interface selected: %s (ifindex=%u)",
                    C.iface_name, C.ifindex);
            return 0;
        }
    }

    LOG_ERR("could not detect any usable network interface");
    return -1;
}

/* ── Kernel capability checks ────────────────────────────────────── */

/* Returns 1 if /sys/kernel/btf/vmlinux exists (BTF available) */
static int btf_available(void)
{
    struct stat st;
    return stat("/sys/kernel/btf/vmlinux", &st) == 0;
}

/* ── Startup diagnostic banner ───────────────────────────────────── */

static void print_banner(uint16_t port)
{
    struct utsname u;
    uname(&u);

    fprintf(stderr,
        "\n"
        "  ┌──────────────────────────────────────────┐\n"
        "  │       dc-monitoring  collector            │\n"
        "  ├──────────────────────────────────────────┤\n"
        "  │  Kernel      : %-26s │\n"
        "  │  Arch        : %-26s │\n"
        "  │  Interface   : %-26s │\n"
        "  │  BTF support : %-26s │\n"
        "  │  Exporter    : 0.0.0.0:%-18u │\n"
        "  └──────────────────────────────────────────┘\n\n",
        u.release,
        u.machine,
        C.iface_name[0] ? C.iface_name : "(pending)",
        btf_available() ? "yes" : "no  (CO-RE may fail)",
        port);
}

/* Print which modules loaded after init */
static void print_modules(void)
{
    fprintf(stderr,
        "  Loaded modules:\n"
        "    net_collector : %s\n"
        "    tcp_retrans   : %s\n"
        "    net_latency   : %s\n"
        "    cpu_mem       : %s\n\n",
        C.net_skel ? "OK" : "DISABLED",
        C.tcp_skel ? "OK" : "DISABLED",
        C.lat_skel ? "OK" : "DISABLED",
        C.cpu_skel ? "OK" : "DISABLED");
}

/* ── Ring-buffer callbacks ──────────────────────────────────────── */

static int handle_retrans(void *ctx, void *data, size_t sz)
{
    (void)ctx; (void)sz;
    struct tcp_retrans_event *e = (struct tcp_retrans_event *)data;
    LOG_DBG("tcp_retrans pid=%u %u.%u.%u.%u:%u -> %u.%u.%u.%u:%u",
            e->pid,
            (e->saddr >>  0) & 0xff, (e->saddr >>  8) & 0xff,
            (e->saddr >> 16) & 0xff, (e->saddr >> 24) & 0xff,
            e->sport,
            (e->daddr >>  0) & 0xff, (e->daddr >>  8) & 0xff,
            (e->daddr >> 16) & 0xff, (e->daddr >> 24) & 0xff,
            e->dport);
    return 0;
}

static int handle_latency(void *ctx, void *data, size_t sz)
{
    (void)ctx; (void)sz;
    struct latency_event *e = (struct latency_event *)data;

    pthread_rwlock_wrlock(&g_metrics_lock);
    uint32_t idx = g_metrics.latency_head % LATENCY_SAMPLES;
    g_metrics.latency_samples[idx] = e->latency_ns;
    g_metrics.latency_head++;
    if (g_metrics.latency_count < LATENCY_SAMPLES)
        g_metrics.latency_count++;
    pthread_rwlock_unlock(&g_metrics_lock);
    return 0;
}

/* ── libbpf log callback ────────────────────────────────────────── */

static int libbpf_print(enum libbpf_print_level lvl,
                         const char *fmt, va_list ap)
{
    if (lvl == LIBBPF_DEBUG && g_log_level > LOG_DEBUG)
        return 0;
    return vfprintf(stderr, fmt, ap);
}

/* ── Init ───────────────────────────────────────────────────────── */

int collector_init(const collector_opts_t *opts)
{
    int err;

    libbpf_set_print(libbpf_print);

    C.poll_ms = opts->poll_interval_ms ? opts->poll_interval_ms : 1000;

    /* Resolve network interface (auto-detect if not specified) */
    if (resolve_iface(opts) != 0) {
        /*
         * Could not find any interface.  Network metrics will be zeroed.
         * We still load cpu_mem and tcp_retrans which are interface-independent.
         */
        LOG_WRN("no usable interface found – network metrics will be unavailable");
        C.iface_name[0] = '\0';
        C.ifindex = 0;
    }

    /* Print startup banner now that we have interface and kernel info */
    print_banner(opts->port_hint);

    /* ── net_collector ── */
    if (C.ifindex > 0) {
        C.net_skel = net_collector_bpf__open_and_load();
        if (!C.net_skel) {
            LOG_WRN("net_collector: skeleton open/load failed – "
                    "network metrics disabled");
            goto skip_net;
        }

        /* Attach XDP (ingress RX counter) */
        err = bpf_xdp_attach(C.ifindex,
                              bpf_program__fd(C.net_skel->progs.xdp_rx_count),
                              XDP_FLAGS_SKB_MODE, NULL);
        if (err) {
            LOG_WRN("net_collector: XDP attach failed (%s) – "
                    "RX counters disabled", strerror(-err));
            /* Do not abort; TC and kfree_skb may still work */
        } else {
            C.xdp_ifindex = (int)C.ifindex;
        }

        /* Attach TC egress (TX counter) */
        DECLARE_LIBBPF_OPTS(bpf_tc_hook, tc_hook,
                            .ifindex      = (int)C.ifindex,
                            .attach_point = BPF_TC_EGRESS);
        DECLARE_LIBBPF_OPTS(bpf_tc_opts, tc_opts,
                            .handle   = 1,
                            .priority = 1,
                            .prog_fd  = bpf_program__fd(
                                C.net_skel->progs.tc_tx_count));
        bpf_tc_hook_create(&tc_hook);   /* ignore EEXIST */
        err = bpf_tc_attach(&tc_hook, &tc_opts);
        if (err)
            LOG_WRN("net_collector: TC attach failed (%s) – "
                    "TX counters disabled", strerror(-err));

        /* Attach kfree_skb tracepoint (drop counter) */
        err = net_collector_bpf__attach(C.net_skel);
        if (err) {
            LOG_WRN("net_collector: tracepoint attach failed (%s) – "
                    "drop counter disabled", strerror(-err));
            net_collector_bpf__destroy(C.net_skel);
            C.net_skel = NULL;
            goto skip_net;
        }

        LOG_INF("module net_collector: loaded OK");
    } else {
        LOG_WRN("module net_collector: skipped (no interface)");
    }
skip_net:; /* null statement required after label in C */

    /* ── tcp_retrans ── */
    C.tcp_skel = tcp_retrans_bpf__open_and_load();
    if (!C.tcp_skel) {
        LOG_WRN("module tcp_retrans: open/load failed – "
                "TCP retransmit metrics disabled");
    } else {
        err = tcp_retrans_bpf__attach(C.tcp_skel);
        if (err) {
            LOG_WRN("module tcp_retrans: attach failed (%s) – disabled",
                    strerror(-err));
            tcp_retrans_bpf__destroy(C.tcp_skel);
            C.tcp_skel = NULL;
        } else {
            C.retrans_rb = ring_buffer__new(
                bpf_map__fd(C.tcp_skel->maps.retrans_events),
                handle_retrans, NULL, NULL);
            if (!C.retrans_rb)
                LOG_WRN("module tcp_retrans: ring buffer unavailable");
            LOG_INF("module tcp_retrans: loaded OK");
        }
    }

    /* ── net_latency ── */
    /*
     * net_latency uses fentry/fexit which requires:
     *   - kernel >= 5.5
     *   - CONFIG_DEBUG_INFO_BTF=y
     * On older kernels this module is gracefully disabled.
     */
    C.lat_skel = net_latency_bpf__open_and_load();
    if (!C.lat_skel) {
        LOG_WRN("module net_latency: open/load failed "
                "(kernel may lack fentry/fexit BTF support) – disabled");
    } else {
        err = net_latency_bpf__attach(C.lat_skel);
        if (err) {
            LOG_WRN("module net_latency: attach failed (%s) – disabled",
                    strerror(-err));
            net_latency_bpf__destroy(C.lat_skel);
            C.lat_skel = NULL;
        } else {
            C.latency_rb = ring_buffer__new(
                bpf_map__fd(C.lat_skel->maps.latency_events),
                handle_latency, NULL, NULL);
            if (!C.latency_rb) {
                LOG_WRN("module net_latency: ring buffer unavailable – disabled");
                net_latency_bpf__destroy(C.lat_skel);
                C.lat_skel = NULL;
            } else {
                LOG_INF("module net_latency: loaded OK");
            }
        }
    }

    /* ── cpu_mem ── */
    C.cpu_skel = cpu_mem_bpf__open_and_load();
    if (!C.cpu_skel) {
        LOG_WRN("module cpu_mem: open/load failed – CPU/memory metrics disabled");
    } else {
        err = cpu_mem_bpf__attach(C.cpu_skel);
        if (err) {
            LOG_WRN("module cpu_mem: attach failed (%s) – disabled",
                    strerror(-err));
            cpu_mem_bpf__destroy(C.cpu_skel);
            C.cpu_skel = NULL;
        } else {
            LOG_INF("module cpu_mem: loaded OK");
        }
    }

    /* Require at least one module to have loaded */
    if (!C.net_skel && !C.tcp_skel && !C.lat_skel && !C.cpu_skel) {
        LOG_ERR("all eBPF modules failed to load – cannot continue");
        return -1;
    }

    print_modules();

    memset(C.prev_cpu, 0, sizeof(C.prev_cpu));
    C.prev_ts_ns = 0;
    C.running    = 1;

    return 0;
}

/* ── Poll all maps → build snapshot ────────────────────────────── */

static void poll_maps(void)
{
    metrics_snapshot_t snap;
    memset(&snap, 0, sizeof(snap));

    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    snap.last_update_ns = (uint64_t)ts.tv_sec * 1000000000ULL + ts.tv_nsec;

    int num_cpus = libbpf_num_possible_cpus();

    /* ── net_stats (PERCPU_ARRAY) ── */
    if (C.net_skel) {
        int net_fd = bpf_map__fd(C.net_skel->maps.net_stats_map);
        struct net_stats *percpu = calloc(num_cpus, sizeof(struct net_stats));
        if (percpu) {
            for (uint32_t key = 0; key < MAX_NET_DEVS; key++) {
                if (bpf_map_lookup_elem(net_fd, &key, percpu) == 0) {
                    for (int c = 0; c < num_cpus; c++) {
                        snap.tx_packets += percpu[c].tx_packets;
                        snap.rx_packets += percpu[c].rx_packets;
                        snap.tx_bytes   += percpu[c].tx_bytes;
                        snap.rx_bytes   += percpu[c].rx_bytes;
                    }
                }
            }
            free(percpu);
        }

        /* ── drops ── */
        int drop_fd = bpf_map__fd(C.net_skel->maps.drop_map);
        uint64_t *drop_percpu = calloc(num_cpus, sizeof(uint64_t));
        if (drop_percpu) {
            uint32_t key = 0;
            if (bpf_map_lookup_elem(drop_fd, &key, drop_percpu) == 0)
                for (int c = 0; c < num_cpus; c++)
                    snap.packet_drops += drop_percpu[c];
            free(drop_percpu);
        }
    }

    /* ── tcp retrans count ── */
    if (C.tcp_skel) {
        int rc_fd = bpf_map__fd(C.tcp_skel->maps.retrans_count);
        uint64_t *rc_percpu = calloc(num_cpus, sizeof(uint64_t));
        if (rc_percpu) {
            uint32_t key = 0;
            if (bpf_map_lookup_elem(rc_fd, &key, rc_percpu) == 0)
                for (int c = 0; c < num_cpus; c++)
                    snap.tcp_retransmits += rc_percpu[c];
            free(rc_percpu);
        }
    }

    /* ── CPU stats ── */
    if (C.cpu_skel) {
        int cpu_fd = bpf_map__fd(C.cpu_skel->maps.cpu_stats_map);
        struct cpu_stat *cs_percpu = calloc(num_cpus, sizeof(struct cpu_stat));
        if (cs_percpu) {
            snap.num_cpus = (uint32_t)num_cpus;
            for (int cpu = 0; cpu < num_cpus && cpu < MAX_CPUS_EXPORT; cpu++) {
                uint32_t key = (uint32_t)cpu;
                if (bpf_map_lookup_elem(cpu_fd, &key, cs_percpu) == 0) {
                    uint64_t run_ns = 0, idle_ns = 0, sw = 0;
                    for (int c = 0; c < num_cpus; c++) {
                        run_ns  += cs_percpu[c].run_ns;
                        idle_ns += cs_percpu[c].idle_ns;
                        sw      += cs_percpu[c].nr_switches;
                    }
                    uint64_t total = run_ns + idle_ns;
                    snap.cpu_util[cpu] = total > 0 ?
                        (double)run_ns / (double)total : 0.0;
                    snap.ctx_switches += sw;
                }
            }
            free(cs_percpu);
        }

        /* ── mem stats ── */
        int mem_fd = bpf_map__fd(C.cpu_skel->maps.mem_stats_map);
        struct mem_stat ms;
        uint32_t key = 0;
        if (bpf_map_lookup_elem(mem_fd, &key, &ms) == 0) {
            snap.page_faults_minor = ms.page_faults_minor;
            snap.page_faults_major = ms.page_faults_major;
            snap.mem_alloc_bytes   = ms.alloc_bytes;
        }
    }

    /* ── latency percentiles ── */
    snap.latency_p50_ns = metrics_percentile(50.0);
    snap.latency_p95_ns = metrics_percentile(95.0);
    snap.latency_p99_ns = metrics_percentile(99.0);

    metrics_update(&snap);
}

/* ── Run loop ───────────────────────────────────────────────────── */

int collector_run(void)
{
    LOG_INF("collector: starting poll loop (interval=%ums)", C.poll_ms);
    while (C.running) {
        /* Drain ring buffers (non-blocking, only if valid) */
        if (C.retrans_rb)
            ring_buffer__poll(C.retrans_rb, 0);
        if (C.latency_rb)
            ring_buffer__poll(C.latency_rb, 0);

        poll_maps();

        struct timespec req = {
            .tv_sec  = C.poll_ms / 1000,
            .tv_nsec = (C.poll_ms % 1000) * 1000000L
        };
        nanosleep(&req, NULL);
    }
    return 0;
}

void collector_stop(void)
{
    C.running = 0;
}

/* ── Destroy ────────────────────────────────────────────────────── */

void collector_destroy(void)
{
    /* Free ring buffers (only if successfully created) */
    if (C.retrans_rb) {
        ring_buffer__free(C.retrans_rb);
        C.retrans_rb = NULL;
    }
    if (C.latency_rb) {
        ring_buffer__free(C.latency_rb);
        C.latency_rb = NULL;
    }

    /* Detach XDP only if it was successfully attached */
    if (C.xdp_ifindex > 0) {
        bpf_xdp_detach(C.xdp_ifindex, XDP_FLAGS_SKB_MODE, NULL);
        C.xdp_ifindex = 0;
    }

    /* libbpf destroy functions are NULL-safe, but guard for clarity */
    if (C.net_skel) { net_collector_bpf__destroy(C.net_skel); C.net_skel = NULL; }
    if (C.tcp_skel) { tcp_retrans_bpf__destroy(C.tcp_skel);   C.tcp_skel = NULL; }
    if (C.lat_skel) { net_latency_bpf__destroy(C.lat_skel);   C.lat_skel = NULL; }
    if (C.cpu_skel) { cpu_mem_bpf__destroy(C.cpu_skel);       C.cpu_skel = NULL; }

    LOG_INF("collector: destroyed");
}
