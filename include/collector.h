#ifndef COLLECTOR_H
#define COLLECTOR_H

#include <stdint.h>

/* ─────────────────────────────────────────────────────────────────────
 * Collector: loads all eBPF programs, attaches hooks, polls maps.
 *
 * All four eBPF modules (net_collector, tcp_retrans, net_latency,
 * cpu_mem) load independently.  If one fails to load or attach the
 * collector logs a warning, disables that module, and continues
 * exporting the remaining metrics.
 * ───────────────────────────────────────────────────────────────────── */

typedef struct collector_opts {
    const char *iface;          /* network interface, e.g. "eth0"
                                   pass NULL or "" to auto-detect      */
    uint32_t    poll_interval_ms;
    uint16_t    port_hint;      /* used only for the startup banner     */
    int         verbose;
} collector_opts_t;

/* Lifecycle */
int  collector_init(const collector_opts_t *opts);
int  collector_run(void);   /* blocking – runs until collector_stop() */
void collector_stop(void);
void collector_destroy(void);

#endif /* COLLECTOR_H */
