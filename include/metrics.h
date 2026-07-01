#ifndef METRICS_H
#define METRICS_H

#include <stdint.h>
#include <pthread.h>

/* ─────────────────────────────────────────────────────────────────────
 * Aggregated snapshot – written by collector, read by exporter.
 * Protected by metrics_lock.
 * ───────────────────────────────────────────────────────────────────── */

#define MAX_CPUS_EXPORT  512
#define LATENCY_SAMPLES  4096   /* ring for P50/P95/P99 */

typedef struct {
    /* Network (aggregated across all interfaces) */
    uint64_t tx_packets;
    uint64_t rx_packets;
    uint64_t tx_bytes;
    uint64_t rx_bytes;
    uint64_t packet_drops;

    /* TCP */
    uint64_t tcp_retransmits;

    /* Latency (nanoseconds) */
    uint64_t latency_p50_ns;
    uint64_t latency_p95_ns;
    uint64_t latency_p99_ns;
    uint64_t latency_samples[LATENCY_SAMPLES];
    uint32_t latency_head;   /* ring-buffer index */
    uint32_t latency_count;  /* total samples stored */

    /* CPU – per-core */
    uint32_t num_cpus;
    double   cpu_util[MAX_CPUS_EXPORT];   /* 0.0 – 1.0 */
    uint64_t ctx_switches;

    /* Memory */
    uint64_t page_faults_minor;
    uint64_t page_faults_major;
    uint64_t mem_alloc_bytes;

    /* Timestamp of last update (monotonic ns) */
    uint64_t last_update_ns;
} metrics_snapshot_t;

/* Global shared snapshot + lock */
extern metrics_snapshot_t g_metrics;
extern pthread_rwlock_t   g_metrics_lock;

/* Init / destroy */
int  metrics_init(void);
void metrics_destroy(void);

/* Called by collector to push a fresh snapshot */
void metrics_update(const metrics_snapshot_t *snap);

/* Called by exporter to read a consistent snapshot */
void metrics_read(metrics_snapshot_t *out);

/* Compute percentile from the latency ring (must hold read lock) */
uint64_t metrics_percentile(double p);

#endif /* METRICS_H */
