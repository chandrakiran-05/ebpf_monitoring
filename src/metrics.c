#include "metrics.h"

#include <string.h>
#include <stdlib.h>

metrics_snapshot_t g_metrics;
pthread_rwlock_t g_metrics_lock;

static int cmp_u64(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a;
    uint64_t y = *(const uint64_t *)b;

    if (x < y) return -1;
    if (x > y) return 1;
    return 0;
}

int metrics_init(void)
{
    memset(&g_metrics, 0, sizeof(g_metrics));

    if (pthread_rwlock_init(&g_metrics_lock, NULL) != 0)
        return -1;

    return 0;
}

void metrics_destroy(void)
{
    pthread_rwlock_destroy(&g_metrics_lock);
}

void metrics_update(const metrics_snapshot_t *snap)
{
    pthread_rwlock_wrlock(&g_metrics_lock);

    g_metrics.tx_packets       = snap->tx_packets;
    g_metrics.rx_packets       = snap->rx_packets;
    g_metrics.tx_bytes         = snap->tx_bytes;
    g_metrics.rx_bytes         = snap->rx_bytes;
    g_metrics.packet_drops     = snap->packet_drops;

    g_metrics.tcp_retransmits  = snap->tcp_retransmits;

    g_metrics.num_cpus         = snap->num_cpus;
    memcpy(g_metrics.cpu_util,
           snap->cpu_util,
           sizeof(g_metrics.cpu_util));

    g_metrics.ctx_switches     = snap->ctx_switches;

    g_metrics.page_faults_minor = snap->page_faults_minor;
    g_metrics.page_faults_major = snap->page_faults_major;
    g_metrics.mem_alloc_bytes   = snap->mem_alloc_bytes;

    g_metrics.latency_p50_ns   = snap->latency_p50_ns;
    g_metrics.latency_p95_ns   = snap->latency_p95_ns;
    g_metrics.latency_p99_ns   = snap->latency_p99_ns;

    g_metrics.last_update_ns   = snap->last_update_ns;

    pthread_rwlock_unlock(&g_metrics_lock);
}

void metrics_read(metrics_snapshot_t *out)
{
    pthread_rwlock_rdlock(&g_metrics_lock);
    memcpy(out, &g_metrics, sizeof(*out));
    pthread_rwlock_unlock(&g_metrics_lock);
}

uint64_t metrics_percentile(double p)
{
    pthread_rwlock_rdlock(&g_metrics_lock);

    if (g_metrics.latency_count == 0) {
        pthread_rwlock_unlock(&g_metrics_lock);
        return 0;
    }

    uint32_t n = g_metrics.latency_count;

    uint64_t *tmp = malloc(sizeof(uint64_t) * n);
    if (!tmp) {
        pthread_rwlock_unlock(&g_metrics_lock);
        return 0;
    }

    memcpy(tmp, g_metrics.latency_samples, sizeof(uint64_t) * n);

    pthread_rwlock_unlock(&g_metrics_lock);

    qsort(tmp, n, sizeof(uint64_t), cmp_u64);

    uint32_t idx = (uint32_t)((p / 100.0) * (n - 1));

    uint64_t val = tmp[idx];
    free(tmp);

    return val;
}
