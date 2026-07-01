// exporter.c – minimal HTTP /metrics Prometheus exporter (no external libs)

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <pthread.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include "exporter.h"
#include "metrics.h"
#include "logger.h"

#define BUFSIZE       (1 << 16)   /* 64 KiB response buffer */
#define BACKLOG       8

static struct {
    int      server_fd;
    uint16_t port;
    char     bind_addr[64];
    pthread_t thread;
    volatile int running;
} E;

/* ── Format Prometheus text ─────────────────────────────────────── */

static int build_metrics(char *buf, int bufsz)
{
    metrics_snapshot_t s;
    metrics_read(&s);

    int n = 0;
#define W(fmt, ...) do { \
    int _r = snprintf(buf + n, bufsz - n, fmt, ##__VA_ARGS__); \
    if (_r > 0) n += _r; \
} while (0)

    /* ── Network ── */
    W("# HELP dc_net_tx_packets_total TX packets\n");
    W("# TYPE dc_net_tx_packets_total counter\n");
    W("dc_net_tx_packets_total %llu\n\n", (unsigned long long)s.tx_packets);

    W("# HELP dc_net_rx_packets_total RX packets\n");
    W("# TYPE dc_net_rx_packets_total counter\n");
    W("dc_net_rx_packets_total %llu\n\n", (unsigned long long)s.rx_packets);

    W("# HELP dc_net_tx_bytes_total TX bytes\n");
    W("# TYPE dc_net_tx_bytes_total counter\n");
    W("dc_net_tx_bytes_total %llu\n\n", (unsigned long long)s.tx_bytes);

    W("# HELP dc_net_rx_bytes_total RX bytes\n");
    W("# TYPE dc_net_rx_bytes_total counter\n");
    W("dc_net_rx_bytes_total %llu\n\n", (unsigned long long)s.rx_bytes);

    W("# HELP dc_net_packet_drops_total Packet drops\n");
    W("# TYPE dc_net_packet_drops_total counter\n");
    W("dc_net_packet_drops_total %llu\n\n", (unsigned long long)s.packet_drops);

    /* ── TCP ── */
    W("# HELP dc_tcp_retransmits_total TCP retransmissions\n");
    W("# TYPE dc_tcp_retransmits_total counter\n");
    W("dc_tcp_retransmits_total %llu\n\n", (unsigned long long)s.tcp_retransmits);

    /* ── Latency ── */
    W("# HELP dc_net_latency_p50_ns Network latency P50 (ns)\n");
    W("# TYPE dc_net_latency_p50_ns gauge\n");
    W("dc_net_latency_p50_ns %llu\n\n", (unsigned long long)s.latency_p50_ns);

    W("# HELP dc_net_latency_p95_ns Network latency P95 (ns)\n");
    W("# TYPE dc_net_latency_p95_ns gauge\n");
    W("dc_net_latency_p95_ns %llu\n\n", (unsigned long long)s.latency_p95_ns);

    W("# HELP dc_net_latency_p99_ns Network latency P99 (ns)\n");
    W("# TYPE dc_net_latency_p99_ns gauge\n");
    W("dc_net_latency_p99_ns %llu\n\n", (unsigned long long)s.latency_p99_ns);

    /* ── CPU ── */
    W("# HELP dc_cpu_utilization CPU utilisation (0-1) per core\n");
    W("# TYPE dc_cpu_utilization gauge\n");
    for (uint32_t i = 0; i < s.num_cpus && i < MAX_CPUS_EXPORT; i++)
        W("dc_cpu_utilization{cpu=\"%u\"} %.4f\n", i, s.cpu_util[i]);
    W("\n");

    W("# HELP dc_ctx_switches_total Context switches\n");
    W("# TYPE dc_ctx_switches_total counter\n");
    W("dc_ctx_switches_total %llu\n\n", (unsigned long long)s.ctx_switches);

    /* ── Memory ── */
    W("# HELP dc_page_faults_minor_total Minor page faults\n");
    W("# TYPE dc_page_faults_minor_total counter\n");
    W("dc_page_faults_minor_total %llu\n\n",
      (unsigned long long)s.page_faults_minor);

    W("# HELP dc_page_faults_major_total Major page faults\n");
    W("# TYPE dc_page_faults_major_total counter\n");
    W("dc_page_faults_major_total %llu\n\n",
      (unsigned long long)s.page_faults_major);

    W("# HELP dc_mem_alloc_bytes_total Memory allocated (bytes)\n");
    W("# TYPE dc_mem_alloc_bytes_total counter\n");
    W("dc_mem_alloc_bytes_total %llu\n\n",
      (unsigned long long)s.mem_alloc_bytes);

#undef W
    return n;
}

/* ── HTTP request handler ───────────────────────────────────────── */

static void handle_client(int cfd)
{
    char req[512];
    ssize_t nr = recv(cfd, req, sizeof(req) - 1, 0);
    if (nr <= 0) { close(cfd); return; }
    req[nr] = '\0';

    char *body = malloc(BUFSIZE);
    if (!body) { close(cfd); return; }

    int body_len;
    const char *status;

    if (strncmp(req, "GET /metrics", 12) == 0) {
        body_len = build_metrics(body, BUFSIZE);
        status   = "200 OK";
    } else if (strncmp(req, "GET /health", 11) == 0) {
        body_len = snprintf(body, BUFSIZE, "OK\n");
        status   = "200 OK";
    } else {
        body_len = snprintf(body, BUFSIZE, "Not Found\n");
        status   = "404 Not Found";
    }

    char header[256];
    int hlen = snprintf(header, sizeof(header),
        "HTTP/1.1 %s\r\n"
        "Content-Type: text/plain; version=0.0.4; charset=utf-8\r\n"
        "Content-Length: %d\r\n"
        "Connection: close\r\n"
        "\r\n",
        status, body_len);

    send(cfd, header, hlen, MSG_NOSIGNAL);
    send(cfd, body, body_len, MSG_NOSIGNAL);
    free(body);
    close(cfd);
}

/* ── Server thread ──────────────────────────────────────────────── */

static void *exporter_thread(void *arg)
{
    (void)arg;
    LOG_INF("exporter: listening on %s:%u", E.bind_addr, E.port);

    while (E.running) {
        struct sockaddr_in client_addr;
        socklen_t addrlen = sizeof(client_addr);
        int cfd = accept(E.server_fd,
                         (struct sockaddr *)&client_addr, &addrlen);
        if (cfd < 0) {
            if (E.running)
                LOG_WRN("exporter: accept error: %s", strerror(errno));
            continue;
        }
        handle_client(cfd);
    }
    return NULL;
}

/* ── Public API ─────────────────────────────────────────────────── */

int exporter_init(const exporter_opts_t *opts)
{
    E.port    = opts->port ? opts->port : 9900;
    strncpy(E.bind_addr,
            opts->bind_addr ? opts->bind_addr : "0.0.0.0",
            sizeof(E.bind_addr) - 1);

    E.server_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (E.server_fd < 0) {
        LOG_ERR("exporter: socket: %s", strerror(errno));
        return -1;
    }

    int opt = 1;
    setsockopt(E.server_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr = {
        .sin_family = AF_INET,
        .sin_port   = htons(E.port),
    };
    inet_pton(AF_INET, E.bind_addr, &addr.sin_addr);

    if (bind(E.server_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        LOG_ERR("exporter: bind: %s", strerror(errno));
        return -1;
    }
    if (listen(E.server_fd, BACKLOG) < 0) {
        LOG_ERR("exporter: listen: %s", strerror(errno));
        return -1;
    }
    E.running = 1;
    return 0;
}

int exporter_start(void)
{
    return pthread_create(&E.thread, NULL, exporter_thread, NULL);
}

void exporter_stop(void)
{
    E.running = 0;
    shutdown(E.server_fd, SHUT_RDWR);
}

void exporter_destroy(void)
{
    pthread_join(E.thread, NULL);
    close(E.server_fd);
    LOG_INF("exporter: destroyed");
}
