// main.c – entry point, CLI parsing, signal handling

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>
#include <getopt.h>

#include "collector.h"
#include "exporter.h"
#include "metrics.h"
#include "logger.h"

static volatile int g_quit = 0;

static void sig_handler(int sig)
{
    (void)sig;
    g_quit = 1;
    collector_stop();
}

static void usage(const char *prog)
{
    fprintf(stderr,
        "Usage: %s [OPTIONS]\n\n"
        "Options:\n"
        "  -i <iface>    Network interface to monitor\n"
        "                (default: auto-detected from routing table)\n"
        "  -p <port>     Prometheus exporter port     (default: 9900)\n"
        "  -I <ms>       Poll interval in ms          (default: 1000)\n"
        "  -v            Verbose / debug logging\n"
        "  -h            Show this help\n",
        prog);
}

int main(int argc, char **argv)
{
    const char *iface    = NULL;  /* NULL → auto-detect in collector_init */
    uint16_t    port     = 9900;
    uint32_t    poll_ms  = 1000;
    int         verbose  = 0;

    int opt;
    while ((opt = getopt(argc, argv, "i:p:I:vh")) != -1) {
        switch (opt) {
        case 'i': iface   = optarg;                  break;
        case 'p': port    = (uint16_t)atoi(optarg);  break;
        case 'I': poll_ms = (uint32_t)atoi(optarg);  break;
        case 'v': verbose = 1; g_log_level = LOG_DEBUG; break;
        case 'h': usage(argv[0]); return 0;
        default:  usage(argv[0]); return 1;
        }
    }

    LOG_INF("dc-monitoring starting: iface=%s port=%u poll=%ums",
            iface ? iface : "auto", port, poll_ms);

    /* Signals */
    signal(SIGINT,  sig_handler);
    signal(SIGTERM, sig_handler);

    /* Metrics store */
    if (metrics_init() != 0) {
        LOG_ERR("metrics_init failed");
        return 1;
    }

    /* Prometheus exporter */
    exporter_opts_t eopts = { .port = port, .bind_addr = "0.0.0.0" };
    if (exporter_init(&eopts) != 0) {
        LOG_ERR("exporter_init failed");
        return 1;
    }
    if (exporter_start() != 0) {
        LOG_ERR("exporter_start failed");
        return 1;
    }
    LOG_INF("exporter listening on :%u/metrics", port);

    /* eBPF collector – iface=NULL triggers auto-detection */
    collector_opts_t copts = {
        .iface            = iface,
        .poll_interval_ms = poll_ms,
        .port_hint        = port,
        .verbose          = verbose,
    };
    if (collector_init(&copts) != 0) {
        LOG_ERR("collector_init failed");
        return 1;
    }

    /* Blocking run loop */
    collector_run();

    /* Teardown */
    LOG_INF("shutting down ...");
    exporter_stop();
    collector_destroy();
    exporter_destroy();
    metrics_destroy();

    LOG_INF("dc-monitoring stopped cleanly");
    return 0;
}
