#ifndef EXPORTER_H
#define EXPORTER_H

/* ─────────────────────────────────────────────────────────────────────
 * Prometheus exporter: serves /metrics over HTTP.
 * ───────────────────────────────────────────────────────────────────── */

typedef struct exporter_opts {
    uint16_t    port;           /* default 9900 */
    const char *bind_addr;      /* default "0.0.0.0" */
} exporter_opts_t;

int  exporter_init(const exporter_opts_t *opts);
int  exporter_start(void);   /* spawns HTTP thread */
void exporter_stop(void);
void exporter_destroy(void);

#endif /* EXPORTER_H */
