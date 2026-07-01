#!/usr/bin/env python3
"""
anomaly_detector.py
Isolation Forest anomaly detection agent.

Scrapes Prometheus every SCRAPE_INTERVAL seconds,
runs Isolation Forest, and exposes results on :9901/metrics.
"""

import os
import time
import threading
import logging
from http.server import HTTPServer, BaseHTTPRequestHandler

import requests
import numpy as np
from sklearn.ensemble import IsolationForest

# ── Config ────────────────────────────────────────────────────────────
PROMETHEUS_URL   = os.getenv("PROMETHEUS_URL",    "http://prometheus:9090")
SCRAPE_INTERVAL  = int(os.getenv("SCRAPE_INTERVAL",  "5"))
EXPORT_PORT      = int(os.getenv("EXPORT_PORT",      "9901"))
WINDOW_SIZE      = int(os.getenv("WINDOW_SIZE",      "100"))  # training window
CONTAMINATION    = float(os.getenv("CONTAMINATION",  "0.05"))
LOG_LEVEL        = os.getenv("LOG_LEVEL", "INFO")

logging.basicConfig(
    level=getattr(logging, LOG_LEVEL),
    format="%(asctime)s [%(levelname)s] %(message)s",
)
log = logging.getLogger("anomaly_detector")

# ── Metrics to fetch from Prometheus ──────────────────────────────────
QUERIES = {
    "tx_pps":          'rate(dc_net_tx_packets_total[30s])',
    "rx_pps":          'rate(dc_net_rx_packets_total[30s])',
    "drops_ps":        'rate(dc_net_packet_drops_total[30s])',
    "retransmits_ps":  'rate(dc_tcp_retransmits_total[30s])',
    "latency_p99":     'dc_net_latency_p99_ns',
    "cpu_avg":         'avg(dc_cpu_utilization)',
    "minor_faults_ps": 'rate(dc_page_faults_minor_total[30s])',
    "major_faults_ps": 'rate(dc_page_faults_major_total[30s])',
}

# ── Shared state (updated by detector thread, read by HTTP thread) ────
state_lock     = threading.Lock()
anomaly_score  = 0.0    # raw Isolation Forest score (negative = more anomalous)
anomaly_flag   = 0      # 1 = anomaly, 0 = normal
last_features  = {}     # last raw feature vector
model_trained  = False

# ── Prometheus query helper ────────────────────────────────────────────

def prom_query(query: str) -> float:
    """Return a scalar float from a Prometheus instant query."""
    try:
        r = requests.get(
            f"{PROMETHEUS_URL}/api/v1/query",
            params={"query": query},
            timeout=4,
        )
        r.raise_for_status()
        result = r.json().get("data", {}).get("result", [])
        if not result:
            return 0.0
        return float(result[0]["value"][1])
    except Exception as e:
        log.warning("prom_query failed for '%s': %s", query, e)
        return 0.0


def fetch_features() -> np.ndarray:
    """Fetch all metrics and return a 1-D numpy array."""
    vals = []
    raw  = {}
    for name, q in QUERIES.items():
        v = prom_query(q)
        vals.append(v)
        raw[name] = v
    with state_lock:
        last_features.clear()
        last_features.update(raw)
    return np.array(vals, dtype=np.float64)


# ── Detector thread ───────────────────────────────────────────────────

def detector_loop():
    global anomaly_score, anomaly_flag, model_trained

    window: list[np.ndarray] = []
    model = IsolationForest(
        n_estimators=100,
        contamination=CONTAMINATION,
        random_state=42,
        warm_start=False,
    )

    log.info("Detector started. Collecting warm-up window (%d samples)…",
             WINDOW_SIZE)

    while True:
        t0 = time.monotonic()

        features = fetch_features()
        window.append(features)

        if len(window) > WINDOW_SIZE:
            window.pop(0)

        if len(window) >= max(10, WINDOW_SIZE // 2):
            X = np.vstack(window)
            model.fit(X)
            model_trained = True

            score = model.score_samples(features.reshape(1, -1))[0]
            flag  = int(model.predict(features.reshape(1, -1))[0] == -1)

            with state_lock:
                anomaly_score = float(score)
                anomaly_flag  = flag

            if flag:
                log.warning(
                    "ANOMALY DETECTED score=%.4f features=%s",
                    score, dict(zip(QUERIES.keys(), features.tolist())),
                )
            else:
                log.debug("Normal  score=%.4f", score)
        else:
            log.info("Warming up … %d/%d", len(window), WINDOW_SIZE)

        elapsed = time.monotonic() - t0
        sleep   = max(0.0, SCRAPE_INTERVAL - elapsed)
        time.sleep(sleep)


# ── HTTP /metrics handler ─────────────────────────────────────────────

class MetricsHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass   # suppress default access log

    def do_GET(self):
        if self.path not in ("/metrics", "/health"):
            self.send_response(404)
            self.end_headers()
            return

        if self.path == "/health":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"OK\n")
            return

        with state_lock:
            score = anomaly_score
            flag  = anomaly_flag
            feats = dict(last_features)
            trained = model_trained

        lines = []
        lines.append("# HELP dc_anomaly_score Isolation Forest anomaly score (lower = more anomalous)")
        lines.append("# TYPE dc_anomaly_score gauge")
        lines.append(f"dc_anomaly_score {score:.6f}")
        lines.append("")
        lines.append("# HELP dc_anomaly_flag 1 if anomaly detected, 0 if normal")
        lines.append("# TYPE dc_anomaly_flag gauge")
        lines.append(f"dc_anomaly_flag {flag}")
        lines.append("")
        lines.append("# HELP dc_ai_model_trained 1 if model has been trained")
        lines.append("# TYPE dc_ai_model_trained gauge")
        lines.append(f"dc_ai_model_trained {int(trained)}")
        lines.append("")

        for name, val in feats.items():
            lines.append(f"# HELP dc_ai_feature_{name} AI feature: {name}")
            lines.append(f"# TYPE dc_ai_feature_{name} gauge")
            lines.append(f"dc_ai_feature_{name} {val:.6f}")
            lines.append("")

        body = "\n".join(lines).encode()
        self.send_response(200)
        self.send_header("Content-Type",
                         "text/plain; version=0.0.4; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


# ── Entry point ───────────────────────────────────────────────────────

if __name__ == "__main__":
    log.info("AI anomaly detector starting on port %d", EXPORT_PORT)
    log.info("Prometheus: %s | interval: %ds | window: %d",
             PROMETHEUS_URL, SCRAPE_INTERVAL, WINDOW_SIZE)

    t = threading.Thread(target=detector_loop, daemon=True)
    t.start()

    server = HTTPServer(("0.0.0.0", EXPORT_PORT), MetricsHandler)
    log.info("Metrics endpoint: http://0.0.0.0:%d/metrics", EXPORT_PORT)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        log.info("Shutting down")
