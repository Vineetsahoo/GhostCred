from __future__ import annotations

import time
from contextlib import contextmanager

from prometheus_client import REGISTRY, Counter, Gauge, Histogram, start_http_server, write_to_textfile

FINDINGS_TOTAL = Counter(
    "ghostcred_findings_total",
    "Distinct secrets first detected by this process (a secret seen again on a later scan is not recounted)",
    ["provider", "source_kind"],
)
OPEN_FINDINGS = Gauge(
    "ghostcred_open_findings",
    "Findings present in the most recent scan",
    ["provider", "source_kind"],
)
LAST_SCAN_TIMESTAMP = Gauge(
    "ghostcred_last_scan_timestamp_seconds",
    "Unix time the last scan finished; alert when time() minus this grows",
)
BLAST_RADIUS_SCORE = Gauge(
    "ghostcred_blast_radius_score",
    "Blast radius score (0–100) for a finding",
    ["fingerprint_short"],
)
REVOCATIONS_TOTAL = Counter(
    "ghostcred_revocations_total",
    "Revocation attempts",
    ["provider", "status"],
)
SCAN_DURATION = Histogram(
    "ghostcred_scan_duration_seconds",
    "Time taken for a full scan run",
    buckets=[1, 5, 10, 30, 60, 120, 300],
)
TIME_TO_REMEDIATION = Histogram(
    "ghostcred_time_to_remediation_seconds",
    "Time elapsed between secret creation (file mtime) and successful revocation",
    buckets=[1, 10, 60, 300, 3600, 86400, 604800],
)

_metrics_server_started = False
_seen_fingerprints: set[str] = set()


def begin_scan() -> None:
    """Reset per-scan gauges so findings that were resolved stop being reported."""
    OPEN_FINDINGS.clear()
    BLAST_RADIUS_SCORE.clear()


def record_finding(provider: str, source_kind: str, fingerprint: str | None = None) -> None:
    OPEN_FINDINGS.labels(provider=provider, source_kind=source_kind).inc()
    if fingerprint is not None:
        if fingerprint in _seen_fingerprints:
            return
        _seen_fingerprints.add(fingerprint)
    FINDINGS_TOTAL.labels(provider=provider, source_kind=source_kind).inc()


def record_blast_radius(fingerprint: str, score: int) -> None:
    BLAST_RADIUS_SCORE.labels(fingerprint_short=fingerprint[:12]).set(score)


def record_revocation(provider: str, success: bool) -> None:
    REVOCATIONS_TOTAL.labels(provider=provider, status="success" if success else "failed").inc()


def record_scan_duration(duration_seconds: float) -> None:
    SCAN_DURATION.observe(duration_seconds)
    LAST_SCAN_TIMESTAMP.set_to_current_time()


def record_ttr(ttr_seconds: float) -> None:
    TIME_TO_REMEDIATION.observe(ttr_seconds)


@contextmanager
def timed_scan():
    """Context manager that records scan duration automatically."""
    t0 = time.time()
    try:
        yield
    finally:
        record_scan_duration(time.time() - t0)


def serve_metrics(port: int = 9308) -> None:
    """Start the /metrics HTTP endpoint for Prometheus to scrape (idempotent)."""
    global _metrics_server_started
    if not _metrics_server_started:
        start_http_server(port)
        _metrics_server_started = True


def write_metrics_file(path: str) -> None:
    """One-shot scans can't be scraped; write a textfile for node_exporter's textfile collector instead."""
    write_to_textfile(path, REGISTRY)
