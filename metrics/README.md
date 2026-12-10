# Metrics

This directory handles exposing internal state and operational metrics for GhostCred.

## Overview
Enterprise security teams need visibility into how GhostCred is performing, what secrets it's finding, and how quickly it's revoking them. The metrics module exposes this data via a Prometheus-compatible HTTP endpoint.

## Files
- `prometheus_exporter.py`: Starts a background HTTP server using `prometheus_client`.

## Exported metrics

| Metric | Type | Meaning |
|---|---|---|
| `ghostcred_findings_total{provider, source_kind}` | counter | Distinct secrets first seen by this process. A secret seen again on a later `watch` scan is not recounted, so `increase()` means "new secrets". |
| `ghostcred_open_findings{provider, source_kind}` | gauge | Findings in the most recent scan (current state). |
| `ghostcred_blast_radius_score{fingerprint_short}` | gauge | Blast radius (0-100); series for resolved findings disappear on the next scan. |
| `ghostcred_revocations_total{provider, status}` | counter | Revocation attempts. |
| `ghostcred_scan_duration_seconds` | histogram | Time per scan. |
| `ghostcred_time_to_remediation_seconds` | histogram | File mtime to successful revocation. |
| `ghostcred_last_scan_timestamp_seconds` | gauge | When the last scan finished. |

## How to collect

- **`ghostcred watch`** serves `/metrics` on `metrics_port` (default 9308); point Prometheus at it. If the port is busy it exits with a clear error.
- **One-shot `ghostcred scan`** cannot be scraped (the process exits). Use `--metrics-file out.prom` and let node_exporter's textfile collector read it.

Example alert for a scanner that stopped running:

```
time() - ghostcred_last_scan_timestamp_seconds > 3 * 60
```

Fingerprints are salted per run unless `GHOSTCRED_SALT` is set; set it for stable `fingerprint_short` labels across restarts.

## Operational focus

- Total secrets found
- Revocations attempted, succeeded, and failed
- Time-to-remediation, meaning how long it took to revoke a secret after it appeared on disk
- Scan duration for performance tracking
