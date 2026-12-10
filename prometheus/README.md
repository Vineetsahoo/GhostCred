# Prometheus Configuration

This directory contains configuration examples for Prometheus scraping.

## Overview
GhostCred serves a `/metrics` HTTP endpoint when configured to do so. This directory provides example `prometheus.yml` scrape configurations so that your Prometheus server knows how and where to pull data from running GhostCred instances or CI pipelines.

## Usage
Add the scrape job definitions found here to your primary `prometheus.yml` file to start ingesting GhostCred's operational data.

## Alerts
`alerts.yml` defines three rules: scanner stale (no finished scan for 10 min), open findings present, and revocation failures. `prometheus.yml` loads it via `rule_files`; the compose file mounts it. These rules were checked for valid YAML only; `promtool` was not available, so run `promtool check rules prometheus/alerts.yml` before relying on them.
