# tls-cert-expiry-monitor

[![CI](https://github.com/Ruzen05/tls-cert-expiry-monitor/actions/workflows/ci.yml/badge.svg)](https://github.com/Ruzen05/tls-cert-expiry-monitor/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)
![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)

A TLS/SSL certificate expiry monitor that tracks domain watchlists, performs live TLS handshakes or local PEM/DER X.509 inspection via `cryptography`, validates wildcard SAN hostnames, grades expiry urgency (`healthy` / `warning` / `critical` / `expired`), deduplicates alerts, dispatches webhook notifications, and serves a FastAPI dashboard + Rich CLI.

## Architecture

```mermaid
flowchart LR
    Watchlist["SQLite Domain Watchlist"] --> Fetch["Live TLS Handshake / Local X.509 PEM"]
    Fetch --> Parse["cryptography X.509 Parser (SAN, CN, Key Algo, Expiry)"]
    Parse --> Grade["Expiry Grader (Warn <=30d / Crit <=7d / Expired)"]
    Grade --> Store["SQLite Check Snapshots & Deduplicated Alerts"]
    Store --> Notify["Webhook POST / FastAPI UI / Rich CLI"]
```

## Quickstart

```bash
uv sync --dev

# Run offline X.509 expiry demo
uv run tls-monitor demo

# Add domains and check their TLS certificates
uv run tls-monitor add github.com
uv run tls-monitor check

# Launch web dashboard on http://127.0.0.1:8000
uv run tls-monitor serve
```

## Running Tests

```bash
uv run ruff check .
uv run ruff format --check .
uv run pytest -v
```
