"""FastAPI TLS certificate health dashboard and REST API."""

from __future__ import annotations

import html

from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from tls_cert_expiry_monitor.config import MonitorConfig
from tls_cert_expiry_monitor.services.monitor import TlsExpiryMonitor


class DomainPayload(BaseModel):
    """Domain endpoint payload for watchlist registration."""

    domain: str
    port: int = 443


def create_web_app(
    config: MonitorConfig | None = None,
    monitor: TlsExpiryMonitor | None = None,
) -> FastAPI:
    """Create the FastAPI TLS expiry dashboard app."""
    mon = monitor or TlsExpiryMonitor(config=config or MonitorConfig.from_env())
    app = FastAPI(title="TLS Cert Expiry Monitor", version="0.1.0")
    app.state.monitor = mon

    @app.get("/", response_class=HTMLResponse)
    def dashboard() -> str:
        checks = mon.storage.latest_checks()
        alerts = mon.storage.list_alerts(limit=20)
        rows = (
            "".join(
                f"<tr><td>{html.escape(c.domain)}:{c.port}</td>"
                f"<td><strong>{html.escape(c.status.upper())}</strong></td>"
                f"<td>{c.days_remaining if c.days_remaining is not None else '-'}</td>"
                f"<td>{html.escape(c.issuer_cn)}</td>"
                f"<td>{html.escape(c.key_algorithm)}</td></tr>"
                for c in checks
            )
            or "<tr><td colspan='5'>No monitored domains checked yet</td></tr>"
        )
        alert_items = (
            "".join(
                f"<li><strong>[{html.escape(a.severity.upper())}]</strong> "
                f"{html.escape(a.message)}</li>"
                for a in alerts
            )
            or "<li>No pending renewal alerts</li>"
        )

        return (
            "<!doctype html><html><head><meta charset='utf-8'>"
            "<title>TLS Certificate Expiry Monitor</title>"
            "<style>body{font-family:system-ui,sans-serif;max-width:960px;margin:2rem auto;"
            "padding:0 1rem;background:#0f172a;color:#e2e8f0}table{width:100%;"
            "border-collapse:collapse;margin:1rem 0}th,td{border:1px solid #334155;"
            "padding:.55rem;text-align:left}th{background:#1e293b}</style></head><body>"
            "<h1>TLS Certificate Expiry Monitor</h1>"
            f"<p>Tracked endpoints: <strong>{len(mon.storage.list_domains())}</strong> | "
            f"Warn threshold: {mon.config.warn_days}d | "
            f"Critical: {mon.config.critical_days}d</p>"
            "<table><thead><tr><th>Endpoint</th><th>Status</th><th>Days Left</th>"
            "<th>Issuer</th><th>Key</th></tr></thead>"
            f"<tbody>{rows}</tbody></table>"
            f"<h2>Renewal Alerts</h2><ul>{alert_items}</ul></body></html>"
        )

    @app.get("/api/domains")
    def list_domains() -> dict[str, object]:
        return {"domains": [{"domain": d, "port": p} for d, p in mon.storage.list_domains()]}

    @app.post("/api/domains")
    def add_domain(payload: DomainPayload) -> dict[str, object]:
        mon.storage.add_domain(payload.domain, port=payload.port)
        return {"added": payload.domain, "port": payload.port}

    @app.post("/api/check")
    def run_check_all() -> dict[str, object]:
        reports, alerts = mon.check_all()
        return {
            "checked": len(reports),
            "reports": [r.model_dump(mode="json") for r in reports],
            "new_alerts": [a.model_dump(mode="json") for a in alerts],
        }

    @app.get("/api/alerts")
    def get_alerts() -> dict[str, object]:
        return {"alerts": [a.model_dump(mode="json") for a in mon.storage.list_alerts()]}

    return app
