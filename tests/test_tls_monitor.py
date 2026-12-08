"""Tests for X.509 inspection, expiry grading, alert deduplication, webhooks, API, and CLI."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from tls_cert_expiry_monitor.cli import app as cli_app
from tls_cert_expiry_monitor.config import MonitorConfig
from tls_cert_expiry_monitor.services.inspector import (
    generate_sample_cert_pem,
    inspect_pem_bytes,
)
from tls_cert_expiry_monitor.services.monitor import TlsExpiryMonitor
from tls_cert_expiry_monitor.web import create_web_app


def test_x509_san_wildcard_matching_and_expiry_thresholds() -> None:
    healthy_pem = generate_sample_cert_pem(
        "*.example.org",
        valid_days=90,
        sans=["*.example.org", "example.org"],
    )
    rep_ok = inspect_pem_bytes(healthy_pem, domain="api.example.org")
    assert rep_ok.status == "healthy"
    assert rep_ok.hostname_match is True
    assert rep_ok.key_algorithm.startswith("ECDSA-")

    rep_mismatch = inspect_pem_bytes(healthy_pem, domain="evil.other.com")
    assert rep_mismatch.hostname_match is False

    crit_pem = generate_sample_cert_pem("app.test", valid_days=5)
    assert inspect_pem_bytes(crit_pem, domain="app.test").status == "critical"

    exp_pem = generate_sample_cert_pem("old.test", valid_days=-2)
    assert inspect_pem_bytes(exp_pem, domain="old.test").status == "expired"


def test_watchlist_alert_deduplication_webhook_web_and_cli(tmp_path: Path) -> None:
    webhooks: list[dict[str, object]] = []

    def wh_handler(req: httpx.Request) -> httpx.Response:
        webhooks.append(json.loads(req.content.decode("utf-8")))
        return httpx.Response(200)

    certs = {
        "ok.example": generate_sample_cert_pem("ok.example", valid_days=60),
        "warn.example": generate_sample_cert_pem("warn.example", valid_days=15),
    }

    def fake_fetcher(domain: str, port: int):
        return inspect_pem_bytes(certs[domain], domain=domain)

    cfg = MonitorConfig(
        db_path=tmp_path / "tls.db",
        warn_days=30,
        critical_days=7,
        webhook_url="https://hooks.example.test/tls",
    )
    mon = TlsExpiryMonitor(
        config=cfg,
        fetcher=fake_fetcher,
        webhook_client=httpx.Client(transport=httpx.MockTransport(wh_handler)),
    )
    mon.storage.add_domain("ok.example")
    mon.storage.add_domain("warn.example")

    reps1, alerts1 = mon.check_all()
    assert len(reps1) == 2
    assert len(alerts1) == 1
    assert alerts1[0].domain == "warn.example"
    assert len(webhooks) == 1

    # Second run for unchanged serial must deduplicate alert
    _reps2, alerts2 = mon.check_all()
    assert alerts2 == []
    assert len(webhooks) == 1

    client = TestClient(create_web_app(monitor=mon))
    assert client.get("/").status_code == 200
    assert client.get("/api/alerts").json()["alerts"][0]["domain"] == "warn.example"

    pem_file = tmp_path / "sample.pem"
    pem_file.write_bytes(certs["warn.example"])
    runner = CliRunner()
    res = runner.invoke(cli_app, ["inspect-cert", str(pem_file), "--domain", "warn.example"])
    assert res.exit_code == 0
    assert "WARNING" in res.output
