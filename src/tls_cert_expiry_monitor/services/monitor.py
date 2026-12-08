"""Domain watchlist orchestrator, alert deduplicator, and webhook dispatcher."""

from __future__ import annotations

from collections.abc import Callable

import httpx

from tls_cert_expiry_monitor.config import MonitorConfig
from tls_cert_expiry_monitor.models import CertificateReport, ExpiryAlert
from tls_cert_expiry_monitor.services.inspector import fetch_live_certificate
from tls_cert_expiry_monitor.services.storage import TlsStorage

CertFetcher = Callable[[str, int], CertificateReport]


class TlsExpiryMonitor:
    """Monitors watched domains and raises alerts ahead of TLS certificate expiry."""

    def __init__(
        self,
        config: MonitorConfig | None = None,
        fetcher: CertFetcher | None = None,
        webhook_client: httpx.Client | None = None,
    ) -> None:
        self.config = config or MonitorConfig.from_env()
        self.storage = TlsStorage(self.config.db_path)
        self._fetcher = fetcher
        self._webhook_client = webhook_client

    def check_endpoint(
        self, domain: str, port: int = 443
    ) -> tuple[CertificateReport, ExpiryAlert | None]:
        """Inspect one domain, persist check history, and emit alert if needed."""
        if self._fetcher is not None:
            report = self._fetcher(domain, port)
        else:
            report = fetch_live_certificate(
                domain=domain,
                port=port,
                timeout=self.config.timeout_seconds,
                warn_days=self.config.warn_days,
                critical_days=self.config.critical_days,
            )

        self.storage.save_check(report)
        alert: ExpiryAlert | None = None

        if report.status in {"warning", "critical", "expired", "error"}:
            msg = (
                f"TLS check error for {domain}:{port}: {report.error_message}"
                if report.status == "error"
                else f"Certificate for {domain}:{port} is {report.status.upper()} "
                f"({report.days_remaining} days remaining)"
            )
            if not self.storage.has_recent_alert(domain, report.status, report.serial_hex):
                alert = self.storage.save_alert(
                    ExpiryAlert(
                        domain=domain,
                        port=port,
                        severity=report.status,
                        days_remaining=report.days_remaining,
                        serial_hex=report.serial_hex,
                        message=msg,
                    )
                )
                self._notify_webhook(alert)

        return report, alert

    def check_all(self) -> tuple[list[CertificateReport], list[ExpiryAlert]]:
        """Run checks across all domains registered in the watchlist."""
        reports: list[CertificateReport] = []
        alerts: list[ExpiryAlert] = []
        for domain, port in self.storage.list_domains():
            rep, alert = self.check_endpoint(domain, port)
            reports.append(rep)
            if alert is not None:
                alerts.append(alert)
        return reports, alerts

    def _notify_webhook(self, alert: ExpiryAlert) -> None:
        if not self.config.webhook_url:
            return
        try:
            client = self._webhook_client or httpx.Client(timeout=3.0)
            client.post(self.config.webhook_url, json=alert.model_dump(mode="json"))
            if self._webhook_client is None:
                client.close()
        except httpx.HTTPError:
            pass
