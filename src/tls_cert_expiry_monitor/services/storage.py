"""SQLite watchlist, snapshot history, and alert storage."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime
from pathlib import Path

from tls_cert_expiry_monitor.models import CertificateReport, ExpiryAlert


class TlsStorage:
    """Stores monitored domains, certificate check snapshots, and deduplicated alerts."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS watchlist (
                    domain TEXT NOT NULL,
                    port INTEGER NOT NULL DEFAULT 443,
                    PRIMARY KEY (domain, port)
                );

                CREATE TABLE IF NOT EXISTS checks (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    domain TEXT NOT NULL,
                    port INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    days_remaining INTEGER,
                    issuer_cn TEXT NOT NULL,
                    serial_hex TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    checked_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    domain TEXT NOT NULL,
                    port INTEGER NOT NULL,
                    severity TEXT NOT NULL,
                    days_remaining INTEGER,
                    serial_hex TEXT NOT NULL,
                    message TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )

    def add_domain(self, domain: str, port: int = 443) -> None:
        """Add a domain:port endpoint to the tracked watchlist."""
        with self._connect() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO watchlist (domain, port) VALUES (?, ?)",
                (domain.strip().lower(), port),
            )

    def remove_domain(self, domain: str, port: int = 443) -> bool:
        """Remove an endpoint from the watchlist."""
        with self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM watchlist WHERE domain = ? AND port = ?",
                (domain.strip().lower(), port),
            )
            return cur.rowcount > 0

    def list_domains(self) -> list[tuple[str, int]]:
        """List all tracked `(domain, port)` pairs."""
        with self._connect() as conn:
            rows = conn.execute("SELECT domain, port FROM watchlist ORDER BY domain").fetchall()
        return [(r["domain"], int(r["port"])) for r in rows]

    def save_check(self, report: CertificateReport) -> None:
        """Record a certificate check result snapshot."""
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO checks
                    (domain, port, status, days_remaining, issuer_cn,
                     serial_hex, payload_json, checked_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    report.domain,
                    report.port,
                    report.status,
                    report.days_remaining,
                    report.issuer_cn,
                    report.serial_hex,
                    report.model_dump_json(),
                    report.checked_at.isoformat(),
                ),
            )

    def latest_checks(self) -> list[CertificateReport]:
        """Return the most recent CertificateReport for each tracked endpoint."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT payload_json FROM checks
                WHERE id IN (
                    SELECT MAX(id) FROM checks GROUP BY domain, port
                )
                ORDER BY days_remaining ASC
                """
            ).fetchall()
        return [CertificateReport.model_validate(json.loads(r["payload_json"])) for r in rows]

    def has_recent_alert(self, domain: str, severity: str, serial_hex: str) -> bool:
        """Return True if an identical alert was already recorded."""
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT 1 FROM alerts
                WHERE domain = ? AND severity = ? AND serial_hex = ?
                LIMIT 1
                """,
                (domain, severity, serial_hex),
            ).fetchone()
        return row is not None

    def save_alert(self, alert: ExpiryAlert) -> ExpiryAlert:
        """Persist an expiry or endpoint alert."""
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO alerts
                    (domain, port, severity, days_remaining, serial_hex, message, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    alert.domain,
                    alert.port,
                    alert.severity,
                    alert.days_remaining,
                    alert.serial_hex,
                    alert.message,
                    alert.created_at.isoformat(),
                ),
            )
            alert.id = cur.lastrowid
        return alert

    def list_alerts(self, limit: int = 50) -> list[ExpiryAlert]:
        """Retrieve newest TLS expiry alerts."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM alerts ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [
            ExpiryAlert(
                id=r["id"],
                domain=r["domain"],
                port=r["port"],
                severity=r["severity"],
                days_remaining=r["days_remaining"],
                serial_hex=r["serial_hex"],
                message=r["message"],
                created_at=datetime.fromisoformat(r["created_at"]),
            )
            for r in rows
        ]
