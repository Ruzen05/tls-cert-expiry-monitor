"""Configuration loader for TLS Certificate Expiry Monitor."""

from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv
from pydantic import BaseModel, Field

load_dotenv()


class MonitorConfig(BaseModel):
    """Settings for SQLite state, expiry alert thresholds, network timeout, and webhooks."""

    db_path: Path = Field(default_factory=lambda: Path("data/tls_monitor.db"))
    warn_days: int = Field(default=30, ge=1)
    critical_days: int = Field(default=7, ge=0)
    timeout_seconds: float = Field(default=5.0, gt=0.0)
    webhook_url: str | None = None

    @classmethod
    def from_env(cls) -> MonitorConfig:
        """Load settings from environment variables."""
        webhook = os.getenv("TLS_WEBHOOK_URL", "").strip() or None
        return cls(
            db_path=Path(os.getenv("TLS_DB_PATH", "data/tls_monitor.db")),
            warn_days=int(os.getenv("TLS_WARN_DAYS", "30")),
            critical_days=int(os.getenv("TLS_CRITICAL_DAYS", "7")),
            timeout_seconds=float(os.getenv("TLS_TIMEOUT_SECONDS", "5.0")),
            webhook_url=webhook,
        )
