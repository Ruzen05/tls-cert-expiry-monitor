"""Pydantic domain models for X.509 certificates, health states, and alerts."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Literal

from pydantic import BaseModel, Field

HealthStatus = Literal["healthy", "warning", "critical", "expired", "error"]


class CertificateReport(BaseModel):
    """Parsed certificate metadata and expiration verdict for one domain or cert file."""

    domain: str
    port: int = 443
    status: HealthStatus
    subject_cn: str = ""
    issuer_cn: str = ""
    san_domains: list[str] = Field(default_factory=list)
    hostname_match: bool = True
    self_signed: bool = False
    key_algorithm: str = "Unknown"
    tls_version: str = "X.509"
    serial_hex: str = ""
    not_before: datetime | None = None
    not_after: datetime | None = None
    days_remaining: int | None = None
    error_message: str | None = None
    checked_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class ExpiryAlert(BaseModel):
    """Alert generated for expiring, expired, mismatched, or unreachable TLS endpoints."""

    id: int | None = None
    domain: str
    port: int = 443
    severity: Literal["warning", "critical", "expired", "error"]
    days_remaining: int | None = None
    serial_hex: str = ""
    message: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
