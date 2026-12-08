"""X.509 certificate parser, live TLS handshake fetcher, and synthetic cert builder."""

from __future__ import annotations

import fnmatch
import socket
import ssl
from datetime import UTC, datetime, timedelta

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import ExtensionOID, NameOID

from tls_cert_expiry_monitor.models import CertificateReport, HealthStatus


def _extract_cn(name: x509.Name) -> str:
    attrs = name.get_attributes_for_oid(NameOID.COMMON_NAME)
    if attrs:
        return str(attrs[0].value)
    return name.rfc4514_string()


def _describe_public_key(cert: x509.Certificate) -> str:
    pub = cert.public_key()
    if isinstance(pub, rsa.RSAPublicKey):
        return f"RSA-{pub.key_size}"
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return f"ECDSA-{pub.curve.name}"
    if isinstance(pub, ed25519.Ed25519PublicKey):
        return "Ed25519"
    return type(pub).__name__


def _matches_san_or_cn(domain: str, candidates: list[str]) -> bool:
    host = domain.lower().strip(".")
    for pattern in candidates:
        pat = pattern.lower().strip(".")
        if pat == host:
            return True
        if pat.startswith("*."):
            suffix = pat[2:]
            if host.endswith(f".{suffix}") and host.count(".") == suffix.count(".") + 1:
                return True
        elif fnmatch.fnmatch(host, pat):
            return True
    return False


def classify_expiry(days_remaining: int, warn_days: int, critical_days: int) -> HealthStatus:
    """Map remaining validity days to a HealthStatus grade."""
    if days_remaining <= 0:
        return "expired"
    if days_remaining <= critical_days:
        return "critical"
    if days_remaining <= warn_days:
        return "warning"
    return "healthy"


def inspect_x509_der(
    der_bytes: bytes,
    domain: str = "localhost",
    port: int = 443,
    tls_version: str = "X.509",
    warn_days: int = 30,
    critical_days: int = 7,
    now: datetime | None = None,
) -> CertificateReport:
    """Parse DER-encoded X.509 certificate bytes into a CertificateReport."""
    cert = x509.load_der_x509_certificate(der_bytes)
    current = now or datetime.now(UTC)

    subject_cn = _extract_cn(cert.subject)
    issuer_cn = _extract_cn(cert.issuer)
    not_before = cert.not_valid_before_utc
    not_after = cert.not_valid_after_utc
    days_rem = int((not_after - current).total_seconds() // 86400)

    sans: list[str] = []
    try:
        ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        sans = [str(n) for n in ext.value.get_values_for_type(x509.DNSName)]  # type: ignore[attr-defined]
    except x509.ExtensionNotFound:
        pass

    check_names = sans if sans else ([subject_cn] if subject_cn else [])
    hostname_match = _matches_san_or_cn(domain, check_names)
    status = classify_expiry(days_rem, warn_days=warn_days, critical_days=critical_days)

    return CertificateReport(
        domain=domain,
        port=port,
        status=status,
        subject_cn=subject_cn,
        issuer_cn=issuer_cn,
        san_domains=sans,
        hostname_match=hostname_match,
        self_signed=(cert.subject == cert.issuer),
        key_algorithm=_describe_public_key(cert),
        tls_version=tls_version,
        serial_hex=format(cert.serial_number, "x"),
        not_before=not_before,
        not_after=not_after,
        days_remaining=days_rem,
        checked_at=current,
    )


def inspect_pem_bytes(
    pem_bytes: bytes,
    domain: str = "localhost",
    warn_days: int = 30,
    critical_days: int = 7,
    now: datetime | None = None,
) -> CertificateReport:
    """Parse PEM-encoded certificate bytes into a CertificateReport."""
    cert = x509.load_pem_x509_certificate(pem_bytes)
    der = cert.public_bytes(serialization.Encoding.DER)
    return inspect_x509_der(
        der,
        domain=domain,
        warn_days=warn_days,
        critical_days=critical_days,
        now=now,
    )


def fetch_live_certificate(
    domain: str,
    port: int = 443,
    timeout: float = 5.0,
    warn_days: int = 30,
    critical_days: int = 7,
) -> CertificateReport:
    """Connect to `domain:port` over TLS, inspect the peer leaf certificate, and grade expiry."""
    ctx = ssl.create_default_context()
    # Allow inspecting expired/untrusted certs cleanly without aborting handshake before retrieval
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with (
            socket.create_connection((domain, port), timeout=timeout) as sock,
            ctx.wrap_socket(sock, server_hostname=domain) as tls_sock,
        ):
            der = tls_sock.getpeercert(binary_form=True)
            if not der:
                raise ValueError("Peer presented empty TLS certificate")
            ver = tls_sock.version() or "TLS"
            return inspect_x509_der(
                der,
                domain=domain,
                port=port,
                tls_version=ver,
                warn_days=warn_days,
                critical_days=critical_days,
            )
    except Exception as exc:
        return CertificateReport(
            domain=domain,
            port=port,
            status="error",
            error_message=str(exc),
        )


def generate_sample_cert_pem(
    domain: str,
    valid_days: int,
    sans: list[str] | None = None,
) -> bytes:
    """Generate a self-signed ECDSA X.509 PEM certificate (e.g. for tests/demos)."""
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(UTC)
    if valid_days >= 0:
        not_before = now - timedelta(days=5)
        not_after = now + timedelta(days=valid_days)
    else:
        not_before = now + timedelta(days=valid_days - 30)
        not_after = now + timedelta(days=valid_days)

    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, domain)])
    dns_sans = [x509.DNSName(d) for d in (sans or [domain])]
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.SubjectAlternativeName(dns_sans), critical=False)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM)
