"""Typer + Rich CLI for tracking domain watchlists and auditing X.509 certificates."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer
import uvicorn
from rich.console import Console
from rich.table import Table

from tls_cert_expiry_monitor.config import MonitorConfig
from tls_cert_expiry_monitor.services.inspector import (
    generate_sample_cert_pem,
    inspect_pem_bytes,
)
from tls_cert_expiry_monitor.services.monitor import TlsExpiryMonitor
from tls_cert_expiry_monitor.web import create_web_app

app = typer.Typer(
    name="tls-monitor",
    help="Track domain TLS certificates and receive expiry warnings before outages.",
    no_args_is_help=True,
)
console = Console()


def _make_monitor(db_path: Path | None) -> TlsExpiryMonitor:
    cfg = MonitorConfig.from_env()
    if db_path is not None:
        cfg = cfg.model_copy(update={"db_path": db_path})
    return TlsExpiryMonitor(config=cfg)


@app.command()
def add(
    domain: Annotated[str, typer.Argument(help="Domain name to monitor")],
    port: Annotated[int, typer.Option()] = 443,
    db_path: Annotated[Path | None, typer.Option()] = None,
) -> None:
    """Add a domain to the TLS expiry watchlist."""
    mon = _make_monitor(db_path)
    mon.storage.add_domain(domain, port=port)
    console.print(f"[green]Added[/green] {domain}:{port} to watchlist.")


@app.command()
def check(
    domain: Annotated[str | None, typer.Option("--domain")] = None,
    port: Annotated[int, typer.Option()] = 443,
    db_path: Annotated[Path | None, typer.Option()] = None,
) -> None:
    """Check one domain or the full watchlist for upcoming TLS expiration."""
    mon = _make_monitor(db_path)
    if domain:
        rep, _ = mon.check_endpoint(domain, port=port)
        reports = [rep]
    else:
        reports, _ = mon.check_all()

    table = Table(title="TLS Certificate Status")
    table.add_column("Endpoint", style="cyan")
    table.add_column("Status")
    table.add_column("Days Left", justify="right")
    table.add_column("Issuer")
    table.add_column("Key")
    for r in reports:
        days = str(r.days_remaining) if r.days_remaining is not None else "-"
        table.add_row(
            f"{r.domain}:{r.port}",
            r.status.upper(),
            days,
            r.issuer_cn or (r.error_message or ""),
            r.key_algorithm,
        )
    console.print(table)


@app.command("inspect-cert")
def inspect_cert(
    pem_file: Annotated[Path, typer.Argument(help="Path to local X.509 PEM certificate")],
    domain: Annotated[str, typer.Option()] = "localhost",
) -> None:
    """Inspect a local PEM certificate file offline."""
    rep = inspect_pem_bytes(pem_file.read_bytes(), domain=domain)
    console.print(
        f"[cyan]{rep.subject_cn}[/cyan] -> status=[bold]{rep.status.upper()}[/bold], "
        f"days_remaining={rep.days_remaining}, key={rep.key_algorithm}, "
        f"hostname_match={rep.hostname_match}"
    )


@app.command()
def demo() -> None:
    """Inspect synthetic healthy, expiring-soon, and expired X.509 certificates offline."""
    samples = [
        ("api.good.example", generate_sample_cert_pem("api.good.example", valid_days=90)),
        ("app.soon.example", generate_sample_cert_pem("app.soon.example", valid_days=5)),
        ("old.expired.example", generate_sample_cert_pem("old.expired.example", valid_days=-3)),
    ]
    for dom, pem in samples:
        rep = inspect_pem_bytes(pem, domain=dom)
        console.print(
            f"{dom}: status={rep.status.upper()} | days={rep.days_remaining} | "
            f"key={rep.key_algorithm}"
        )


@app.command()
def serve(
    host: Annotated[str, typer.Option()] = "127.0.0.1",
    port: Annotated[int, typer.Option()] = 8000,
) -> None:
    """Run the FastAPI TLS expiry monitor dashboard."""
    uvicorn.run(create_web_app(), host=host, port=port)
