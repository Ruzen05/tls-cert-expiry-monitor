"""Module entrypoint for `python -m tls_cert_expiry_monitor`."""

from __future__ import annotations

from tls_cert_expiry_monitor.cli import app

if __name__ == "__main__":
    app()
