# Changelog

## 0.1.0 - 2026-12-08

- Initial release of `tls-cert-expiry-monitor`.
- Added live TLS socket handshake certificate fetcher and X.509 PEM/DER parser via `cryptography`.
- Added SAN/wildcard hostname validation, public-key algorithm inspection, and expiry countdown grading (`healthy`/`warning`/`critical`/`expired`).
- Added SQLite domain watchlist, alert deduplication, webhook alerts, Rich CLI, and FastAPI web dashboard.
