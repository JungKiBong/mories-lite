# Security Policy

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues.
Use GitHub's private Security Advisory tab (`Security → Advisories → Report a vulnerability`) or open a private contact with the repository maintainer.

## Security Model Summary

- **DEK Crypto-Shredding vs. At-Rest Confidentiality**:
  - `crypto_enabled=True` encrypts per-item/topic/session/handoff payloads with `AES-256-GCM`, disables plaintext RAM caches and SQLite FTS5 indexing, and scrubs DEKs + `PRAGMA secure_delete=ON` + `PRAGMA wal_checkpoint(TRUNCATE)` on `shred_item()` / `forget_subject(..., confirmed=True)`.
  - Supply a 32-byte external KEK via `MORIES_LITE_KEK_B64` (or `kek_bytes=`) to AES-256-GCM wrap DEKs in `lite_deks` against active `.db` file exfiltration.
- **0-Token Pull Hooks**: Zero-PII/zero-plaintext payload enforcement (`<= 4096B`, recursive forbidden-key check), HMAC-SHA256 verification in both `sqlite` and `http` modes, HTTPS enforcement on non-loopback endpoints, and HTTP redirect blocking.
- **Filesystem Safety**: Explicit symlink and `..` path traversal checks across DB files, calibration files, export bundles, and Markdown Wiki View outputs.
