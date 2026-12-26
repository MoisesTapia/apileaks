# Changelog

All notable changes to APILeaks are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/), and the project adheres to
[Semantic Versioning](https://semver.org/).

## [1.1.0] — 2026-12-26

### Added
- **JWT `x5u` / `x5c` header-injection attacks** as first-class vectors:
  `jwt test-x5u` and `jwt test-x5c`. The engine generates a fresh attacker RSA
  key (and, for x5c, a self-signed certificate), RS256-signs the token, and
  sets `x5u` to attacker URLs / embeds the cert in `x5c`. New finding
  categories `JWT_X5U_INJECTION` / `JWT_X5C_INJECTION` (HIGH, API2); both are
  also exercised by `jwt attack-test`.
- **JWE (encrypted JWT) support**: `jwt decode` now detects 5-segment JWE
  tokens and prints the protected header plus a read-only security assessment
  of the `alg`/`enc` algorithms (no decryption, no network). New
  `is_jwe` / `decode_jwe` helpers.
- **`jwt tamper`**: edit arbitrary claims/headers (`--set`, `--set-header`,
  `--delete`) and re-sign with `none` / `hs256` (`--secret`) / `rs256`
  (`--key`), with optional live replay (`--url`) comparing the tampered token
  to the original baseline.

**Full changelog**: https://github.com/MoisesTapia/apileaks/compare/v1.0.1...v1.1.0

## [1.0.1] — 2026-12-16

### Added
- **Reflected XSS testing plugin** for the `request` command:
  `apileaks req ... --plugin xss --parameters <name>`. Mirrors the existing
  `sqlinjection` plugin — injects 10 built-in XSS payloads into the target
  parameter(s) and flags responses where the active markup is reflected
  **unescaped** (verbatim). HTML-encoded echoes (`&lt;…&gt;`) are reported as
  `encoded`, not as hits. Supports `--payload-file` for custom payloads.
- Documentation: new **Security testing plugins (SQLi & XSS)** section in the
  `request` command guide, including options reference and example output.

### Changed
- Report and SARIF output now report tool version **1.0.1**.
- Version bumped across `pyproject.toml`, `core.__version__`, CLI banner,
  SARIF formatter, and report generator.

### Notes
- The SQL injection plugin (`--plugin sqlinjection`) was already present; this
  release documents it alongside the new XSS plugin.

**Full changelog**: https://github.com/MoisesTapia/apileaks/compare/v1.0.0...v1.0.1

## [1.0.0] — 2026

First production-stable release: full **MCP server** exposing every scan
capability as AI-invocable tools, AI triage/dedup, offensive MCP auditing,
dedicated MCP Docker image, and the GitHub Pages documentation site. Complete
OWASP API Security Top 10 2023 coverage, JWT attack suite, discovery/fuzzing,
and cloud-gateway audits.
