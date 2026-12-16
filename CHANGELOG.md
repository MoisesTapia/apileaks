# Changelog

All notable changes to APILeak are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/), and the project adheres to
[Semantic Versioning](https://semver.org/).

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
