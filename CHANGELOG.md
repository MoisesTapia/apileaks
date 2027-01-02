# Changelog

All notable changes to APILeaks are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/), and the project adheres to
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- **Generate Nuclei templates from findings (`apileaks export-nuclei`).** Turns a
  saved apileaks JSON report into reusable Nuclei v3 templates — one per finding —
  so confirmed issues can be regression-tested with Nuclei and shared. OAST-confirmed
  findings map to Nuclei's native out-of-band support (`{{interactsh-url}}` injected
  at the exact point + `interactsh_protocol` matcher); in-band SSRF maps to
  internal-target signature matchers; other findings get a status-code matcher with
  the evidence in the description. Supports `--min-severity` and `--category` filters.
- **OAST confirmation over replayed Burp/HAR requests.** When `--oast` is combined
  with `--from-burp` / `--from-har`, the SSRF module now injects a unique
  collaborator subdomain into each URL-like body field of the *replayed* request
  while preserving the capture's original auth/session headers, so blind SSRF is
  confirmed out-of-band in the real, authenticated engagement context (previously
  OAST only ran on discovered endpoints, not imported requests). Confirmed hits
  are `SSRF_BLIND_CONFIRMED` tagged as a replay source.

### Changed
- OAST findings now cite the collaborator's own record — the interaction
  timestamp and the captured raw request — in the evidence, and note when a hit
  came from a replayed Burp/HAR request, making the finding directly citable in a
  report.

## [2.4.0] — 2026-12-31

### Added
- **OAST out-of-band XXE (`--oast-xxe`).** Extends the `owasp ssrf --oast`
  engine to inject XML external-entity payloads (external general entity and
  external-DTD parameter entity) carrying a unique collaborator subdomain.
  A confirmed out-of-band interaction is reported as `XXE_OOB_CONFIRMED`
  (Critical). Skipped in safe mode.
- **OAST out-of-band OS command injection (`--oast-cmdi`).** Injects shell
  payloads (`;curl http://<oast>`, `$(...)`, backticks, `nslookup`) into query
  params, the User-Agent header, and JSON body fields; a confirmed callback is
  reported as `CMDI_OOB_CONFIRMED` (Critical).
- **OAST out-of-band SSTI / RCE (`--oast-ssti`).** Injects server-side
  template-injection payloads for the common engines (Jinja2, ERB, Freemarker,
  Smarty, Twig) that, on evaluation, execute a command calling out to a unique
  collaborator subdomain; a confirmed callback is reported as
  `SSTI_OOB_CONFIRMED` (Critical).
- Both vectors reuse the Interactsh client and per-payload marker correlation
  from the blind-SSRF slice, so a confirmed hit names the exact injection point.
  Verified end-to-end against the public oast.pro collaborator and new
  vulnerable endpoints in the BankVault lab (`/internal/xml-parse` via lxml,
  `/tools/ping` and `/tools/trace` blind command injection,
  `/notifications/preview` unsandboxed Jinja2 SSTI).

## [2.3.0] — 2026-12-31

### Added
- **OAST (out-of-band) blind-SSRF confirmation.** A new `utils/oast` Interactsh
  client registers a collaborator session, mints a unique subdomain per SSRF
  injection point, and polls for real DNS/HTTP callbacks — correlating each
  interaction back to the exact parameter that carried the payload. Confirmed
  hits are reported as `SSRF_BLIND_CONFIRMED` (Critical), distinct from the
  existing heuristic `SSRF_BLIND`. Enable with `apileaks owasp ssrf --oast`
  (default public collaborator `oast.pro`); use `--oast-server HOST` for a
  self-hosted Interactsh server and `--oast-token TOKEN` for an authenticated
  one. Registration failure is non-fatal — the scan falls back to the inline
  heuristic. The crypto is full Interactsh (RSA-2048/OAEP-SHA256 key exchange,
  AES-256-CTR interaction payloads). Verified end-to-end against the public
  oast.pro collaborator and the bundled vulnerable lab's blind-SSRF endpoints.
- **Installable wheel with bundled data (packaging fix).** Wordlists, report
  templates, and config examples are now shipped inside the wheel via
  `MANIFEST.in` and per-package `package-data`, so `pip install apileaks`
  resolves them from the installed location. A new resolver
  (`utils/resources.py`) prefers a project-local `wordlists/`, `templates/`, or
  `config/` directory and falls back to the packaged copy. Prerequisite for the
  planned PyPI/Homebrew distribution.

### Security
- **A02 — Hardened the MCP destructive-action confirmation gate.**
  `ConfirmationToken` now carries a random single-use `nonce` and an optional
  `caller_identity` binding. The gate rejects a token replayed under a different
  nonce-less key (`CONFIRMATION_ALREADY_USED`), a bound token redeemed by a
  different caller (`CONFIRMATION_IDENTITY_MISMATCH`), on top of the existing
  TTL expiry (`CONFIRMATION_EXPIRED`). `tool_registry` threads the caller
  identity into the gate.
- **A01 — Added a regression test** proving attacker-controlled finding fields
  reflected into the HTML report are HTML-escaped (Jinja autoescape), never
  emitted as live markup.
- **Bumped the pinned `mcp` dependency 1.28.1 → 1.30.0** to clear five
  disclosed CVEs (CVE-2026-59951 / -115563 / -116684 / -116685 / -116686) and
  regenerated the hash-pinned `requirements-mcp.txt` so `pip-audit` passes
  clean.

### Changed
- CI (`code-quality.yml`) now runs on `push`/`pull_request` to `main` (in
  addition to the weekly cron), the mypy job covers `mcp_server`, and the type
  check installs the `mcp`/`ai`/`aws` extras for accurate resolution.
- `SECURITY.md` supported-versions table updated to the 2.x line.

## [2.2.0] — 2026-09-30

### Added
- **Export a request to sqlmap.** `apileaks req --export-sqlmap FILE` writes the
  request as a raw `sqlmap -r` request file (correct CRLF, Host/Content-Type/
  Content-Length) and prints the ready command
  (`sqlmap -r FILE --batch --level=2 --risk=2`).
- **Import a request from Burp Suite / HAR.** `apileaks req --from-burp FILE` and
  `--from-har FILE` replay a captured request (Burp Proxy XML export, or a HAR from
  Burp Logger / Caido / Hetty / Chrome DevTools). `METHOD`/`URL` become optional and
  are taken from the imported request; `--request-index N` and `--scheme http|https`
  tune the import; explicit `-H`/`--jwt` override imported headers. Composes with
  `--export-sqlmap` (Burp → sqlmap in one command).
- **AI analysis of a request/response with live streaming.** `apileaks req
  --ai-analyze` sends the request and response (credential headers redacted) to an LLM
  for a security analysis and streams the model's thinking and answer to the console
  in real time. Reasoning models that emit `<think>…</think>` have their thinking
  surfaced (dimmed) separately from the answer.
- **Two new LLM providers:** **Google Gemini** (`[gemini]` extra, `GEMINI_API_KEY`) and
  **Ollama** (local/offline, no SDK and no API key — uses the built-in HTTP client).
  Token streaming was also added to the OpenAI and Anthropic providers.
- **Professional PDF report.** `apileaks scan --pdf` produces a print-ready PDF (cover
  with risk banner, executive summary, findings overview table, and detailed per-finding
  sections). Requires the `[pdf]` extra (reportlab).

### Changed
- New optional dependency groups: `[pdf]` (reportlab) and `[gemini]` (google-genai).
  The `report` format map now supports binary outputs (PDF) alongside the text formats.

All existing CLI contracts are unchanged. Gate: ruff + mypy clean, full test suite
passing (5700+ tests), ~96% coverage.

## [2.1.1] — 2026-09-30

### Added
- **Per-file SPDX + copyright headers across all first-party source files
  (135 files).** Every module now carries `SPDX-License-Identifier: Apache-2.0`,
  a `Copyright 2024-2026 Moises Tapia` line, and a short Apache-2.0 notice. This
  makes authorship and licensing explicit and machine-readable for license
  scanners (GitHub, FOSSA, REUSE) so the terms travel with each file.
- **Runtime license metadata** on the `core` package: `__license__`
  (`"Apache-2.0"`) and `__copyright__`, alongside the existing `__version__`
  and `__author__`.

### Changed
- **Modernized packaging license metadata to PEP 639.** `pyproject.toml` now
  declares the SPDX expression `license = "Apache-2.0"` and
  `license-files = ["LICENSE", "NOTICE"]`, so both the license and the NOTICE
  file are bundled into sdists/wheels and the distribution advertises
  `License-Expression: Apache-2.0`. The legacy `License :: OSI Approved`
  classifier was removed (superseded by the SPDX expression) and the build
  backend minimum was raised to `setuptools>=77`. Added a `Changelog` project
  URL.

This is a metadata/housekeeping release — no functional or CLI changes. Gate
is green (ruff + mypy clean, full test suite passing).

## [2.1.0] — 2026-09-30

### Changed
- **Relicensed from MIT to Apache License 2.0.** Starting with this release,
  APILeaks is distributed under the Apache License, Version 2.0. The move adds
  an explicit patent grant and trademark terms, which better supports adoption
  by organizations. The `LICENSE` file now contains the full Apache-2.0 text
  and a `NOTICE` file was added with attribution requirements. Project metadata
  (`pyproject.toml` classifier), documentation, and the README/site badges were
  updated accordingly.
  - Releases up to and including **v2.0.2 remain under the MIT License** and
    are not retroactively relicensed; those tags and their terms are unchanged.
    The Apache-2.0 terms apply to v2.1.0 and all later releases.



### Fixed
- **Parameter-fuzzing request explosion on catch-all / static endpoints.** The
  parameter fuzzer boundary-tested every wordlist entry on every discovered
  endpoint unconditionally, even when the endpoint did not react to the
  parameter. Against a target with catch-all endpoints that return an identical
  `200` to any query parameter (e.g. a Swagger `/docs` page, `/metrics`,
  `/status`, `/version`), the full boundary value matrix — including the
  repeated-key HPP array value — ran for every wordlist parameter, producing an
  unbounded request explosion with zero findings, so `scan` / `owasp <module>`
  never converged. Boundary testing now runs only on parameters the endpoint
  demonstrably reacts to (the sentinel triggered a response difference), and the
  pathological HPP array value is capped (`['a']*1000` → `['a']*20`). Validated
  live against the BankVault lab: the full `scan` now completes in ~1 minute
  (~3,700 requests) instead of never finishing. Verified via 2 new regression
  tests.

## [2.0.1] — 2026-12-30

A bug-fix and hardening patch on top of 2.0.0. The CLI contract is unchanged.
5630 tests passing, ~96.9% source coverage, ruff + mypy clean.

### Security
- MCP HTTP Bearer-token check now uses `secrets.compare_digest` (constant-time),
  removing a timing side-channel.
- CORS: new `CORS_REFLECTED_ORIGIN_WITH_CREDENTIALS` (CRITICAL) finding for the
  genuinely exploitable reflected-origin + `Access-Control-Allow-Credentials:
  true` case (previously only a HIGH "suspicious origins" finding that ignored
  the credentials flag).
- Safe Mode: `parameter_pollution` and `spec_driven_testing` were omitted from
  the engine's safe-mode propagation, so they issued state-changing
  (POST/PUT/PATCH/DELETE) probes despite `--safe-mode`. Both now honor it.

### Fixed
- MCP server tool responses dropped the `findings` array and returned only
  `finding_count`; the findings are now included (a required output-schema field).
- AI triage no longer silently drops findings the LLM omits from its ordering
  (completeness guarantee + de-duplication of repeated IDs).
- JWT: `jwt encode --public-key` key-confusion token is no longer overwritten by
  a plain HS256 token; `jwt tamper --set '"sub"=victim'` now sets the real `sub`
  claim instead of a quoted junk key; `_signing_key` honours a legitimately
  recovered empty secret; `jwt decode` renders `exp/iat/nbf` in real UTC.
- Property-level auth: `READONLY_PROPERTY_MODIFICATION` now requires the change
  to persist (confirmed by a GET re-read), eliminating an echo-only false
  positive.
- Scan exit codes: execution errors exit `3` (distinct from findings codes
  `1`/`2`); the multi-target summary counts hosts that found vulnerabilities as
  completed rather than errors, and a clean host (exit 0) is no longer mislabeled.
- HTTP client: `retry_on_timeout=False` now actually stops retrying and counts
  metrics once.
- `semantic_dedup` de-duplicates member IDs within a group; the JWT
  attack-response analyzer escalates severity to the max instead of downgrading
  a CRITICAL to HIGH.
- Flag parsing: `--success-status`, `--ssrf-scan-ports` and `--ssrf-match-status`
  no longer crash on non-numeric input (clear `BadParameter` / lenient skip).
- Cloud audit warns when a requested GCP/Azure provider lacks the IDs needed to
  build any auditor (previously a silent no-op that reported success).
- Core statistics `successful_requests`/`failed_requests` are now populated
  (were always 0); monitoring no longer fires a spurious consecutive-rate-limit
  alert every interval, and hourly log cleanup now actually runs.
- Modules fail safe with clear messages (mcp-audit network errors, aws/registry
  JSON parsing) instead of raw tracebacks or silent `None`.

### Added
- Global `--debug` / `-v`/`-vv` / `-q` flags with pretty, level-coloured logging
  to stderr (honours `NO_COLOR`).
- Sectioned `--help` for option-heavy commands (`dir`, `par`, `brute`, `scan`,
  `owasp <module>`).
- `--enable-security-headers` to run security-headers analysis independently of
  `--enable-cors-analysis`.

### Changed
- De-duplicated terminal styling into `cli/console.py`, the status/response-code
  parsers, and the JWT payload-override logic.

### Known issues (deferred)
- Advanced-discovery phase runs CORS/security-headers/subdomain analysis twice;
  findings are de-duplicated so output is correct — a performance/log-noise item.
- MCP per-client identity/attribution and confirmation-token param-binding need
  MCP SDK request-context plumbing (currently fail-closed).

## [2.0.0] — 2026-12-29

A security-hardening and architecture release. The CLI contract is unchanged —
every existing command works identically — but the importable Python API has
breaking changes (see **Breaking**), hence the major bump.

### Added
- **`apileaks version`** command and a passive startup notice that check GitHub
  for a newer release and tell you when one is available. Best-effort: cached
  for 24h, 2.5s timeout, silent on failure, and fully disabled by
  `APILEAKS_NO_UPDATE_CHECK`. Shown only on an interactive terminal.

### Security
- **Stored XSS in the HTML report fixed at the root**: the report is now
  rendered from an autoescaped Jinja2 template, so every target-influenced
  value (endpoints, evidence, payloads, target URL) is escaped automatically.
- MCP hardening: single-use/expiring destructive-confirmation tokens, bounded
  rate-limiter memory, and status-code-based (not substring) cloud error
  classification.
- Secret scanner: overlapping matches for one leaked token are de-duplicated,
  and short secrets are no longer mostly revealed by `redact()`.

### Changed
- Large internal refactor (debt paydown): `core/config.py` split into domain
  modules, findings model moved to `core/findings.py`, config construction
  moved to `core/config_builders.py`, OWASP module registration is now
  table-driven, broad `except Exception` handlers narrowed/annotated, the HTTP
  report moved to Jinja2, and shared cloud/finding/AI-provider helpers extracted.
  All import sites keep working via re-export shims.
- Version and default User-Agent now derive from a single source
  (`core.__version__`) so they never drift.
- Docker: the base image now ships `cli/` (it was missing, which crashed every
  command with `ModuleNotFoundError: cli`); image labels and `docker-compose.yml`
  cleaned up.

### Fixed
- Config loading surfaces real validation errors instead of an opaque wrapper;
  module init failures no longer produce a "successful" partial scan.
- `import_sources`: duplicate request headers are combined per RFC 7230 instead
  of overwritten, and URL-like fields are detected in nested JSON bodies.

### Breaking
- Orchestrator classes renamed (programmatic API only; CLI unaffected):
  `CloudAuditOrchestrator` → `CloudAuditRunner` (in `core.cloud_audit`) and
  `CloudGatewayAuditCoordinator` (in `modules.cloud.orchestrator`); the two
  classes previously shared a name. `EnhancedOrchestrator` → `ScanOrchestrator`.

**Full changelog**: https://github.com/MoisesTapia/apileaks/compare/v1.1.0...v2.0.0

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
