<div align="center">
  <img src="images/apileaks_logo.png" alt="APILeaks Logo" width="420"/>

  <h1>APILeaks v2.4.0</h1>

  <p><strong>Enterprise API security testing — full OWASP API Security Top 10 (2023) coverage,
  a JWT attack suite, cloud gateway auditing, and an MCP server that lets AI agents run scans
  via natural language.</strong></p>

  <p>
    <a href="https://www.apache.org/licenses/LICENSE-2.0"><img src="https://img.shields.io/badge/License-Apache%202.0-blue.svg" alt="License: Apache 2.0"></a>
    <a href="https://www.python.org/downloads/"><img src="https://img.shields.io/badge/python-3.11+-blue.svg" alt="Python 3.11+"></a>
    <a href="https://owasp.org/API-Security/"><img src="https://img.shields.io/badge/OWASP-API%20Top%2010%202023-red.svg" alt="OWASP API Top 10"></a>
    <a href="https://moisestapia.github.io/apileaks/"><img src="https://img.shields.io/badge/docs-GitHub%20Pages-blue.svg" alt="Docs"></a>
    <a href="https://github.com/MoisesTapia/apileaks/releases/latest"><img src="https://img.shields.io/github/v/release/MoisesTapia/apileaks" alt="Release"></a>
  </p>

  <p><strong><a href="https://moisestapia.github.io/apileaks/">📖 Full documentation</a></strong></p>
</div>

---

## Quick Start

APILeaks is not on PyPI yet — install from source (the editable install provides the
`apileaks` command; run it from the cloned repo):

```bash
git clone https://github.com/MoisesTapia/apileaks.git && cd apileaks
pip install -e '.[mcp,ai]'

apileaks scan --target https://api.example.com   # orchestrated OWASP scan
apileaks --help                                  # all commands
```

## Commands

| Command | Description |
|---------|-------------|
| `apileaks scan` | Orchestrated scan — discovery + all (or selected) OWASP modules |
| `apileaks owasp <module>` | Run a single OWASP module in isolation |
| `apileaks dir` / `par` / `brute` | Endpoint fuzzing / parameter discovery / API-spec brute-force |
| `apileaks jwt <subcommand>` | JWT attack & utility toolkit (17 subcommands) |
| `apileaks req` | Single HTTP request — coloured dump, proxy, secret scan, **Burp/HAR import, sqlmap export, AI analysis** |
| `apileaks cloud-audit` | Cloud API gateway audit (AWS / GCP / Azure) |
| `apileaks mcp-server` / `mcp-audit` | Run the MCP server / audit a third-party MCP server |
| `apileaks replay` / `wordlist` / `version` | Replay a scan / manage wordlists / check for updates |

Full command reference: [CLI Reference](https://moisestapia.github.io/apileaks/cli-reference/) ·
[Usage Examples](https://moisestapia.github.io/apileaks/usage-examples/)

## Features

- **OWASP API Top 10 (2023)** — 12 modules (API1–API10 + HTTP Parameter Pollution + OpenAPI
  contract audit). See the [OWASP Modules Guide](https://moisestapia.github.io/apileaks/owasp-modules-guide/).
- **JWT attack suite** — none-alg, weak-secret brute-force, RS256→HS256 confusion, JWK/`kid`/`x5u`/`x5c`
  injection, expired-token replay, claim tampering. See [JWT Attacks](https://moisestapia.github.io/apileaks/jwt-attacks/).
- **MCP server** — exposes every scan as an MCP tool for Claude, Kiro, or any MCP client, with all 10
  OWASP MCP Top 10 controls. See the [MCP Server Guide](https://moisestapia.github.io/apileaks/mcp-server/).
- **AI-assisted triage/dedup** (`apileaks[ai]`) — `--ai-triage` / `--ai-dedup` via Anthropic, OpenAI, or
  Bedrock; degrades gracefully when unavailable. See [AI Providers](https://moisestapia.github.io/apileaks/mcp-ai-providers/).
- **OAST out-of-band detection** (v2.3.0–v2.4.0) — `owasp ssrf --oast` registers an Interactsh collaborator,
  injects a unique subdomain per injection point, and confirms vulnerabilities from real DNS/HTTP callbacks:
  blind SSRF (`--oast`), XXE (`--oast-xxe`), OS command injection (`--oast-cmdi`) and SSTI/RCE (`--oast-ssti`).
  Public `oast.pro` by default; self-hosted via `--oast-server`. See the [SSRF guide](https://moisestapia.github.io/apileaks/owasp/ssrf-testing/).
- **Request import/export & AI analysis** (v2.2.0) — `req --from-burp` / `--from-har` replay captured
  requests, `req --export-sqlmap` hands a request off to sqlmap, and `req --ai-analyze` streams a live LLM
  security analysis (Anthropic, OpenAI, Bedrock, **Gemini**, and local **Ollama**).
- **Cloud gateway audit** — AWS API Gateway, GCP API Gateway, Azure API Management (read-only).
- **Reporting** — JSON / HTML / TXT / SARIF and a **professional PDF** report (`scan --pdf`, `apileaks[pdf]`).
- **CI/CD-ready** — `--ci-mode --fail-on high --sarif` for code-scanning gates.

## MCP server (AI agents) in 30 seconds

Add APILeaks to Claude Desktop or Kiro (`claude_desktop_config.json` / `.kiro/settings/mcp.json`):

```json
{ "mcpServers": { "apileaks": { "command": "apileaks", "args": ["mcp-server", "--transport", "stdio"] } } }
```

Then ask the agent to run scans in natural language. Destructive tools require an explicit
`ConfirmationToken`, and every invocation is logged to an append-only audit trail. HTTP transport and
Docker deployment are covered in the [MCP Server](https://moisestapia.github.io/apileaks/mcp-server/) and
[Docker](https://moisestapia.github.io/apileaks/mcp-docker/) guides.

## Docker

```bash
docker build -f docker/Dockerfile -t apileaks:latest .
docker run --rm apileaks:latest scan --target https://api.example.com

# MCP stack via compose
APILEAKS_MCP_AUTH_TOKEN=change-me docker compose -f docker/docker-compose.yml --profile mcp up -d
```

See the [Docker Usage Guide](https://moisestapia.github.io/apileaks/docker-usage/) for TLS, reverse
proxy, and CI/CD details.

## Installation extras

| Extra | Use for |
|-------|---------|
| `apileaks[mcp]` | `mcp-server`, `mcp-audit` |
| `apileaks[ai]` (`+aws` for Bedrock) | `--ai-triage`, `--ai-dedup`, `req --ai-analyze` (Anthropic/OpenAI) |
| `apileaks[gemini]` | `req --ai-analyze --ai-provider gemini` (Ollama needs no extra) |
| `apileaks[pdf]` | `scan --pdf` professional PDF report |
| `apileaks[gcp]` / `apileaks[azure]` | GCP / Azure cloud audit |
| `apileaks[dev]` | development (pytest, hypothesis, ruff, mypy) |

```bash
pip install -e .                       # minimal (scanner only)
pip install -e '.[mcp,ai,aws,gcp,azure]'   # everything
```

Full install guide: [Installation](https://moisestapia.github.io/apileaks/installation/).

## Security & contributing

Security model and OWASP MCP controls: [MCP Security](https://moisestapia.github.io/apileaks/mcp_server_security/)
and [SECURITY.md](SECURITY.md). Development setup, coding standards, and PR workflow:
[CONTRIBUTING.md](CONTRIBUTING.md). Changes are tracked in [CHANGELOG.md](CHANGELOG.md).

## License

[Apache License 2.0](LICENSE) — free to use, modify, and distribute, with an
express patent grant. See [NOTICE](NOTICE) for attribution requirements.

> Releases up to and including v2.0.2 were published under the MIT License and
> remain available under those terms. From v2.1.0 onward, APILeaks is licensed
> under Apache-2.0.

---

<div align="center">
  <strong><a href="https://moisestapia.github.io/apileaks/">Docs</a></strong> ·
  <strong><a href="https://github.com/MoisesTapia/apileaks/releases">Releases</a></strong> ·
  <strong><a href="https://github.com/MoisesTapia/apileaks/issues">Issues</a></strong>
  <br>Built for API security professionals.
</div>
