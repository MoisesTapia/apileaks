---
title: APILeaks — Enterprise API Security Testing
---

# APILeaks v2.4.0

<div align="center">
  <img src="assets/logo.png" alt="APILeaks Logo" width="400" style="margin: 20px auto; display: block;"/>
</div>

**Enterprise-grade API security testing tool with full OWASP API Security Top 10 2023 coverage, JWT attack testing, and a built-in MCP server that lets AI agents like Claude or Kiro run security scans via natural language.**

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://www.apache.org/licenses/LICENSE-2.0)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![OWASP API Security](https://img.shields.io/badge/OWASP-API%20Security%20Top%2010-red.svg)](https://owasp.org/API-Security/)
[![MCP](https://img.shields.io/badge/MCP-compatible-green.svg)](docs/mcp-server.md)

---

## What is APILeaks?

APILeaks is a CLI and MCP-based tool for automated penetration testing of REST APIs. It combines:

- **12 OWASP testing modules** covering the full API Security Top 10 2023 + HPP + spec-driven testing
- **JWT attack suite** — 8 attack types including none algorithm, weak secret brute-force, algorithm confusion, and key injection
- **Endpoint and parameter discovery** — directory fuzzing, parameter fuzzing, OpenAPI-aware scanning
- **Single-request testing plugins** — `req --plugin sqlinjection` and `req --plugin xss` probe individual parameters for SQL injection and reflected XSS
- **Cloud gateway audits** — AWS API Gateway, Google Cloud API Gateway, Azure APIM
- **MCP server** — exposes all of the above as tools for AI agents (Claude Desktop, Kiro, custom agents)
- **AI triage and deduplication** — optional LLM-assisted finding prioritisation (Anthropic, OpenAI, Bedrock)

---

## 5-Minute Quick Start

!!! note "Not on PyPI yet"
    APILeaks is not published to PyPI. Install from source (below) — the editable
    install provides the `apileaks` command; run it from the cloned repo.

=== "From source"

    ```bash
    git clone https://github.com/MoisesTapia/apileaks.git
    cd apileaks
    pip install -e '.[mcp,ai]'
    apileaks scan --target https://api.example.com
    ```

=== "Docker"

    ```bash
    # Build the MCP image
    docker build -f docker/Dockerfile.mcp -t apileaks-mcp:latest .

    # Run a scan
    docker run --rm apileaks-mcp:latest \
      python apileaks.py scan --target https://api.example.com
    ```

---

## Start the MCP Server

Give your AI agent full access to APILeaks:

=== "stdio (Claude Desktop / Kiro)"

    Add to your Claude Desktop config (`claude_desktop_config.json`):
    ```json
    {
      "mcpServers": {
        "apileaks": {
          "command": "apileaks",
          "args": ["mcp-server", "--transport", "stdio"]
        }
      }
    }
    ```
    Restart Claude Desktop. APILeaks tools appear in the tools panel.

=== "HTTP (persistent server)"

    ```bash
    export APILEAKS_MCP_AUTH_TOKEN=$(python -c "import secrets; print(secrets.token_urlsafe(32))")
    apileaks mcp-server --transport http --port 8080
    ```

=== "Docker Compose"

    ```bash
    echo "APILEAKS_MCP_AUTH_TOKEN=changeme" > .env
    docker compose --profile mcp up -d
    # Server available at http://localhost:8080/sse
    ```

Once connected, you can ask Claude:

> *"Run a full OWASP scan against https://staging.mycompany.com/api using Bearer token eyJ..."*

And Claude will invoke `apileak.scan` with the appropriate parameters, stream progress, and return a structured finding report.

---

## What Can the AI Agent Do?

| Capability | Tool | Notes |
|------------|------|-------|
| Full OWASP scan | `apileak.scan` | All 12 modules + discovery |
| BOLA / IDOR testing | `apileak.owasp.bola_testing` | API1:2023 |
| JWT attacks | `apileak.jwt.attack_test` | 8 attack types |
| SSRF testing | `apileak.owasp.ssrf_testing` | Cloud metadata, blind SSRF |
| Auth testing | `apileak.owasp.auth_testing` | API2:2023 |
| Mass assignment | `apileak.owasp.property_level_auth` | API3:2023 |
| Endpoint discovery | `apileak.discovery.dir` | Wordlist fuzzing |
| Parameter discovery | `apileak.discovery.par` | Hidden parameters |
| Cloud audit | `apileak.cloud_audit` | AWS, GCP, Azure ⚠️ Destructive |
| + 6 more OWASP modules | … | API4–API10 + HPP + Spec |

Destructive tools (those that modify state) require a `ConfirmationToken` — the AI cannot execute them without explicit human confirmation.

---

## Documentation Map

<div class="grid cards" markdown>

-   :material-rocket-launch: **[Getting Started](installation.md)**

    ---
    Install APILeaks, set up your environment, run your first scan.

-   :material-robot: **[MCP Server Guide](mcp-server.md)**

    ---
    Connect Claude Desktop, Kiro, or any MCP client to APILeaks in minutes.

-   :material-docker: **[Docker Deployment](mcp-docker.md)**

    ---
    Run the MCP server in containers with docker compose.

-   :material-shield-check: **[OWASP Modules](owasp-modules-guide.md)**

    ---
    Deep dives into each of the 12 OWASP testing modules.

-   :material-key: **[JWT Attack Testing](jwt-attacks.md)**

    ---
    Comprehensive JWT attack suite — 8 attack types explained.

-   :material-brain: **[AI Providers](mcp-ai-providers.md)**

    ---
    Configure Anthropic, OpenAI, or Amazon Bedrock for AI triage.

-   :material-tools: **[MCP Tools Reference](mcp-tools-reference.md)**

    ---
    Complete JSON Schema and examples for every MCP tool.

-   :material-lock: **[MCP Security](mcp_server_security.md)**

    ---
    OWASP MCP Top 10 controls, self-audit results, security policies.

</div>

---

## Command Overview

| Command | Purpose |
|---------|---------|
| `apileaks scan` | Orchestrated scan — discovery + all (or selected) OWASP modules |
| `apileaks owasp <module>` | Run a single OWASP module in isolation |
| `apileaks dir` | Directory/endpoint fuzzing |
| `apileaks par` | Hidden parameter discovery |
| `apileaks jwt <subcommand>` | JWT attack and utility toolkit |
| `apileaks req` | Single HTTP request — import from Burp/HAR, export to sqlmap, AI analysis |
| `apileaks mcp-server` | Start the MCP server (stdio or HTTP) |
| `apileaks mcp-audit` | Audit a third-party MCP server for security issues |
| `apileaks cloud-audit` | Cloud API gateway security audit |
| `apileaks replay <report>` | Re-issue requests from a prior scan report |

---

## OAST — confirmed out-of-band detection (v2.3.0–v2.4.0)

`owasp ssrf --oast` turns blind *guessing* into *confirmation*. It registers an
[Interactsh](https://github.com/projectdiscovery/interactsh) collaborator, injects a unique
subdomain into every injection point, and polls for real out-of-band DNS/HTTP callbacks —
reporting a Critical finding correlated to the exact parameter that triggered it. Four vectors:

- `--oast` — blind SSRF → `SSRF_BLIND_CONFIRMED`
- `--oast-xxe` — out-of-band XXE → `XXE_OOB_CONFIRMED`
- `--oast-cmdi` — OS command injection → `CMDI_OOB_CONFIRMED`
- `--oast-ssti` — SSTI/RCE (Jinja2, ERB, Freemarker, Smarty, Twig) → `SSTI_OOB_CONFIRMED`

```bash
# Zero-setup: public collaborator (oast.pro), all four vectors
apileaks owasp ssrf --target https://api.example.com \
  --oast --oast-xxe --oast-cmdi --oast-ssti

# Self-hosted Interactsh server (private engagements)
apileaks owasp ssrf --target https://api.example.com \
  --oast --oast-server oast.mycorp.internal --oast-token "$INTERACTSH_TOKEN"
```

See the [SSRF guide](owasp/ssrf-testing.md#automatic-oast-confirmation-oast) for the full flow.

---

## Request import/export & AI analysis (v2.2.0)

`apileaks req` is the native single-request client. It interoperates with the rest
of your toolchain: import a captured request, export it to sqlmap, or have an LLM
analyze the request/response live.

### Import a request from Burp Suite / HAR

Replay a request captured in Burp Suite (Proxy → HTTP history → *Save items*) or any
HAR export (Burp Logger, Caido, Hetty, Chrome DevTools). `METHOD` and `URL` become
optional — they come from the imported request:

```bash
# Replay the request from a Burp Suite XML export
apileaks req --from-burp items.xml

# Pick a specific request from the file and force the scheme
apileaks req --from-har history.har --request-index 2 --scheme http

# Your own -H / --jwt override the imported headers
apileaks req --from-burp items.xml -H "X-Trace: 1" --jwt "$TOKEN"
```

### Export a request to sqlmap

Turn any request into a ready-to-run `sqlmap -r` file and print the command — it even
composes with the Burp import so you can go Burp → sqlmap in one line:

```bash
# Build a sqlmap request file from an inline request
apileaks req POST https://api.example.com/search --json '{"q":"x"}' \
  --export-sqlmap /tmp/req.txt
# [sqlmap] request saved -> /tmp/req.txt
# [sqlmap] run: sqlmap -r /tmp/req.txt --batch --level=2 --risk=2

# Burp -> sqlmap in a single command
apileaks req --from-burp items.xml --scheme http --export-sqlmap /tmp/req.txt
```

### AI analysis with live "thinking" stream

Send the request/response (credential headers auto-redacted) to an LLM for a security
analysis and watch the model think live in the console. Providers: **Anthropic**,
**OpenAI**, **Amazon Bedrock**, **Google Gemini**, and **Ollama** (local, private, no
API key). Credentials come from environment variables, never from config.

```bash
# Local, private model via Ollama (no API key)
apileaks req GET https://api.example.com/users/42 \
  --ai-analyze --ai-provider ollama --ai-model llama3.2

# Google Gemini (needs GEMINI_API_KEY)
export GEMINI_API_KEY=...
apileaks req GET https://api.example.com/users/42 --ai-analyze --ai-provider gemini
```

Install the optional extras as needed: `pip install 'apileaks[ai]'` (Anthropic/OpenAI),
`pip install 'apileaks[gemini]'` (Gemini); Ollama needs no extra.

### Professional PDF report

```bash
apileaks scan --target https://api.example.com --pdf      # needs: pip install 'apileaks[pdf]'
```

---

## Security Philosophy

APILeaks is built with the same security controls it tests for in others:

- **No AI-initiated destructive actions** — AI agents must receive a human confirmation token for any destructive scan
- **Append-only audit log** — every tool invocation is recorded; no handler can erase it
- **Hash-verified supply chain** — MCP SDK pinned with `==`; `requirements-mcp.txt` generated with `pip-compile --generate-hashes`
- **Self-audit (dogfooding)** — `apileaks mcp-audit` runs against the MCP server itself in CI before every release
- **OWASP MCP Top 10** — all 10 controls implemented; see [MCP Security docs](mcp_server_security.md)

---

## Contributing

See [CONTRIBUTING.md](https://github.com/MoisesTapia/apileaks/blob/main/CONTRIBUTING.md) for:
- Development setup
- Coding standards (ruff, mypy, pytest)
- MCP SDK version bump policy
- Pull request workflow

---

## License

[Apache License 2.0](https://github.com/MoisesTapia/apileaks/blob/main/LICENSE) — free to use, modify, and distribute, with an express patent grant.

> Releases up to and including v2.0.2 were published under the MIT License and remain available under those terms. From v2.1.0 onward, APILeaks is licensed under Apache-2.0.
