# APILeaks Documentation

Welcome to the APILeaks documentation! This directory contains comprehensive documentation for developers, users, and contributors.

## 📚 Documentation Structure

### User Documentation
- **[Installation Guide](installation.md)** - Complete installation instructions
- **[User Guide](user-guide.md)** - Comprehensive user guide and tutorials
- **[Usage Examples](usage-examples.md)** - Practical usage examples and scenarios
- **[Parameter Fuzzing Guide](parameter-fuzzing.md)** - Hidden parameter discovery with detection signals, confirmation, and budget control
- **[Configuration Guide](configuration.md)** - Detailed configuration options
- **[JWT Attack Testing](jwt-attacks.md)** - Comprehensive JWT security testing guide
- **[Payload Generator](payload-generator.md)** - Advanced payload generation and obfuscation
- **[WAF Evasion Guide](waf-evasion.md)** - Web Application Firewall bypass techniques
- **[CLI Reference](cli-reference.md)** - Command-line interface documentation
- **[Quick Reference](quick-reference.md)** - Quick command reference

### Developer Documentation
- **[Architecture](architecture.md)** - System architecture and design
- **[Testing Guide](testing.md)** - Testing strategies and guidelines
- **[Development Setup](development.md)** - Development environment setup

### OWASP Modules Documentation
- **[OWASP Coverage](owasp-coverage.md)** - OWASP API Security Top 10 coverage analysis
- **[OWASP Modules Guide](owasp-modules-guide.md)** - Complete OWASP testing modules guide
- **[Scan Guide](scan-guide.md)** - Complete `scan` command reference (all options, CI/CD gate, module selection)
- **[OWASP Command Reference](owasp-command.md)** - Complete `owasp <module>` reference (isolated single-module runs)
- **[dir vs scan vs inventory](dir-vs-scan-vs-inventory.md)** - Analysis of overlaps between `dir`, `scan --fuzz-versions`, and the `inventory` API9 module — includes the double `VersionFuzzer` execution issue
- **[BOLA Testing (API1)](owasp/bola-testing.md)** - Broken Object Level Authorization testing
- **[Property Level Auth (API3)](owasp/property-level-auth.md)** - Mass assignment, sensitive data exposure, read-only bypass
- **[Resource Consumption (API4)](owasp/resource-consumption.md)** - Rate limiting, large payloads, deep JSON nesting
- **[Function Level Auth (API5)](owasp/function-level-auth.md)** - BFLA grey-box testing across 4 attack levels
- **[Business Flows (API6)](owasp/business-flows.md)** - Rate-limit absence, quota enforcement, multi-step flow bypass
- **[SSRF Testing (API7)](owasp/ssrf-testing.md)** - Internal network, cloud metadata, blind SSRF, port scanning
- **[Security Misconfiguration (API8)](owasp/security-misconfiguration.md)** - CORS misconfiguration, missing security headers
- **[Inventory Management (API9)](owasp/inventory-management.md)** - Deprecated and shadow API version detection
- **[Unsafe Consumption (API10)](owasp/unsafe-consumption.md)** - Upstream data reflection, blind redirects, cleartext channels
- **[HTTP Parameter Pollution](owasp/parameter-pollution.md)** - Discovered-endpoint and Burp/Caido capture-replay duplicate-parameter testing (beyond the Top 10)
- **[Spec-Driven Testing](owasp/spec-driven-testing.md)** - OpenAPI/Swagger contract-enforcement audit (beyond the Top 10)

### MCP Server — AI Integration (v2.0.2)
- **[MCP Server Guide](mcp-server.md)** - Complete guide: install, connect Claude/Kiro, run scans via AI
- **[Docker Deployment](mcp-docker.md)** - Run the MCP server in Docker and docker-compose
- **[AI Providers](mcp-ai-providers.md)** - Configure Anthropic, OpenAI, or Amazon Bedrock for AI triage
- **[MCP Tools Reference](mcp-tools-reference.md)** - Full JSON Schema and examples for every MCP tool
- **[MCP Security Documentation](mcp_server_security.md)** - OWASP MCP Top 10 controls and self-audit results

### Single HTTP Request
- **[`apileaks req` Command](request-command.md)** - Send a single request with coloured output, proxy routing, secret scanning, and session persistence

### Advanced Topics
- **[Advanced Discovery](advanced-discovery.md)** - Advanced endpoint discovery techniques
- **[Framework Detection](framework-detection-version-fuzzing.md)** - Framework detection and version fuzzing
- **[Colored HTTP Output](colored-http-output.md)** - HTTP request/response visualization
- **[Docker Usage](docker-usage.md)** - Docker deployment and usage
- **[CI/CD Integration](ci-cd-integration.md)** - Continuous integration and deployment
- **[Developer Guide](developer-guide.md)** - Development and contribution guide
- **[Testing Guide](testing.md)** - Testing strategies and guidelines
- **[Troubleshooting Guide](troubleshooting-guide.md)** - Common issues and solutions

## 🚀 Quick Links

- **MCP / AI Integration**: [MCP Server Guide](mcp-server.md) → [Docker Deployment](mcp-docker.md) → [Tools Reference](mcp-tools-reference.md)
- **Getting Started**: [Installation Guide](installation.md) → [User Guide](user-guide.md) → [Usage Examples](usage-examples.md)
- **JWT Security Testing**: [JWT Attack Testing](jwt-attacks.md) → [Usage Examples](usage-examples.md)
- **For Developers**: [Developer Guide](developer-guide.md) → [Architecture](architecture.md) → [Testing Guide](testing.md)
- **For Security Testers**: [OWASP Modules Guide](owasp-modules-guide.md) → [Scan Guide](scan-guide.md) → [OWASP Command Reference](owasp-command.md) → [JWT Attack Testing](jwt-attacks.md) → [WAF Evasion Guide](waf-evasion.md)
- **Advanced Features**: [Advanced Discovery](advanced-discovery.md) → [Framework Detection](framework-detection-version-fuzzing.md) → [CI/CD Integration](ci-cd-integration.md)

## 📖 Documentation Standards

All documentation follows these standards:

- **Clear Structure**: Logical organization with table of contents
- **Practical Examples**: Real-world examples and code snippets
- **Up-to-Date**: Synchronized with latest code changes
- **Comprehensive**: Covers all features and use cases
- **Accessible**: Written for different skill levels

## 🤝 Contributing to Documentation

We welcome documentation contributions! See our [Contributing Guide](../CONTRIBUTING.md) for details on:

- Writing style guidelines
- Documentation review process
- How to suggest improvements
- Documentation testing

## 📞 Need Help?

If you can't find what you're looking for:

1. Check the [Troubleshooting Guide](troubleshooting-guide.md)
2. Search existing [GitHub Issues](https://github.com/your-repo/apileak/issues)
3. Create a new issue with the `documentation` label
4. Join our community discussions

---

**Happy Testing!** 🛡️