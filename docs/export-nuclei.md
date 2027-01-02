# Generate Nuclei Templates (`export-nuclei`)

Turn a saved apileaks scan report into reusable [Nuclei](https://github.com/projectdiscovery/nuclei) v3 templates — one per finding — so a confirmed issue becomes a shareable, repeatable regression test you (or anyone running Nuclei) can re-run in CI.

The highest-fidelity mapping is for the out-of-band vectors: an **OAST-confirmed** finding becomes a template that injects Nuclei's own `{{interactsh-url}}` at the exact injection point and matches on `interactsh_protocol` — the same DNS/HTTP-callback proof, reproducible by Nuclei.

## Usage

```bash
# Every finding in a report -> ./nuclei-templates/
apileaks export-nuclei reports/scan.json --out nuclei-templates

# Only high+ SSRF findings
apileaks export-nuclei reports/scan.json -o out --min-severity high --category ssrf

# Run the generated templates with Nuclei
nuclei -t nuclei-templates -u https://target.example
```

`REPORT` is a JSON report produced by `scan`, `owasp`, or `par`.

| Option | Description |
|--------|-------------|
| `--out`, `-o DIR` | Directory to write templates into (created if missing). Required. |
| `--min-severity LEVEL` | Only export findings at or above `info\|low\|medium\|high\|critical`. |
| `--category SUBSTR` | Only export findings whose category matches (repeatable, case-insensitive substring). |

Each template is written as `apileaks-<category>-<hash>.yaml`; identical findings collapse to one template.

## How findings map to templates

| Finding class | Request | Matcher |
|---------------|---------|---------|
| OAST-confirmed SSRF / XXE / cmdi / SSTI (`*_OOB_CONFIRMED`, `SSRF_BLIND_CONFIRMED`) | Injects `{{interactsh-url}}` at the exact point (XXE as an XML external entity; cmdi/SSTI carried in a JSON body so shell/template syntax stays valid) | `part: interactsh_protocol` → `dns`, `http` |
| In-band SSRF (`SSRF_INTERNAL_ACCESS`, `SSRF_CLOUD_METADATA`, `FILE_PROTOCOL_ACCESS`, `SSRF_SCHEME_BYPASS`) | Replays the payload at its injection point | `part: body` word match on internal-target signatures (`iam/security-credentials`, `meta-data`, `root:x:`, …) |
| Anything else (BOLA, auth, BFLA, …) | Requests the endpoint | `type: status` on the observed status code; the finding's evidence goes in the description so you can refine the matcher |

## Notes

- **SSTI templates** use engine syntaxes that do not rely on `{{ }}` (ERB / Freemarker / Smarty), because Jinja2-style `{{ }}` payloads collide with Nuclei's own templating. For a Jinja2-specific regression, add the `{{ }}` payload manually.
- Templates set `author: apileaks`, carry the OWASP API category and the apileaks finding category in `metadata`, and tag OAST findings with `oast` for easy selection (`nuclei -tags oast`).
- The generator reads the report offline; it does not require the Nuclei binary.
