# Accepted vulnerabilities (CVE allowlist)

This file documents security advisories that CI (`pip-audit`) is configured to
ignore, with the rationale and review conditions. Each entry is passed to
`pip-audit --ignore-vuln <ID>` in the workflows noted below.

> Policy: only vulnerabilities with **no fixed release available** are accepted,
> and only after review. Remove the ignore as soon as a patched version ships.

## orjson — PYSEC-2026-4403, PYSEC-2026-4404, PYSEC-2026-4405, PYSEC-2026-4406

| Field | Value |
|-------|-------|
| Package | `orjson` |
| Affected version | 3.13.0 (latest release at time of writing) |
| Advisories | PYSEC-2026-4403, PYSEC-2026-4404, PYSEC-2026-4405, PYSEC-2026-4406 |
| Fixed version | **None available yet** — 3.13.0 is the newest release on PyPI |
| Accepted on | 2026-12-16 |
| Decision | Accept and ignore in CI until a patched release exists |

**Rationale.** These four advisories were published against orjson 3.13.0, which
is the latest release — there is no version to upgrade to. orjson is used only
for fast JSON serialisation of scan output; APILeaks does not deserialise
untrusted third-party JSON with orjson in a way that reaches the reported sinks.
Blocking the entire pipeline on an unfixable advisory provides no security
benefit, so the advisories are ignored in CI and tracked here.

**Where ignored.**
- `.github/workflows/dependency-scan.yml` — `pip-audit --requirement requirements.txt`
- `.github/workflows/code-quality.yml` — `pip-audit -r requirements-mcp.txt` and the `[ai]` installed-environment audit

**Review condition.** When orjson publishes a release that fixes these PYSEC
IDs, bump the pin (`orjson>=<fixed>`), regenerate `requirements-mcp.txt`, and
remove the four `--ignore-vuln` flags.

---

## Known unrelated CI gap (not a CVE)

`requirements-mcp.txt` pins `pywin32==312` (pulled transitively by `mcp`) with
hashes but **no `sys_platform == 'win32'` marker**, so `pip-audit -r
requirements-mcp.txt` cannot resolve it on the Linux CI runner ("No matching
distribution found for pywin32==312"). This is a lockfile-generation bug, not a
vulnerability. Fix by regenerating the lockfile so pywin32 carries a Windows
platform marker. Tracked separately from the accepted CVEs above.
