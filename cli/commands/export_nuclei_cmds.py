# SPDX-License-Identifier: Apache-2.0
# Copyright 2024-2026 Moises Tapia
#
# This file is part of APILeaks (https://github.com/MoisesTapia/apileaks),
# an API security testing tool. Licensed under the Apache License, Version
# 2.0; you may not use this file except in compliance with the License. See
# the LICENSE and NOTICE files in the project root for the full terms.

"""
export-nuclei command — generate Nuclei templates from an apileaks report.

Reads a JSON report produced by ``scan`` / ``owasp`` / ``par`` and writes one
reusable Nuclei v3 template per finding into a directory, so confirmed issues
can be regression-tested with Nuclei (and shared). OAST-confirmed findings map
to Nuclei's native ``{{interactsh-url}}`` / ``interactsh_protocol`` support.
"""

from __future__ import annotations

import sys
from pathlib import Path

import click

from cli.output import print_banner

_SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@click.command(name="export-nuclei")
@click.argument("report", type=click.Path(exists=True, readable=True))
@click.option(
    "--out",
    "-o",
    "out_dir",
    required=True,
    type=click.Path(file_okay=False, writable=True),
    help="Directory to write the generated Nuclei templates into (created if missing).",
)
@click.option(
    "--min-severity",
    "min_severity",
    type=click.Choice(["info", "low", "medium", "high", "critical"], case_sensitive=False),
    default=None,
    help="Only export findings at or above this severity.",
)
@click.option(
    "--category",
    "categories",
    multiple=True,
    metavar="CATEGORY",
    help="Only export findings whose category matches (repeatable, case-insensitive substring).",
)
@click.pass_context
def export_nuclei_cmd(ctx, report, out_dir, min_severity, categories):
    """Generate Nuclei templates from an apileaks JSON REPORT.

    \b
    Examples:
      # All findings -> ./nuclei-templates/
      apileaks export-nuclei reports/scan.json --out nuclei-templates

      # Only high+ SSRF findings
      apileaks export-nuclei reports/scan.json -o out --min-severity high --category ssrf
    """
    from utils.nuclei_templates import findings_to_templates, template_to_yaml
    from utils.replay import load_report

    no_banner = ctx.obj.get("no_banner", False) if ctx.obj else False
    if not no_banner:
        print_banner()

    rep = load_report(report)
    findings = rep.get("findings") or []
    if not findings:
        click.echo("No findings found in this report.", err=True)
        sys.exit(1)

    # Optional filtering.
    min_rank = _SEVERITY_ORDER.get((min_severity or "").lower(), -1)
    cat_filters = [c.lower() for c in categories]

    def _keep(f: dict) -> bool:
        sev = str(f.get("severity", "")).lower()
        if min_rank >= 0 and _SEVERITY_ORDER.get(sev, -1) < min_rank:
            return False
        if cat_filters:
            cat = str(f.get("category", "")).lower()
            if not any(cf in cat for cf in cat_filters):
                return False
        return True

    selected = [f for f in findings if _keep(f)]
    if not selected:
        click.echo("No findings matched the filters.", err=True)
        sys.exit(1)

    out_path = Path(out_dir)
    out_path.mkdir(parents=True, exist_ok=True)

    templates = findings_to_templates(selected)
    written = 0
    for tid, template in templates:
        dest = out_path / f"{tid}.yaml"
        dest.write_text(template_to_yaml(template), encoding="utf-8")
        written += 1

    click.echo(f"Wrote {written} Nuclei template(s) from {len(selected)} finding(s) to {out_path}/")
    click.echo("Run them with:  nuclei -t " + str(out_path) + " -u https://target.example")
