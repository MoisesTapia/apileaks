# SPDX-License-Identifier: Apache-2.0
# Copyright 2024-2026 Moises Tapia
#
# This file is part of APILeaks (https://github.com/MoisesTapia/apileaks),
# an API security testing tool. Licensed under the Apache License, Version
# 2.0; you may not use this file except in compliance with the License. See
# the LICENSE and NOTICE files in the project root for the full terms.

"""Sectioned ``--help`` rendering for option-heavy commands.

Click renders every option in one flat ``Options:`` block. Commands like
``dir``, ``scan`` and the ``owasp <module>`` subcommands carry dozens of
transversal options, which makes their ``--help`` a hard-to-scan wall.

``SectionedCommand`` groups the option list into labeled sections (Target &
scope, Authentication, Proxy & TLS, Logging, ...) purely for presentation. It
changes nothing about parsing, option names, or behavior — every option still
appears in ``--help`` (so substring-based help assertions keep passing); it is
only reorganized under headers.

Section membership is driven by a single central map keyed on the option's long
flag, so no per-option edits are needed across the codebase. Options not in the
map fall under a trailing "Other options" section (this includes ``--help`` and
any module-specific flags).
"""

from __future__ import annotations

from collections import OrderedDict

import click

# Display order of the sections. Any section with no options is skipped.
SECTION_ORDER: list[str] = [
    "Target & scope",
    "Authentication",
    "Request headers & body",
    "Proxy & TLS",
    "Rate limiting & resilience",
    "Safe mode",
    "Output & reporting",
    "CI/CD gate",
    "Logging",
    "Other options",
]

_DEFAULT_SECTION = "Other options"

# Long-flag → section. Only the canonical long option is listed; aliases resolve
# through the same param, so matching any of a param's option strings is enough.
OPTION_SECTIONS: dict[str, str] = {
    # --- Target & scope ---
    "--target": "Target & scope",
    "--target-file": "Target & scope",
    "--max-hosts": "Target & scope",
    "--depth": "Target & scope",
    "--max-depth": "Target & scope",
    "--max-requests": "Target & scope",
    "--recursive": "Target & scope",
    "--no-recursive": "Target & scope",
    "--extensions": "Target & scope",
    "--methods": "Target & scope",
    "--wordlist": "Target & scope",
    "--parallel-hosts": "Target & scope",
    "--openapi": "Target & scope",
    "--postman": "Target & scope",
    "--modules": "Target & scope",
    # --- Authentication ---
    "--jwt": "Authentication",
    "--auth-context": "Authentication",
    "--basic-auth": "Authentication",
    "--signing-secret": "Authentication",
    "--public-key": "Authentication",
    "--jwks-url": "Authentication",
    # --- Request headers & body ---
    "--header": "Request headers & body",
    "--cookie": "Request headers & body",
    # --- Proxy & TLS ---
    "--proxy": "Proxy & TLS",
    "--proxy-verify-ssl": "Proxy & TLS",
    "--client-cert": "Proxy & TLS",
    "--ca-bundle": "Proxy & TLS",
    "--resolve": "Proxy & TLS",
    "--tls-cert": "Proxy & TLS",
    "--tls-key": "Proxy & TLS",
    # --- Rate limiting & resilience ---
    "--rate-limit": "Rate limiting & resilience",
    "--timeout": "Rate limiting & resilience",
    "--retries": "Rate limiting & resilience",
    "--concurrency": "Rate limiting & resilience",
    # --- Safe mode ---
    "--safe-mode": "Safe mode",
    "--dry-run": "Safe mode",
    # --- Output & reporting ---
    "--output": "Output & reporting",
    "--output-format": "Output & reporting",
    "--output-file": "Output & reporting",
    "--quiet-output": "Output & reporting",
    "--pdf": "Output & reporting",
    # --- CI/CD gate ---
    "--ci-mode": "CI/CD gate",
    "--fail-on": "CI/CD gate",
    "--sarif": "CI/CD gate",
    "--baseline": "CI/CD gate",
    # --- Logging ---
    "--log-level": "Logging",
    "--log-file": "Logging",
    "--json-logs": "Logging",
    # --- User-Agent (grouped with request shaping) ---
    "--user-agent-random": "Request headers & body",
    "--user-agent-custom": "Request headers & body",
    "--user-agent-file": "Request headers & body",
}


def _section_for(param: click.Parameter) -> str:
    """Return the section title for a Click parameter (default: Other options)."""
    for opt in (*param.opts, *param.secondary_opts):
        if opt in OPTION_SECTIONS:
            return OPTION_SECTIONS[opt]
    return _DEFAULT_SECTION


class SectionedCommand(click.Command):
    """A :class:`click.Command` that renders options grouped into sections."""

    def format_options(self, ctx: click.Context, formatter: click.HelpFormatter) -> None:
        grouped: OrderedDict[str, list[tuple[str, str]]] = OrderedDict(
            (title, []) for title in SECTION_ORDER
        )
        for param in self.get_params(ctx):
            record = param.get_help_record(ctx)
            if record is None:
                continue
            grouped.setdefault(_section_for(param), []).append(record)

        for title, records in grouped.items():
            if not records:
                continue
            with formatter.section(title):
                formatter.write_dl(records)
