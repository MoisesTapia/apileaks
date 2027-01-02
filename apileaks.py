#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2024-2026 Moises Tapia
#
# This file is part of APILeaks (https://github.com/MoisesTapia/apileaks),
# an API security testing tool. Licensed under the Apache License, Version
# 2.0; you may not use this file except in compliance with the License. See
# the LICENSE and NOTICE files in the project root for the full terms.

"""
APILeaks Main Entry Point
Enterprise-grade API fuzzing and OWASP testing tool
"""

import click

from cli.commands.cloud_audit_cmds import cloud_audit_cmd
from cli.commands.discovery_cmds import (
    DEFAULT_PARAMETER_WORDLIST,  # noqa: F401  re-exported (public surface / tests)
    ScanScopeError,  # noqa: F401  re-exported (public surface / tests)
    _build_discovery_progress,  # noqa: F401  re-exported (public surface / tests)
    _discover_endpoints_for_triage,  # noqa: F401  re-exported (public surface / tests)
    _read_wordlist_entries,  # noqa: F401  re-exported (public surface / tests)
    _resolve_par_candidates,  # noqa: F401  re-exported (public surface / tests)
    _run_dir_triage,  # noqa: F401  re-exported (public surface / tests)
    _run_scoped_owasp_scan,  # noqa: F401  re-exported (public surface / tests)
    _run_targeted_follow_up_scan,  # noqa: F401  re-exported (public surface / tests)
    brute_cmd,
    dir,
    par,
    run_interactive_triage,  # noqa: F401  re-exported (public surface / tests)
    select_scope_records,  # noqa: F401  re-exported (public surface / tests)
)
from cli.commands.export_nuclei_cmds import export_nuclei_cmd
from cli.commands.jwt_cmds import jwt
from cli.commands.mcp_cmds import mcp_audit_cmd, mcp_server_cmd
from cli.commands.replay_cmds import replay_cmd
from cli.commands.request_cmd import request_cmd
from cli.commands.scan_cmds import (
    _emit_deprecation_notice,  # noqa: F401  re-exported (public surface / tests)
    full,
    main,
    owasp,
    scan,  # noqa: F401  re-exported (public surface / tests)
)
from cli.commands.version_cmd import version_cmd
from cli.commands.wordlist_cmds import wordlist_group
from cli.config_builders import (
    _load_spec_schema,  # noqa: F401  re-exported (public surface / tests)
    create_default_config,  # noqa: F401  re-exported (public surface / tests)
    create_enhanced_config,  # noqa: F401  re-exported (public surface / tests)
    resolve_max_depth,  # noqa: F401  re-exported (public surface / tests)
)
from cli.output import (
    print_banner,
)
from cli.parsers import (
    parse_auth_context_option,  # noqa: F401  re-exported (public surface / tests)
    parse_basic_auth,  # noqa: F401  re-exported (public surface / tests)
    parse_header_options,  # noqa: F401  re-exported (public surface / tests)
)
from cli.runner import (
    SEVERITY_LADDER,  # noqa: F401  re-exported (public surface / tests)
    _echo_discovery_control_status,  # noqa: F401  re-exported (public surface / tests)
    evaluate_severity_gate,  # noqa: F401  re-exported (public surface / tests)
)
from cli.shared_options import (
    _validate_ca_bundle,  # noqa: F401  re-exported (public surface / tests)
    _validate_client_cert,  # noqa: F401  re-exported (public surface / tests)
    _validate_concurrency,  # noqa: F401  re-exported: tests patch via apileaks namespace
    _validate_max_requests,  # noqa: F401  re-exported
    _validate_resolve,  # noqa: F401  re-exported (public surface / tests)
    _validate_retries,  # noqa: F401  re-exported
    _validate_timeout,  # noqa: F401  re-exported
)
from core import ConfigurationManager  # noqa: F401  re-exported (public surface / tests)
from utils.jwt_attack_engine import JWTAttackEngine  # noqa: F401  re-exported (public surface)

# ---------------------------------------------------------------------------
# Validation callbacks for --depth, --max-requests, --concurrency,
# --timeout, --retries are imported from cli.shared_options (single source of
# truth — BUG-013 fix). They are used directly by the Click option decorators
# on the ``dir`` and ``par`` commands below.
# ---------------------------------------------------------------------------


# Default parameter wordlist used by ``par`` when no ``--wordlist`` is supplied
# (Requirement 10.4).


# ---------------------------------------------------------------------------
# Shared CLI option decorator stacks
# ---------------------------------------------------------------------------
#
# These reusable Click decorator stacks group the transversal request-context,
# resilience, concurrency, TLS-transport, matcher/filter, and machine-output
# options so they can be applied identically to multiple commands (starting
# with ``dir``; ``par`` gains parity in a later task) without duplicating the
# option names, help text, defaults, or validator callbacks.
#
# Each stack applies its options bottom-up so that when it is used as a single
# decorator the resulting option display/registration order matches the order
# in which the options are written here (top to bottom).


def _resolve_global_log_level(debug: bool, verbose: int, quiet: bool) -> str | None:
    """Map the global verbosity flags to a log level (or ``None`` when unset).

    Precedence: ``--debug`` → DEBUG, ``--quiet`` → ERROR, ``-vv`` → DEBUG,
    ``-v`` → INFO. ``--debug`` and ``--quiet`` are mutually exclusive. Returns
    ``None`` when the user passed no verbosity flag, so the default behavior
    (per-command ``--log-level``, or no logging config) is preserved.
    """
    if debug and quiet:
        raise click.UsageError("--debug and --quiet are mutually exclusive.")
    if debug:
        return "DEBUG"
    if quiet:
        return "ERROR"
    if verbose >= 2:
        return "DEBUG"
    if verbose == 1:
        return "INFO"
    return None


@click.group()
@click.option("--no-banner", is_flag=True, help="Suppress banner output")
@click.option(
    "-v",
    "--verbose",
    count=True,
    help="Increase log verbosity (-v = INFO, -vv = DEBUG). Logs go to stderr.",
)
@click.option(
    "--debug",
    is_flag=True,
    help="Enable DEBUG logging with pretty, colored output (written to stderr).",
)
@click.option(
    "-q",
    "--quiet",
    is_flag=True,
    help="Only show errors; suppress info/warning logs.",
)
@click.pass_context
def cli(ctx, no_banner, verbose, debug, quiet):
    """APILeaks v2.4.0 — Enterprise API Security Testing Tool

    \b
    Full OWASP API Security Top 10 2023 coverage, JWT attack suite,
    endpoint/parameter fuzzing, cloud gateway auditing, and an MCP server
    that lets AI agents (Claude, Kiro) run scans via natural language.

    \b
    ── Global flags (apply to every command) ─────────────────────────────────
      --debug                 DEBUG logging, pretty and coloured (to stderr)
      -v / -vv                Increase verbosity (INFO / DEBUG)
      -q, --quiet             Only show errors
      --no-banner             Suppress the startup banner

    \b
    ── Discovery & Fuzzing ───────────────────────────────────────────────────
      apileaks dir --target URL                   Endpoint/directory fuzzing
      apileaks par --target URL                   Hidden parameter discovery
      apileaks brute --target URL                 API spec file discovery

    \b
    ── OWASP API Security Top 10 ────────────────────────────────────────────
      apileaks owasp                              List all modules with descriptions
      apileaks owasp bola --target URL            BOLA / IDOR (API1)
      apileaks owasp auth --target URL            Broken Authentication (API2)
      apileaks owasp property --target URL        Mass Assignment (API3)
      apileaks owasp resource --target URL        Resource Consumption (API4)
      apileaks owasp function --target URL        BFLA (API5)
      apileaks owasp business --target URL        Business Flows (API6)
      apileaks owasp ssrf --target URL            SSRF (API7)
      apileaks owasp security --target URL        Misconfiguration (API8)
      apileaks owasp inventory --target URL       Inventory Management (API9)
      apileaks owasp unsafe --target URL          Unsafe Consumption (API10)
      apileaks owasp parameter_pollution ...      HTTP Parameter Pollution
      apileaks owasp spec_driven_testing ...      OpenAPI Contract Audit

    \b
    ── Orchestrated Scan (all modules) ──────────────────────────────────────
      apileaks scan --target URL                  Full scan (discovery + all OWASP)
      apileaks scan --target URL --modules bola,ssrf,auth   Selected modules only
      apileaks scan --target URL --openapi spec.json        Spec-aware scan
      apileaks scan --target URL --ai-triage      + LLM finding prioritisation
      apileaks scan --target URL --ai-dedup       + Semantic deduplication
      apileaks scan --target URL --ci-mode --fail-on high --sarif   CI/CD gate

    \b
    ── JWT Attack Suite ─────────────────────────────────────────────────────
      apileaks jwt attack-test --target URL --token TOKEN   Full attack suite
      apileaks jwt decode TOKEN                  Decode & inspect a JWT
      apileaks jwt encode '{"sub":"1"}' --secret key   Forge a token
      apileaks jwt --help                        Full JWT toolkit (17 subcommands)

    \b
    ── Cloud API Gateway Audit ──────────────────────────────────────────────
      apileaks cloud-audit --provider aws --target https://api-id.execute-api...
      apileaks cloud-audit --provider gcp --target https://gateway.example.com
      apileaks cloud-audit --provider azure --target https://apim.azure-api.net

    \b
    ── Single HTTP Request ───────────────────────────────────────────────────
      apileaks req GET  URL                       Coloured request/response dump
      apileaks req POST URL --json '{"k":"v"}'    JSON body
      apileaks req POST URL key=value             httpie-style key=value body
      apileaks req PATCH URL --proxy http://127.0.0.1:8080  Through Burp/Caido/Hetty
      apileaks req GET  URL --scan-response       Scan response for leaked secrets
      apileaks req --from-burp items.xml          Import & replay a Burp Suite request
      apileaks req --from-har history.har         Import & replay a request from a HAR
      apileaks req POST URL --json '{}' --export-sqlmap req.txt   Export to sqlmap (-r)
      apileaks req GET  URL --ai-analyze --ai-provider ollama     Live AI security analysis
      apileaks req GET  URL --quiet | jq .token   Pipe response body
      apileaks req --help                         Full option reference

    \b
    ── MCP Server (AI agent integration) ────────────────────────────────────
      apileaks mcp-server --transport stdio       Connect Claude Desktop / Kiro
      apileaks mcp-server --transport http --port 8080 --mcp-auth-token TOKEN
      apileaks mcp-audit --target URL            Audit a 3rd-party MCP server
      apileaks mcp-server --help                 All MCP server options

    \b
    ── Utilities ────────────────────────────────────────────────────────────
      apileaks replay report.json                Replay requests from a scan
      apileaks wordlist list                     Browse Assetnote wordlists
      apileaks wordlist fetch apiroutes-210328   Download & cache a wordlist

    \b
    ── Docs & quick reference ────────────────────────────────────────────────
      https://moisestapia.github.io/apileaks/
    """
    ctx.ensure_object(dict)
    ctx.obj["no_banner"] = no_banner

    # Resolve and apply a global verbosity flag (--debug / -v / -q). When set, it
    # is stored on the root context so commands prefer it over their own
    # --log-level (see cli.runner.effective_log_level), and logging is configured
    # immediately so even commands that don't call setup_logging themselves
    # (jwt, request, replay, ...) honor --debug.
    log_level = _resolve_global_log_level(debug, verbose, quiet)
    ctx.obj["log_level"] = log_level
    if log_level is not None:
        from core.logging import setup_logging

        setup_logging(level=log_level)

    # Print banner unless suppressed or showing help
    if not no_banner and ctx.info_name != "help":
        print_banner()
        _maybe_show_update_notice()


def _maybe_show_update_notice() -> None:
    """Print a one-line upgrade notice when a newer release is available.

    Best-effort and non-intrusive: only runs on an interactive TTY, is cached
    for 24h (so at most one network call per day), swallows every error, and is
    fully suppressible via ``APILEAKS_NO_UPDATE_CHECK``. Never affects scans.
    """
    try:
        import sys

        if not sys.stdout.isatty():
            return
        from utils.update_check import check_for_update, update_notice

        notice = update_notice(check_for_update(timeout=1.5))
        if notice:
            click.secho(notice, fg="yellow", err=True)
    except Exception:  # noqa: BLE001 - a version check must never break the CLI
        pass


# Register command families extracted into cli/commands/ (monolith decomposition).
cli.add_command(jwt)
cli.add_command(cloud_audit_cmd)
cli.add_command(mcp_server_cmd)
cli.add_command(mcp_audit_cmd)
cli.add_command(request_cmd, name="request")
cli.add_command(request_cmd, name="req")
cli.add_command(wordlist_group)
cli.add_command(dir)
cli.add_command(par)
cli.add_command(brute_cmd)
cli.add_command(scan)
cli.add_command(owasp)
cli.add_command(full)
cli.add_command(main)
cli.add_command(replay_cmd)
cli.add_command(export_nuclei_cmd)
cli.add_command(version_cmd)


# ---------------------------------------------------------------------------
# Spec-file brute-force discovery — integrated into ``dir --brute-spec``.
#
# Equivalent to ``sj brute``: sends a series of HTTP GET requests to a target
# trying well-known paths where Swagger/OpenAPI/RAML/AsyncAPI definition files
# are commonly exposed.  When a candidate returns a 2xx status whose body looks
# like a valid API specification, the result is reported and (optionally)
# auto-loaded for further use.
# ---------------------------------------------------------------------------

# Signatures that identify a response body as an API spec document.

# Default wordlist shipped with apileaks (relative to the script directory).


# Recognized non-interactive Batch_Scan_Scope selectors (Requirement 36.2): the
# four Status_Code_Class tokens and the two selectable EndpointStatus values.


# ---------------------------------------------------------------------------
# Multi-target orchestration helpers
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# Shared execution core (design §6). ``_build_and_run`` centralizes the config
# assembly + dispatch that the legacy ``full`` handler performs inline,
# parameterized by the selected OWASP module set. Both the generated
# ``owasp <module>`` subcommands (task 6) and the ``scan`` orchestrator (task 7)
# call it, so a single-module run and a composed run build a byte-identical
# APILeakConfig for that module (Property 5). This function is CLI-surface only:
# it assembles config and dispatches to the UNCHANGED engine path
# (``run_enhanced_apileak`` -> ``APILeakCore``); it contains no OWASP detection
# logic.
#
# NOTE: this task only ADDS these functions; the live ``full`` command above is
# intentionally left untouched so it keeps working until the orchestrator swap
# in task 7.
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# Orchestrator helpers (design §5, §7): module-selection resolution and the
# deprecation notices for the ``full`` alias and hidden ``main`` command. These
# are CLI-surface only.
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# Orchestrator_Command surface (design §5). ``scan`` is the primary name; the
# entire legacy ``full`` option surface is preserved on it (transversal, BOLA,
# and Auth options plus --config/--modules and the discovery/spec inputs) so
# historical invocations parse byte-for-byte unchanged. ``_orchestrator_options``
# declares that surface once so ``scan`` and the ``full`` alias are guaranteed
# identical (design §5's single intentional duplication).
# ---------------------------------------------------------------------------

# Options carried by the orchestrator beyond the shared Transversal_Options and
# the BOLA / Auth Module_Specific_Options: the config/module selection plus the
# discovery-enhancement and Spec_Source inputs the legacy ``full`` accepted.


# ---------------------------------------------------------------------------
# owasp command group + dynamically generated Module_Subcommands (design §4).
#
# One first-class subcommand is generated per OWASP_MODULE_DESCRIPTORS entry,
# named character-for-character by the engine registration key. Each subcommand
# stacks the shared Transversal_Options (Shared_Option_Mechanism), the
# descriptor's own Module_Specific_Options (only when it owns any), and routes
# into the shared _build_and_run execution core with selected_keys=[desc.key]
# so exactly that one module runs.
#
# Unknown subcommand names and foreign specific options are rejected natively by
# Click (nonzero exit) — no extra code (Requirements 1.6, 2.7, 8.5). dir/par are
# never registered here (Requirement 8.5).
#
# Requirements: 1.1, 1.2, 1.3, 1.4, 1.6, 7.4, 7.5, 11.1, 11.3, 11.4
# ---------------------------------------------------------------------------


# Register exactly one generated subcommand per descriptor on the owasp group,
# then the owasp group on cli. Adding a descriptor row yields a fully wired
# subcommand automatically (Requirements 1.2, 11.1).


# ---------------------------------------------------------------------------
# JWT CLI helpers — route all attack-token generation and execution through the
# single-source-of-truth JWTAttackEngine (Requirements 14.2, 14.3) and issue
# HTTP through the shared HTTPRequestEngine (Requirement 17.1). No subcommand
# reimplements attack logic inline, and success is decided by the engine's
# JWTAttackResponseAnalyzer rather than admin/dashboard keyword presence
# (Requirement 19.2).
# ---------------------------------------------------------------------------


# JWT Command Group


# Severity ladder for CI/CD gate evaluation, ordered from highest to lowest.


# =============================================================================
# replay command
# =============================================================================


# =============================================================================
# wordlist command group
# =============================================================================


# =============================================================================
# brute command — discover exposed API specification files
# Equivalent to `sj brute`.  Reuses _run_spec_brute / _brute_spec_async from
# the dir --brute-spec implementation so there is zero logic duplication.
# =============================================================================


if __name__ == "__main__":
    cli()
