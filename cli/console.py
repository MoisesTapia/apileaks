# SPDX-License-Identifier: Apache-2.0
# Copyright 2024-2026 Moises Tapia
#
# This file is part of APILeaks (https://github.com/MoisesTapia/apileaks),
# an API security testing tool. Licensed under the Apache License, Version
# 2.0; you may not use this file except in compliance with the License. See
# the LICENSE and NOTICE files in the project root for the full terms.

"""Central styled-console utilities for APILeaks.

Single source of truth for terminal colors and for the tool's user-facing
message styling (error / success / warning / info / debug / hint).

This consolidates the ANSI color blocks that were previously copy-pasted across
``cli/commands/request_cmd.py``, ``utils/replay.py``, ``utils/http_client.py``,
``cli/commands/discovery_cmds.py`` and ``cli/commands/scan_cmds.py`` into one
place, and provides the colored message helpers used throughout the CLI so the
tool "fails safe with clear errors" and prints a consistent, professional set of
status lines.

Design notes:
  * Raw ANSI constants are kept (not just ``click.style`` calls) because several
    hot paths build colored strings directly and write them via ``click.echo``.
    ``click.echo`` already strips ANSI automatically when the stream is not a
    TTY, so embedding these constants degrades gracefully when piped.
  * The semantic ``echo_*`` helpers write to **stderr** by default so stdout
    stays clean for machine-readable data and shell pipelines.
  * ``NO_COLOR`` (https://no-color.org) is honored by the semantic helpers.
"""

from __future__ import annotations

import os
from typing import IO

import click

# ---------------------------------------------------------------------------
# Raw ANSI constants — the single source of truth for terminal colors.
# ---------------------------------------------------------------------------
RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
RED = "\033[91m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
BLUE = "\033[94m"
MAGENTA = "\033[95m"
CYAN = "\033[96m"
GRAY = "\033[90m"
WHITE = "\033[97m"


# ---------------------------------------------------------------------------
# HTTP status-code styling (shared by the request/replay dumps and the
# always-on HTTP request log in utils/http_client.py).
# ---------------------------------------------------------------------------
def status_color(code: int) -> str:
    """Return the ANSI color for an HTTP status code.

    2xx → green, 3xx → yellow, 4xx → gray, 5xx → red; anything else resets.
    A code of ``0`` (connection error) maps to red.
    """
    if code == 0:
        return RED
    if 200 <= code < 300:
        return GREEN
    if 300 <= code < 400:
        return YELLOW
    if 400 <= code < 500:
        return GRAY
    if 500 <= code < 600:
        return RED
    return RESET


def status_symbol(code: int) -> str:
    """Return the short ASCII marker for an HTTP status class.

    ``[+]`` success, ``[-]`` redirect, ``[*]`` client error, ``[x]`` server
    error / connection failure, ``[?]`` anything else.
    """
    if code == 0:
        return "[x]"
    if 200 <= code < 300:
        return "[+]"
    if 300 <= code < 400:
        return "[-]"
    if 400 <= code < 500:
        return "[*]"
    if 500 <= code < 600:
        return "[x]"
    return "[?]"


# ---------------------------------------------------------------------------
# Semantic message helpers — consistent, professional, colored status lines.
# ---------------------------------------------------------------------------
def _color_enabled() -> bool:
    """Whether the semantic helpers should emit color.

    Honors the ``NO_COLOR`` convention (any non-empty value disables color).
    ``click.style``/``click.echo`` still strip color on non-TTY streams, so this
    only governs the explicit opt-out.
    """
    return not os.environ.get("NO_COLOR")


def _styled(prefix: str, message: str, fg: str, *, bold: bool = False) -> str:
    """Build ``"<prefix> <message>"`` with ``prefix`` colored via click.style."""
    if _color_enabled():
        prefix = click.style(prefix, fg=fg, bold=bold)
    return f"{prefix} {message}"


def style_error(message: str) -> str:
    """Return a red ``✖`` error line (string only; does not print)."""
    return _styled("✖", message, "red", bold=True)


def style_success(message: str) -> str:
    """Return a green ``✔`` success line."""
    return _styled("✔", message, "green", bold=True)


def style_warning(message: str) -> str:
    """Return a yellow ``⚠`` warning line."""
    return _styled("⚠", message, "yellow", bold=True)


def style_info(message: str) -> str:
    """Return a cyan ``ℹ`` info line."""
    return _styled("ℹ", message, "cyan")


def style_hint(message: str) -> str:
    """Return a dim ``↳`` hint line (secondary, follow-up guidance)."""
    if _color_enabled():
        return click.style(f"↳ {message}", fg="bright_black")
    return f"↳ {message}"


def echo_error(message: str, *, err: bool = True) -> None:
    """Print a styled error line (to stderr by default)."""
    click.echo(style_error(message), err=err)


def echo_success(message: str, *, err: bool = True) -> None:
    """Print a styled success line (to stderr by default)."""
    click.echo(style_success(message), err=err)


def echo_warning(message: str, *, err: bool = True) -> None:
    """Print a styled warning line (to stderr by default)."""
    click.echo(style_warning(message), err=err)


def echo_info(message: str, *, err: bool = True) -> None:
    """Print a styled info line (to stderr by default)."""
    click.echo(style_info(message), err=err)


def echo_hint(message: str, *, err: bool = True) -> None:
    """Print a styled hint line (to stderr by default)."""
    click.echo(style_hint(message), err=err)


def echo(message: str = "", *, err: bool = False, file: IO | None = None) -> None:
    """Thin wrapper over ``click.echo`` for callers importing only this module."""
    click.echo(message, err=err, file=file)
