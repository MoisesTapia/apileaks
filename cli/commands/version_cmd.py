# SPDX-License-Identifier: Apache-2.0
# Copyright 2024-2026 Moises Tapia
#
# This file is part of APILeaks (https://github.com/MoisesTapia/apileaks),
# an API security testing tool. Licensed under the Apache License, Version
# 2.0; you may not use this file except in compliance with the License. See
# the LICENSE and NOTICE files in the project root for the full terms.

"""``apileaks version`` — show the installed version and check for updates."""

from __future__ import annotations

import click

from core import __version__
from utils.update_check import check_for_update, update_check_disabled, update_notice


@click.command(name="version")
@click.option(
    "--check/--no-check",
    "do_check",
    default=True,
    help="Query GitHub for the latest release (online). Use --no-check to stay offline.",
)
@click.option(
    "--timeout",
    type=float,
    default=5.0,
    show_default=True,
    help="Network timeout for the update check, in seconds.",
)
def version_cmd(do_check: bool, timeout: float) -> None:
    """Show the installed APILeaks version and whether a newer release exists."""
    click.echo(f"APILeaks v{__version__}")

    if not do_check:
        return
    if update_check_disabled():
        click.echo("Update check disabled (APILEAKS_NO_UPDATE_CHECK is set).")
        return

    info = check_for_update(timeout=timeout, force=True)
    if info is None:
        click.echo("Could not determine the latest release (offline or rate-limited).")
        return

    notice = update_notice(info)
    if notice:
        click.echo(notice)
    else:
        click.echo(
            f"You are up to date (installed v{info.current}, latest release v{info.latest})."
        )
