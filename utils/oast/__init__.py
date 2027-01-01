# SPDX-License-Identifier: Apache-2.0
# Copyright 2024-2026 Moises Tapia
#
# This file is part of APILeaks (https://github.com/MoisesTapia/apileaks),
# an API security testing tool. Licensed under the Apache License, Version
# 2.0; you may not use this file except in compliance with the License. See
# the LICENSE and NOTICE files in the project root for the full terms.

"""
utils.oast — Out-of-band application security testing (OAST) support.

Provides an :class:`~utils.oast.client.OASTClient` that talks the Interactsh
protocol (ProjectDiscovery). It registers a session with a collaborator server,
mints unique per-payload subdomains, polls the server for out-of-band
interactions (DNS / HTTP / SMTP callbacks), and correlates each interaction
back to the exact payload that triggered it.

This is what turns *heuristic* blind-SSRF guessing into a *confirmed*
out-of-band finding: when the target server resolves or fetches one of the
minted subdomains, the collaborator records the interaction and the client maps
it to the injection point that carried that subdomain.

Default public servers are the ProjectDiscovery collaborators ``oast.pro`` and
``oast.site`` (the legacy ``interact.sh`` is frequently unavailable). A
self-hosted server can be supplied via ``--oast-server``.
"""

from __future__ import annotations

from utils.oast.client import (
    DEFAULT_OAST_SERVERS,
    OASTClient,
    OASTError,
    OASTInteraction,
    create_oast_client,
)

__all__ = [
    "DEFAULT_OAST_SERVERS",
    "OASTClient",
    "OASTError",
    "OASTInteraction",
    "create_oast_client",
]
