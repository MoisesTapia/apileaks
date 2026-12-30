# SPDX-License-Identifier: Apache-2.0
# Copyright 2024-2026 Moises Tapia
#
# This file is part of APILeaks (https://github.com/MoisesTapia/apileaks),
# an API security testing tool. Licensed under the Apache License, Version
# 2.0; you may not use this file except in compliance with the License. See
# the LICENSE and NOTICE files in the project root for the full terms.

"""
mcp_server — APILeaks MCP Server package.

Exposes the core capabilities of APILeaks (scan, OWASP modules, JWT attack
testing, discovery, cloud-audit) as MCP tools invocable by AI agents.

Install the optional extra to activate:
    pip install apileaks[mcp]

All public symbols are re-exported from this namespace for convenience.
"""

from mcp_server.schemas import (
    ConfirmationRequiredError,
    ConfirmationToken,
    MCPServerConfig,
    MCPToolError,
    MCPToolResult,
    MCPToolSpec,
)
from mcp_server.tool_registry import MCPToolRegistry

__all__ = [
    "ConfirmationToken",
    "ConfirmationRequiredError",
    "MCPServerConfig",
    "MCPToolError",
    "MCPToolResult",
    "MCPToolSpec",
    "MCPToolRegistry",
]
