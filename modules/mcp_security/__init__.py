# SPDX-License-Identifier: Apache-2.0
# Copyright 2024-2026 Moises Tapia
#
# This file is part of APILeaks (https://github.com/MoisesTapia/apileaks),
# an API security testing tool. Licensed under the Apache License, Version
# 2.0; you may not use this file except in compliance with the License. See
# the LICENSE and NOTICE files in the project root for the full terms.

"""
modules.mcp_security — Offensive auditing of third-party MCP servers.

Exposes :class:`~modules.mcp_security.mcp_target_auditor.MCPTargetAuditor`
and :class:`~modules.mcp_security.poisoning_detector.ToolPoisoningDetector`
as the public API of this package.

Requirements: 8.1 – 8.5
"""

from modules.mcp_security.mcp_target_auditor import MCPTargetAuditor
from modules.mcp_security.poisoning_detector import ToolPoisoningDetector

__all__ = ["MCPTargetAuditor", "ToolPoisoningDetector"]
