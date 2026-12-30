# SPDX-License-Identifier: Apache-2.0
# Copyright 2024-2026 Moises Tapia
#
# This file is part of APILeaks (https://github.com/MoisesTapia/apileaks),
# an API security testing tool. Licensed under the Apache License, Version
# 2.0; you may not use this file except in compliance with the License. See
# the LICENSE and NOTICE files in the project root for the full terms.

"""
Findings compatibility shim.

The findings domain model (``Finding``, ``FindingsCollector``,
``FindingClassificationError``) moved to :mod:`core.findings` to break the
historic ``utils ↔ core`` import cycle (audit C01): the model only ever needed
``core.config.Severity`` and ``core.logging.get_logger``, so it belongs in the
``core`` layer. ``core`` now imports it directly from ``core.findings``.

This module is retained as a thin re-export so the ~50 existing
``from utils.findings import ...`` call sites (and external scripts) keep
working. ``Severity`` is re-exported because several ``modules.advanced.*``
files historically imported it through here. New code should import from
``core.findings`` / ``core.config`` directly.
"""

from core.config import Severity
from core.findings import Finding, FindingClassificationError, FindingsCollector

__all__ = [
    "Finding",
    "FindingsCollector",
    "FindingClassificationError",
    "Severity",
]
