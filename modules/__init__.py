# SPDX-License-Identifier: Apache-2.0
# Copyright 2024-2026 Moises Tapia
#
# This file is part of APILeaks (https://github.com/MoisesTapia/apileaks),
# an API security testing tool. Licensed under the Apache License, Version
# 2.0; you may not use this file except in compliance with the License. See
# the LICENSE and NOTICE files in the project root for the full terms.

"""
APILeaks Modules Package
Contains fuzzing orchestrator and OWASP testing modules
"""

from .fuzzing import FuzzingOrchestrator
from .owasp import OWASPModuleRegistry

__all__ = ["FuzzingOrchestrator", "OWASPModuleRegistry"]
