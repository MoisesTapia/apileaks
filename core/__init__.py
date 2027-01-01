# SPDX-License-Identifier: Apache-2.0
# Copyright 2024-2026 Moises Tapia
#
# This file is part of APILeaks (https://github.com/MoisesTapia/apileaks),
# an API security testing tool. Licensed under the Apache License, Version
# 2.0; you may not use this file except in compliance with the License. See
# the LICENSE and NOTICE files in the project root for the full terms.

"""
APILeaks Core Module
Enterprise-grade API fuzzing and OWASP testing engine
"""

__version__ = "2.3.0"
__author__ = "APILeaks Team"
__license__ = "Apache-2.0"
__copyright__ = "Copyright 2024-2026 Moises Tapia"

from .config import APILeakConfig, ConfigurationManager
from .engine import APILeakCore
from .logging import setup_logging

__all__ = ["APILeakCore", "ConfigurationManager", "APILeakConfig", "setup_logging"]
