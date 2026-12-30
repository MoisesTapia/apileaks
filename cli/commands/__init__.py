# SPDX-License-Identifier: Apache-2.0
# Copyright 2024-2026 Moises Tapia
#
# This file is part of APILeaks (https://github.com/MoisesTapia/apileaks),
# an API security testing tool. Licensed under the Apache License, Version
# 2.0; you may not use this file except in compliance with the License. See
# the LICENSE and NOTICE files in the project root for the full terms.

"""CLI command families extracted from the ``apileaks`` entrypoint.

Each module here defines a cohesive Click command group (and its helpers) that
``apileaks.py`` registers onto the root ``cli`` group via ``cli.add_command``.
These modules do not import ``apileaks`` (no circular dependency).
"""
