# SPDX-License-Identifier: Apache-2.0
# Copyright 2024-2026 Moises Tapia
#
# This file is part of APILeaks (https://github.com/MoisesTapia/apileaks),
# an API security testing tool. Licensed under the Apache License, Version
# 2.0; you may not use this file except in compliance with the License. See
# the LICENSE and NOTICE files in the project root for the full terms.

"""Shared config primitives: severity/auth enums and credential/secret
helpers used across the domain config modules. Kept dependency-light
(only core.logging + stdlib) so every config_* module can import it
without creating an import cycle (audit C05)."""

from __future__ import annotations

import re
from enum import Enum

from core.logging import get_logger

logger = get_logger(__name__)


def _default_secret_patterns() -> dict[str, str]:
    """Return a copy of the built-in secret patterns (Requirement 30.6).

    Imported lazily inside the factory to avoid a circular import at module
    load time: ``utils`` package initialization imports ``utils.http_client``,
    which imports from ``core.config``. Deferring the import until a
    :class:`SecretScanConfig` is actually instantiated breaks that cycle.
    """
    from utils.secret_scanner import DEFAULT_SECRET_PATTERNS

    return dict(DEFAULT_SECRET_PATTERNS)


class Severity(str, Enum):
    """Finding severity levels"""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class AuthType(str, Enum):
    """Authentication types"""

    BEARER = "bearer"
    BASIC = "basic"
    API_KEY = "api_key"
    JWT = "jwt"


def _looks_like_env_var_ref(value: str) -> bool:
    """Return True when *value* is an environment-variable reference rather than a raw secret.

    Recognised formats
    ------------------
    - ``${VAR_NAME}``   (shell / Docker Compose expansion)
    - ``$VAR_NAME``     (bare shell variable)
    - ``env:VAR_NAME``  (config-management style used by some CI systems)

    This check is used by :meth:`CloudAuditConfig.has_plaintext_secret` to
    distinguish intentional credential delegation from accidentally-inlined
    raw secrets.
    """
    if not value:
        return False
    return bool(
        re.match(r"^\$\{[A-Za-z_][A-Za-z0-9_]*\}$", value)
        or re.match(r"^\$[A-Za-z_][A-Za-z0-9_]*$", value)
        or re.match(r"^env:[A-Za-z_][A-Za-z0-9_]*$", value)
    )
