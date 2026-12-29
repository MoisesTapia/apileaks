"""Authentication context/config dataclasses."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from core.config_base import AuthType

if TYPE_CHECKING:
    from core.config_owasp import ActorProfile

@dataclass
class AuthContext:
    """Authentication context"""

    name: str
    type: AuthType
    token: str
    username: str | None = None
    password: str | None = None
    headers: dict[str, str] = field(default_factory=dict)
    privilege_level: int = 1
    actor_profile: ActorProfile | None = None
    unauthorized_patterns: list[re.Pattern] | None = None


@dataclass
class AuthConfig:
    """Authentication configuration"""

    contexts: list[AuthContext] = field(default_factory=list)
    default_context: str | None = None
