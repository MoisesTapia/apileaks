# SPDX-License-Identifier: Apache-2.0
# Copyright 2024-2026 Moises Tapia
#
# This file is part of APILeaks (https://github.com/MoisesTapia/apileaks),
# an API security testing tool. Licensed under the Apache License, Version
# 2.0; you may not use this file except in compliance with the License. See
# the LICENSE and NOTICE files in the project root for the full terms.

"""Cloud API gateway audit configuration (OWASP API8 / Blue Team) and
secret-scan configuration."""

from __future__ import annotations

from dataclasses import dataclass, field

from core.config_base import _default_secret_patterns, _looks_like_env_var_ref
from core.logging import get_logger

logger = get_logger(__name__)


@dataclass
class CloudAuditConfig:
    """
    Configuration for cloud API gateway security audits (OWASP API8 / Blue Team).

    Supports auditing AWS API Gateway, GCP API Gateway/Cloud Endpoints, and
    Azure API Management using each provider's native SDK credential chain.
    All operations are read-only by default.

    Credential policy (Requirements 2.1, 2.4, 2.6)
    -----------------------------------------------
    Sensitive fields (``azure_client_secret``) SHOULD be empty or reference an
    environment variable (``${VAR}`` / ``$VAR`` / ``env:VAR``).  Inlining a raw
    secret in the YAML violates the "no-secret-in-YAML" policy; a warning is
    emitted in ``__post_init__`` and ``has_plaintext_secret()`` returns ``True``
    so that callers (and property tests) can detect the violation.
    """

    providers: list[str] = field(default_factory=lambda: ["aws"])
    """Providers to audit: any subset of ["aws", "gcp", "azure"]."""

    # AWS
    aws_profiles: list[str] = field(default_factory=list)
    aws_role_arns: list[str] = field(default_factory=list)
    aws_regions: list[str] = field(default_factory=lambda: ["us-east-1"])

    # GCP
    gcp_project_ids: list[str] = field(default_factory=list)
    gcp_service_account_file: str | None = None

    # Azure
    azure_subscription_ids: list[str] = field(default_factory=list)
    azure_resource_groups: list[str] = field(default_factory=list)
    azure_tenant_id: str | None = None
    azure_client_id: str | None = None
    azure_client_secret: str | None = None

    # Safety
    allow_destructive: bool = False

    # ------------------------------------------------------------------
    # Internal: fields that must never contain raw secret values in YAML.
    # File paths (gcp_service_account_file) are intentionally excluded —
    # they reference a key file on disk rather than the secret itself.
    # ------------------------------------------------------------------
    _SENSITIVE_FIELDS: tuple[str, ...] = field(
        default=("azure_client_secret",),
        init=False,
        repr=False,
        compare=False,
    )

    def __post_init__(self) -> None:  # noqa: D105
        """Validate providers list and warn on inline plaintext credentials."""
        valid_providers = {"aws", "gcp", "azure"}
        for p in self.providers:
            if p not in valid_providers:
                raise ValueError(
                    f"CloudAuditConfig: unknown provider {p!r}. "
                    f"Valid providers: {sorted(valid_providers)}"
                )

        if self.has_plaintext_secret():
            _sensitive_names = [f for f in self._SENSITIVE_FIELDS if self._field_is_plaintext(f)]
            logger.warning(
                "CloudAuditConfig contains a raw secret value in a sensitive field. "
                "Inline credentials in YAML violate the no-secret-in-YAML policy "
                "(Requirements 2.1, 2.4, 2.6). "
                "Use environment-variable references (${VAR}) or the SDK credential "
                "chain instead.",
                sensitive_fields=_sensitive_names,
            )

    def _field_is_plaintext(self, field_name: str) -> bool:
        """Return True when *field_name* holds a non-empty, non-env-var value."""
        value = getattr(self, field_name, None)
        if not value:
            return False
        return not _looks_like_env_var_ref(value)

    def has_plaintext_secret(self) -> bool:
        """Return ``True`` when any sensitive field contains a raw (non-env-var) value.

        Used by Property 5 tests and by callers that want to enforce the
        no-secret-in-YAML policy before constructing cloud clients.
        """
        return any(self._field_is_plaintext(f) for f in self._SENSITIVE_FIELDS)

    def uses_sdk_chain(self, provider: str) -> bool:
        """Return ``True`` when *provider* will rely on its native SDK credential chain.

        A provider "uses the SDK chain" when no explicit credentials are
        configured for it in this ``CloudAuditConfig``:

        - **aws**: no ``aws_profiles`` and no ``aws_role_arns`` → boto3 default chain.
        - **gcp**: no ``gcp_service_account_file`` → Application Default Credentials.
        - **azure**: none of ``azure_tenant_id``, ``azure_client_id``,
          ``azure_client_secret`` → ``DefaultAzureCredential``.

        Raises ``ValueError`` for an unrecognised provider name.
        """
        if provider == "aws":
            return not self.aws_profiles and not self.aws_role_arns
        if provider == "gcp":
            return self.gcp_service_account_file is None
        if provider == "azure":
            return (
                self.azure_tenant_id is None
                and self.azure_client_id is None
                and self.azure_client_secret is None
            )
        raise ValueError(f"Unknown provider: {provider!r}")


@dataclass
class SecretScanConfig:
    """Secret/leak detection configuration (Requirement 30).

    Opt-in scanning of discovery response bodies and headers for secrets and
    sensitive data. Disabled by default (Requirement 30.1). ``patterns`` is a
    configurable name -> regex map (Requirement 30.6); it defaults to
    :data:`DEFAULT_SECRET_PATTERNS` so enabling detection without supplying a
    custom pattern file uses the built-in high-signal patterns.
    """

    enabled: bool = False
    patterns: dict[str, str] = field(default_factory=_default_secret_patterns)
