# SPDX-License-Identifier: Apache-2.0
# Copyright 2024-2026 Moises Tapia
#
# This file is part of APILeaks (https://github.com/MoisesTapia/apileaks),
# an API security testing tool. Licensed under the Apache License, Version
# 2.0; you may not use this file except in compliance with the License. See
# the LICENSE and NOTICE files in the project root for the full terms.

"""
Cloud Gateway Auditor — base contract and data models.

Defines the common GatewaySeverity / GatewayFinding types and the
CloudGatewayAuditor ABC that every provider-specific auditor implements.
The abstract contract is deliberately minimal: discover what resources are
auditable, then audit them and return a list of GatewayFinding objects that
the GatewayFindingNormalizer converts to standard Finding objects.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from core.logging import get_logger
from utils.cloud.backoff import with_exponential_backoff

_logger = get_logger(__name__)


class GatewaySeverity(str, Enum):
    """Severity levels for gateway configuration findings."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class CloudAuditError(Exception):
    """Base exception for cloud gateway audit errors."""


class CredentialResolutionError(CloudAuditError):
    """Credentials are absent or invalid for a provider."""


class InsufficientPermissionsError(CloudAuditError):
    """A read operation was denied due to insufficient permissions."""


class ProviderThrottledError(CloudAuditError):
    """The provider's management API returned a rate-limit error."""


def http_status_of(exc: Exception) -> int | None:
    """Best-effort extraction of an HTTP status code from an SDK exception.

    Reads the structured attributes the GCP/Azure/AWS SDK exceptions carry
    (``status_code``, ``code``, or a nested ``response.status_code``) and
    returns the first integer found. Returns ``None`` when no numeric status is
    available. Used to classify permission/throttle errors by their real status
    instead of substring-matching the message text (which misclassified errors
    whose detail happened to contain "403"/"429" — audit A06).
    """
    for attr in ("status_code", "code"):
        value = getattr(exc, attr, None)
        if isinstance(value, int):
            return value
    response = getattr(exc, "response", None)
    if response is not None:
        value = getattr(response, "status_code", None)
        if isinstance(value, int):
            return value
    return None


# ---------------------------------------------------------------------------
# GatewayFinding
# ---------------------------------------------------------------------------


@dataclass
class GatewayFinding:
    """
    Normalised finding from a cloud API gateway configuration audit.

    All fields except the optional ones must be populated by the
    provider-specific auditor.  The ``account_context`` should identify
    which profile/account/project/subscription produced the finding so
    Multi_Account_Scan results can be traced back to their origin.
    """

    provider: str
    """One of "aws", "gcp", "azure"."""

    resource_id: str
    """ARN / resource name / resource URI of the audited resource."""

    resource_type: str
    """e.g. "rest_api", "stage", "usage_plan", "product", "gateway_config" …"""

    check_id: str
    """Stable snake_case identifier, e.g. "aws_apigw_resource_policy_wildcard"."""

    title: str
    """Short human-readable description of the misconfiguration."""

    severity: GatewaySeverity

    evidence: dict[str, Any]
    """
    Provider-specific key/value evidence.  Any secret or credential values
    must be redacted by the auditor before populating this field.
    """

    remediation: str
    """Provider-specific remediation guidance (console / CLI / Terraform path)."""

    account_context: str
    """Profile / account / project / subscription that was audited."""

    region_or_location: str | None = None

    additional_info: dict[str, Any] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Helper: permission-denied / not-auditable finding factory
# ---------------------------------------------------------------------------


def create_permission_denied_finding(
    resource_id: str,
    resource_type: str,
    provider: str,
    account_context: str,
    operation: str,
) -> GatewayFinding:
    """
    Return an INFO-level GatewayFinding for a resource that could not be audited
    due to insufficient permissions or exhausted retries after throttling.

    Parameters
    ----------
    resource_id:      ARN / resource URI of the resource that could not be read.
    resource_type:    Type label (e.g. ``"rest_api"``, ``"gcp_api_config"``).
    provider:         Short provider identifier: ``"aws"``, ``"gcp"``, or ``"azure"``.
    account_context:  Profile / project / subscription label.
    operation:        The SDK operation that was denied (e.g. ``"get_rest_apis"``).
    """
    return GatewayFinding(
        provider=provider,
        resource_id=resource_id,
        resource_type=resource_type,
        check_id="cloud_resource_not_auditable",
        title=f"Resource not auditable: insufficient permissions or throttled for '{operation}'",
        severity=GatewaySeverity.INFO,
        evidence={
            "operation": operation,
            "reason": "InsufficientPermissionsError or ProviderThrottledError",
        },
        remediation=(
            "Grant the auditing identity the minimum read-only permissions required. "
            "If the issue is throttling, increase the retry limit or reduce audit scope. "
            "See your cloud provider's IAM documentation for required roles."
        ),
        account_context=account_context,
    )


# ---------------------------------------------------------------------------
# Abstract base
# ---------------------------------------------------------------------------


class CloudGatewayAuditor(ABC):
    """
    Common contract for cloud API gateway auditors.

    Each provider implements exactly two methods:
    - ``discover_resources``: enumerate auditable resources.
    - ``audit``: run all checks and return GatewayFinding objects.

    Both methods are async to allow concurrent sub-calls within a single
    auditor without blocking the event loop.
    """

    @abstractmethod
    def get_provider_name(self) -> str:
        """Return the short provider identifier, e.g. "aws"."""
        ...

    @abstractmethod
    async def discover_resources(self) -> list[dict[str, Any]]:
        """
        Enumerate the resources that will be audited.

        Returns a list of raw resource dicts as returned by the provider SDK.
        Used primarily for logging/reporting how many resources were found.
        """
        ...

    @abstractmethod
    async def audit(self) -> list[GatewayFinding]:
        """
        Execute all configuration checks and return findings.

        Must only invoke read operations (Get*/List*/Describe*) unless the
        CloudReadOnlyGuard that was injected into the auditor allows
        destructive operations.
        """
        ...

    # ------------------------------------------------------------------
    # Shared error handling + resilient call helper (audit B05).
    # Each provider implements only _classify_error / _error_log_context;
    # the log+raise skeleton and the backoff wrapper live here once.
    # ------------------------------------------------------------------

    def _classify_error(self, exc: Exception) -> str | None:
        """Classify an SDK exception as ``"throttle"``, ``"permission"`` or
        ``None`` (non-fatal). Overridden per provider."""
        return None

    def _error_log_context(self) -> dict[str, Any]:
        """Provider-specific identifying fields added to non-fatal error logs
        (e.g. ``{"project": ...}`` / ``{"subscription": ...}``). Overridden."""
        return {}

    def _handle_cloud_error(self, operation: str, exc: Exception) -> None:
        """Shared non-fatal error handling.

        Classifies ``exc`` via :meth:`_classify_error` and raises
        :class:`ProviderThrottledError` / :class:`InsufficientPermissionsError`
        accordingly, or logs the failure (with ``exc_info`` so a real bug is
        visible) and returns so the audit continues.
        """
        ctx = {
            "provider": self.get_provider_name(),
            "operation": operation,
            **self._error_log_context(),
        }
        kind = self._classify_error(exc)
        if kind == "throttle":
            _logger.warning(
                "Cloud operation throttled — will retry with backoff", error=str(exc), **ctx
            )
            raise ProviderThrottledError(str(exc)) from exc
        if kind == "permission":
            _logger.warning("Insufficient permissions for cloud operation", error=str(exc), **ctx)
            raise InsufficientPermissionsError(str(exc)) from exc
        _logger.warning(
            "Cloud operation failed (non-fatal, continuing audit)",
            error=str(exc),
            error_type=type(exc).__name__,
            exc_info=True,
            **ctx,
        )

    async def _call_with_backoff(
        self, fn: Callable[..., Any], *args: Any, operation: str, **kwargs: Any
    ) -> Any:
        """Call ``fn`` with exponential backoff on throttling, converting SDK
        errors via :meth:`_handle_cloud_error` (shared across providers — B05)."""

        def _call() -> Any:
            try:
                return fn(*args, **kwargs)
            except Exception as exc:
                self._handle_cloud_error(operation, exc)
                return None  # only reached for non-fatal (logged) errors

        return await with_exponential_backoff(_call, retry_on=ProviderThrottledError)
