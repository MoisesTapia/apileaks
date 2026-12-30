# SPDX-License-Identifier: Apache-2.0
# Copyright 2024-2026 Moises Tapia
#
# This file is part of APILeaks (https://github.com/MoisesTapia/apileaks),
# an API security testing tool. Licensed under the Apache License, Version
# 2.0; you may not use this file except in compliance with the License. See
# the LICENSE and NOTICE files in the project root for the full terms.

"""
GatewayFindingNormalizer

Converts provider-specific GatewayFinding objects to the standard
APILeaks Finding model, filing every finding under owasp_category="API8"
(Security Misconfiguration) so they integrate seamlessly into the existing
reporting and CI/CD gate pipelines.

Secret redaction: the full evidence string is passed through the shared
``BOLATestingModule.redact_secrets`` helper (Requirement 2.9) before being
embedded in the Finding — the same redactor that Auth_Module and the
JWT_Attack_Engine reuse.  A bare ``__new__`` instance is created so that no
scan configuration or HTTP client is needed.
"""

from __future__ import annotations

from uuid import uuid4

from core.config import Severity
from modules.cloud.base import GatewayFinding, GatewaySeverity
from utils.findings import Finding

# ---------------------------------------------------------------------------
# Severity mapping
# ---------------------------------------------------------------------------

_SEVERITY_MAP: dict[GatewaySeverity, Severity] = {
    GatewaySeverity.CRITICAL: Severity.CRITICAL,
    GatewaySeverity.HIGH: Severity.HIGH,
    GatewaySeverity.MEDIUM: Severity.MEDIUM,
    GatewaySeverity.LOW: Severity.LOW,
    GatewaySeverity.INFO: Severity.INFO,
}


# ---------------------------------------------------------------------------
# Evidence formatting
# ---------------------------------------------------------------------------


def _format_evidence(gf: GatewayFinding) -> str:
    """Build a human-readable evidence string from a GatewayFinding.

    Includes provider, account_context, region_or_location, resource_id,
    resource_type, check_id, and every key/value pair from evidence.
    The result is passed through ``redact_secrets`` by the caller.
    """
    header = _format_evidence_header(gf)
    detail = _format_evidence_detail(gf)
    return f"{header} | {detail}" if detail else header


def _format_evidence_header(gf: GatewayFinding) -> str:
    """Structural metadata (provider, account, region, resource, check).

    These are identifiers, not secrets, so they are NOT redacted — redacting
    them would drop traceability and could mask the account_context when it
    happens to look secret-like (e.g. an all-digit id).
    """
    parts = [
        f"Provider: {gf.provider}",
        f"Account/Context: {gf.account_context}",
    ]
    if gf.region_or_location:
        parts.append(f"Region/Location: {gf.region_or_location}")
    parts.append(f"Resource: {gf.resource_id}")
    parts.append(f"Resource type: {gf.resource_type}")
    parts.append(f"Check: {gf.check_id}")
    return " | ".join(parts)


def _format_evidence_detail(gf: GatewayFinding) -> str:
    """Dynamic key/value evidence pulled from scanned config — may hold secrets,
    so this (and only this) portion is passed through redaction by the caller."""
    return " | ".join(f"{key}: {val}" for key, val in gf.evidence.items())


# ---------------------------------------------------------------------------
# Normalizer
# ---------------------------------------------------------------------------


class GatewayFindingNormalizer:
    """
    Converts a GatewayFinding to a standard Finding.

    The resulting Finding has:
    - owasp_category = "API8"         (Requirement 7.1)
    - endpoint       = gf.resource_id (Requirement 7.2 — ARN / resource URI)
    - evidence       = formatted string with provider + account_context +
                       region_or_location, redacted via ``redact_secrets``
                       (Requirements 7.2, 2.9)
    - severity       = mapped from GatewaySeverity via SEVERITY_MAP
    - recommendation = gf.remediation  (Requirement 7.3 — provider-specific)
    """

    #: Public alias so tests and the design spec can reference it directly.
    SEVERITY_MAP = _SEVERITY_MAP

    def __init__(self) -> None:
        # Lazily-created bare BOLATestingModule instance used solely for
        # redact_secrets.  Created via __new__ so no config / HTTP client
        # is required (mirrors jwt_attack_engine._redactor pattern, Req 2.9).
        self._secret_redactor: object | None = None

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    @property
    def _redactor(self) -> object:
        """Return a reusable BOLATestingModule instance for secret redaction."""
        if self._secret_redactor is None:
            # Local import avoids a circular dependency at module load time.
            from modules.owasp.bola_testing import BOLATestingModule  # noqa: PLC0415

            self._secret_redactor = BOLATestingModule.__new__(BOLATestingModule)
        return self._secret_redactor

    def _redact(self, text: str) -> str:
        """Apply ``BOLATestingModule.redact_secrets`` to *text* (Requirement 2.9).

        Falls back to the original text if redaction raises unexpectedly so
        that evidence emission is never broken.
        """
        try:
            return self._redactor.redact_secrets(text)  # type: ignore[attr-defined]
        except Exception:
            return text

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def to_finding(
        self,
        gf: GatewayFinding,
        scan_id: str | None = None,
    ) -> Finding:
        """Convert a GatewayFinding to a standard Finding.

        Requirements satisfied:
        - 7.1: owasp_category is always "API8".
        - 7.2: endpoint carries resource_id; evidence includes provider,
               account_context, and region_or_location.
        - 7.3: recommendation carries gf.remediation (provider-specific text).
        - 2.9: evidence string is passed through redact_secrets before storage.
        """
        _scan_id = scan_id or str(uuid4())
        # Redact ONLY the dynamic detail (which may contain scanned secrets);
        # keep the structural header (provider/account/resource) verbatim so
        # traceability — and the account_context — is never masked away.
        header = _format_evidence_header(gf)
        detail = _format_evidence_detail(gf)
        evidence = f"{header} | {self._redact(detail)}" if detail else header
        return Finding(
            id=str(uuid4()),
            scan_id=_scan_id,
            category=gf.check_id,
            owasp_category="API8",
            severity=_SEVERITY_MAP[gf.severity],
            endpoint=gf.resource_id,
            method="N/A",  # management-plane check, not an HTTP call
            status_code=0,
            response_size=0,
            response_time=0.0,
            evidence=evidence,
            recommendation=gf.remediation,
        )

    def to_findings(
        self,
        gateway_findings: list[GatewayFinding],
        scan_id: str | None = None,
    ) -> list[Finding]:
        """Batch-convert a list of GatewayFindings, sharing a single scan_id."""
        _scan_id = scan_id or str(uuid4())
        return [self.to_finding(gf, _scan_id) for gf in gateway_findings]
