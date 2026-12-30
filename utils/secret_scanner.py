# SPDX-License-Identifier: Apache-2.0
# Copyright 2024-2026 Moises Tapia
#
# This file is part of APILeaks (https://github.com/MoisesTapia/apileaks),
# an API security testing tool. Licensed under the Apache License, Version
# 2.0; you may not use this file except in compliance with the License. See
# the LICENSE and NOTICE files in the project root for the full terms.

"""
Secret Scanner

Pure, read-only detection of secrets and sensitive data leaked in discovery
responses. The scanner inspects a response's body and headers (already received
by discovery) against a configurable map of named regular expressions and emits
a redacted :class:`SecretFinding` for each match, so leaked API keys, tokens,
and credentials are surfaced as part of discovery (Requirement 30).

This module performs no HTTP I/O: it only inspects content passed to it, which
makes it inherently ``Safe_Mode``-compatible (Requirement 30.5). Matched secret
values are always redacted before being stored on a finding so the full secret
value is never echoed in output (Requirement 30.4).
"""

import re
from collections.abc import Mapping
from dataclasses import dataclass
from re import Pattern

from core.logging import get_logger

logger = get_logger(__name__)


# Default configurable name -> regex map used when no custom patterns are
# supplied (Requirement 30.6). Patterns intentionally favour high-signal,
# well-known secret shapes to limit false positives.
DEFAULT_SECRET_PATTERNS: dict[str, str] = {
    "aws_access_key": r"AKIA[0-9A-Z]{16}",
    "aws_secret_key": r"(?i)aws_secret_access_key\W{0,3}[A-Za-z0-9/+]{40}",
    "gcp_api_key": r"AIza[0-9A-Za-z_-]{35}",
    "google_oauth_token": r"ya29\.[0-9A-Za-z_-]+",
    "github_token": r"gh[pousr]_[0-9A-Za-z]{36,}",
    "slack_token": r"xox[baprs]-[0-9A-Za-z-]{10,}",
    "jwt": r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+",
    "private_key": r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----",
    "bearer_token": r"(?i)bearer\s+[A-Za-z0-9._~+/-]{16,}=*",
    "basic_auth_header": r"(?i)authorization:\s*basic\s+[A-Za-z0-9+/]{8,}=*",
    "generic_api_key": r"(?i)(?:api[_-]?key|secret|token|password|passwd)\W{0,3}[A-Za-z0-9/+]{16,}",
}


@dataclass(frozen=True)
class SecretFinding:
    """A redacted secret detected in a discovery response.

    Tagged to the endpoint whose response contained the match (Requirement
    30.3). The ``redacted`` field holds a masked representation of the matched
    value; the full secret value is never stored (Requirement 30.4).
    """

    endpoint: str
    method: str
    pattern_name: str
    redacted: str


def redact(value: str) -> str:
    """Mask a matched secret so the full value is never echoed.

    Short values are fully masked. Longer values keep a few leading and
    trailing characters as context while masking the middle. In all cases the
    original ``value`` never appears verbatim in the returned string
    (Requirement 30.4).

    Args:
        value: The raw matched secret value.

    Returns:
        A redacted, masked representation of ``value``.
    """
    if value is None:
        return ""

    length = len(value)
    if length == 0:
        return ""

    # For short secrets, reveal nothing to avoid leaking a meaningful fraction.
    if length <= 8:
        return "*" * length

    # For longer secrets, keep a little leading/trailing context but scale it to
    # the length so short-ish secrets never reveal most of their characters
    # (audit D05: a 9-char value previously showed 8 of 9 chars). Reveal at most
    # ``length // 4`` chars per side, capped at 4, so at least half the value is
    # always masked and the middle can never be reconstructed.
    reveal = min(4, length // 4)
    lead = value[:reveal]
    tail = value[-reveal:]
    masked_len = length - 2 * reveal
    return f"{lead}{'*' * masked_len}{tail}"


def _compile_patterns(patterns: Mapping[str, str | Pattern[str]]) -> dict[str, Pattern[str]]:
    """Compile a name -> regex map into a name -> compiled pattern map.

    Accepts either regex strings (as in :data:`DEFAULT_SECRET_PATTERNS`) or
    already-compiled patterns, so callers may pass the default string map
    directly. Invalid regex strings are skipped with a warning rather than
    aborting the whole scan.
    """
    compiled: dict[str, Pattern[str]] = {}
    for name, pattern in patterns.items():
        if isinstance(pattern, str):
            try:
                compiled[name] = re.compile(pattern)
            except re.error as exc:
                logger.warning(
                    "Skipping invalid secret pattern",
                    pattern_name=name,
                    error=str(exc),
                )
        else:
            compiled[name] = pattern
    return compiled


def _dedupe_overlapping(
    matches: list[tuple[int, int, str, str]],
) -> list[tuple[int, int, str, str]]:
    """Collapse overlapping matches in a single scanned text (audit D05).

    A single leaked token often matches several patterns (e.g. ``jwt`` and
    ``generic_api_key``), which previously emitted one finding per pattern for
    the same secret. Treat matches that share any characters as the same leak:
    keep the earliest-starting, longest (most specific/context-rich) match at
    each position and drop the rest.

    Args:
        matches: ``(start, end, pattern_name, value)`` tuples for one text.

    Returns:
        The non-overlapping subset, ordered by position.
    """
    ordered = sorted(matches, key=lambda m: (m[0], -(m[1] - m[0])))
    kept: list[tuple[int, int, str, str]] = []
    covered_until = -1
    for start, end, pattern_name, value in ordered:
        if start >= covered_until:
            kept.append((start, end, pattern_name, value))
            covered_until = end
    return kept


def scan_for_secrets(
    body: str,
    headers: Mapping[str, str],
    patterns: Mapping[str, str | Pattern[str]] = DEFAULT_SECRET_PATTERNS,
    endpoint: str = "",
    method: str = "",
) -> list[SecretFinding]:
    """Scan a discovery response's body and headers for secrets.

    Scans both the response body and response headers against the provided
    ``patterns`` (Requirement 30.2) and emits one redacted :class:`SecretFinding`
    per match, tagged to ``endpoint``/``method`` (Requirements 30.3, 30.4). The
    scan is pure and read-only: it inspects only the content passed in and makes
    no HTTP calls (Requirement 30.5).

    Args:
        body: The response body text to scan.
        headers: The response headers to scan (name -> value).
        patterns: A name -> regex map (regex strings or compiled patterns).
            Defaults to :data:`DEFAULT_SECRET_PATTERNS` (Requirement 30.6).
        endpoint: The endpoint whose response is being scanned.
        method: The HTTP method used for the request.

    Returns:
        A list of redacted :class:`SecretFinding` records, one per match. When
        no pattern matches anywhere, returns ``[]`` (Requirement 30.7).
    """
    compiled = _compile_patterns(patterns)
    findings: list[SecretFinding] = []

    # Build the set of texts to scan: the body plus each header rendered as
    # "Name: value" so header-oriented patterns (e.g. Authorization) match.
    scan_targets: list[str] = []
    if body:
        scan_targets.append(body)
    if headers:
        for header_name, header_value in headers.items():
            scan_targets.append(f"{header_name}: {header_value}")

    # Scan each text independently, then collapse overlapping matches within it
    # so a single leaked token matched by several patterns yields one finding
    # (audit D05).
    for text in scan_targets:
        text_matches = [
            (match.start(), match.end(), pattern_name, match.group(0))
            for pattern_name, compiled_pattern in compiled.items()
            for match in compiled_pattern.finditer(text)
        ]
        for _start, _end, pattern_name, value in _dedupe_overlapping(text_matches):
            findings.append(
                SecretFinding(
                    endpoint=endpoint,
                    method=method,
                    pattern_name=pattern_name,
                    redacted=redact(value),
                )
            )

    if findings:
        logger.info(
            "Secret findings detected in discovery response",
            endpoint=endpoint,
            method=method,
            count=len(findings),
        )

    return findings
