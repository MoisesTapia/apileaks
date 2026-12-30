# SPDX-License-Identifier: Apache-2.0
# Copyright 2024-2026 Moises Tapia
#
# This file is part of APILeaks (https://github.com/MoisesTapia/apileaks),
# an API security testing tool. Licensed under the Apache License, Version
# 2.0; you may not use this file except in compliance with the License. See
# the LICENSE and NOTICE files in the project root for the full terms.

"""Operational/runtime configuration dataclasses: target, rate limiting,
reporting, advanced discovery, CI/CD integration, HTTP output."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class TargetConfig:
    """Target configuration"""

    base_url: str
    api_version: str | None = None
    default_method: str = "GET"
    timeout: int = 10
    verify_ssl: bool = True


@dataclass
class RateLimitConfig:
    """Rate limiting configuration"""

    requests_per_second: int = 10
    burst_size: int = 20
    adaptive: bool = True
    respect_retry_after: bool = True
    backoff_factor: float = 2.0


@dataclass
class ReportConfig:
    """Report generation configuration"""

    formats: list[str] = field(default_factory=lambda: ["json", "html", "txt"])
    output_dir: str = "reports"
    output_filename: str | None = None
    include_screenshots: bool = False
    template_dir: str = "templates"


@dataclass
class AdvancedDiscoveryConfig:
    """Advanced discovery configuration"""

    enabled: bool = True

    # Framework Detection Configuration
    framework_detection: dict[str, Any] = field(
        default_factory=lambda: {
            "enabled": False,
            "adapt_payloads": True,
            "test_framework_endpoints": True,
            "max_error_requests": 5,
            "timeout": 10.0,
            "confidence_threshold": 0.6,
        }
    )

    # Version Fuzzing Configuration
    version_fuzzing: dict[str, Any] = field(
        default_factory=lambda: {
            "enabled": False,
            "version_patterns": [
                "/v1",
                "/v2",
                "/v3",
                "/v4",
                "/v5",
                "/api/v1",
                "/api/v2",
                "/api/v3",
                "/api/v4",
                "/api/v5",
                "/api/1",
                "/api/2",
                "/api/3",
                "/1",
                "/2",
                "/3",
            ],
            "test_endpoints": ["/", "/health", "/status", "/info", "/docs"],
            "max_concurrent_requests": 5,
            "timeout": 10.0,
            "compare_endpoints": True,
            "detect_deprecated": True,
        }
    )

    # Legacy subdomain discovery (kept for backward compatibility)
    subdomain_discovery: bool = True
    cors_analysis: bool = True
    security_headers: bool = True
    subdomain_wordlist: list[str] = field(
        default_factory=lambda: [
            "api",
            "dev",
            "staging",
            "test",
            "qa",
            "uat",
            "prod",
            "production",
            "www",
            "admin",
            "management",
            "dashboard",
            "portal",
            "app",
            "mobile",
            "v1",
            "v2",
            "v3",
            "beta",
            "alpha",
            "demo",
            "sandbox",
            "internal",
        ]
    )
    cors_test_origins: list[str] = field(
        default_factory=lambda: [
            "https://evil.com",
            "https://attacker.com",
            "http://localhost:3000",
            "https://example.com",
            "null",
            "*",
        ]
    )
    max_concurrent: int = 10
    timeout: float = 10.0

    # WAF detection / evasion configuration
    waf_detection: dict[str, Any] = field(
        default_factory=lambda: {
            "enabled": False,
            "adaptive_throttling": True,
            "evasion_techniques": True,
        }
    )

    # Payload encoding / obfuscation configuration
    payload_encoding: dict[str, Any] = field(
        default_factory=lambda: {
            "enabled": False,
            "encodings": ["url", "base64", "html", "unicode"],
            "obfuscation_techniques": ["case_variation", "mutation"],
        }
    )


@dataclass
class CICDIntegrationConfig:
    """CI/CD integration configuration"""

    enabled: bool = False
    fail_on_severity: str = "critical"  # critical, high, medium, low
    generate_artifacts: bool = True
    exit_codes: dict[str, int] = field(
        default_factory=lambda: {"critical": 2, "high": 1, "medium": 0, "low": 0}
    )
    artifact_formats: list[str] = field(default_factory=lambda: ["json", "xml"])


@dataclass
class HTTPOutputConfig:
    """HTTP output configuration"""

    # Allowlist: when set, ONLY these status codes are printed.
    status_code_filter: list[int] | None = None
    # Denylist: when set, these status codes are hidden from the HTTP request log
    # (e.g. [400, 404] or an expanded 4xx/5xx class). Applied after the allowlist.
    hide_status_codes: list[int] | None = None
