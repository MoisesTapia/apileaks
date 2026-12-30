# SPDX-License-Identifier: Apache-2.0
# Copyright 2024-2026 Moises Tapia
#
# This file is part of APILeaks (https://github.com/MoisesTapia/apileaks),
# an API security testing tool. Licensed under the Apache License, Version
# 2.0; you may not use this file except in compliance with the License. See
# the LICENSE and NOTICE files in the project root for the full terms.

"""
Advanced APILeaks Modules
Advanced discovery and security analysis modules
"""

from .adaptive_throttling import (
    AdaptiveThrottling,
    RateLimitDetector,
    RateLimitInfo,
    RateLimitType,
    ThrottleStrategy,
    UserAgentRotator,
)
from .advanced_discovery_engine import AdvancedDiscoveryEngine
from .cors_analyzer import CORSAnalyzer
from .framework_detector import FrameworkDetector
from .intelligent_waf_system import IntelligentWAFConfig, IntelligentWAFSystem, WAFSystemState
from .security_headers_analyzer import SecurityHeadersAnalyzer
from .subdomain_discovery import SubdomainDiscovery
from .version_fuzzer import VersionFuzzer
from .waf_detector import WAFDetectionResult, WAFDetector, WAFType

__all__ = [
    "SubdomainDiscovery",
    "CORSAnalyzer",
    "SecurityHeadersAnalyzer",
    "FrameworkDetector",
    "VersionFuzzer",
    "AdvancedDiscoveryEngine",
    "WAFDetector",
    "WAFType",
    "WAFDetectionResult",
    "AdaptiveThrottling",
    "RateLimitDetector",
    "UserAgentRotator",
    "ThrottleStrategy",
    "RateLimitType",
    "RateLimitInfo",
    "IntelligentWAFSystem",
    "IntelligentWAFConfig",
    "WAFSystemState",
]
