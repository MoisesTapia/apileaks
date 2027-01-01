# SPDX-License-Identifier: Apache-2.0
# Copyright 2024-2026 Moises Tapia
#
# This file is part of APILeaks (https://github.com/MoisesTapia/apileaks),
# an API security testing tool. Licensed under the Apache License, Version
# 2.0; you may not use this file except in compliance with the License. See
# the LICENSE and NOTICE files in the project root for the full terms.

"""OWASP API Security Top 10 per-module testing configuration dataclasses,
plus Actor_Profile / Unauthorized_Endpoint_Assertion models and loaders."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

import yaml

from core.logging import get_logger

if TYPE_CHECKING:
    from utils.spec_import import SpecSchema

logger = get_logger(__name__)


@dataclass
class BOLAConfig:
    """BOLA testing configuration"""

    enabled: bool = True
    id_patterns: list[str] = field(default_factory=lambda: ["sequential", "guid", "uuid"])
    test_contexts: list[str] = field(default_factory=lambda: ["anonymous", "user", "admin"])
    # Upper bound for ownership-aware id enumeration (Requirement 4.2). Bounds the
    # sequential-id range probed by enumeration so it stays well-scoped; defaults
    # to 25 to preserve a modest, safe enumeration window.
    enumeration_bound: int = 25
    # Per-module Safe_Mode flag (Requirement 21.1). Populated by the engine from
    # the global safe_mode setting (subtask 4.2). Defaults to False so existing
    # configs and behavior are unchanged.
    safe_mode: bool = False
    # Advanced BOLA hardening options (Requirement 34). All default to the
    # current read-only behavior so existing YAML configs that omit these fields
    # load unchanged and resolve to safe defaults (Requirement 34.5).
    #   allow_destructive: gate for issuing destructive verbs; off by default (34.2).
    #   destructive_methods: verbs treated as destructive when allow_destructive
    #     is enabled. DELETE is intentionally excluded from the default set (34.2).
    #   enable_composite / enable_id_leakage: opt-in advanced probes, off by
    #     default (34.2).
    #   verb_tampering / parameter_pollution: opt-in tampering techniques, off by
    #     default (34.2).
    #   dry_run: when True, plan destructive actions without issuing them.
    allow_destructive: bool = False
    destructive_methods: set[str] = field(default_factory=lambda: {"PATCH", "PUT"})
    enable_composite: bool = False
    enable_id_leakage: bool = False
    verb_tampering: bool = False
    parameter_pollution: bool = False
    dry_run: bool = False


@dataclass
class AuthTestingConfig:
    """Authentication testing configuration"""

    enabled: bool = True
    jwt_testing: bool = True
    weak_secrets_wordlist: str = "wordlists/jwt_secrets.txt"
    test_logout_invalidation: bool = True
    # Operator-supplied public key material used for the JWT algorithm-confusion
    # attack (Requirement 6.1). When provided, it is preferred over fetching a
    # JWKS. Defaults to None so no placeholder key is ever used.
    public_key_material: str | None = None
    # JWKS endpoint URL used to fetch RSA public key material for algorithm
    # confusion when no key material is supplied directly (Requirement 6.2).
    jwks_url: str | None = None
    # Known signing secret used to construct a validly-signed-but-expired token
    # for expiration testing (Requirement 8.1). Defaults to None so the test is
    # skipped (and logged) when no signing key is known.
    signing_secret: str | None = None
    # Per-module Safe_Mode flag (Requirement 21.1). Populated by the engine from
    # the global safe_mode setting (subtask 4.2). Defaults to False.
    safe_mode: bool = False
    # Advanced authentication hardening options (Requirements 46.1, 26.1, 26.3).
    # Every default below preserves the current behavior: no aggressive or
    # state-changing probes run, and no operator-input-driven probes are issued.
    # Existing YAML configs that omit these fields load unchanged and resolve to
    # these safe defaults.
    #   allow_aggressive: opt-in gate for aggressive probes (e.g. rate-limit /
    #     revocation-race testing); off by default (26.1).
    #   allow_destructive: opt-in gate for state-changing probes; off by
    #     default (26.1).
    #   rate_limit_attempts: number of attempts used by rate-limit probes when
    #     aggressive testing is enabled.
    #   revocation_race_requests: number of concurrent requests used by
    #     token-revocation race probes when aggressive testing is enabled.
    #   benign_username: operator-supplied benign account username used by
    #     input-driven probes; None means no such probe runs (26.3).
    #   mfa_flow_inputs / oauth_flow_inputs: operator-supplied flow inputs for
    #     MFA / OAuth probes; None means those probes are skipped (26.3).
    #   reset_token_samples / reset_token_known_inputs: operator-supplied
    #     password-reset token samples / known inputs; None means reset-token
    #     analysis is skipped (26.3).
    allow_aggressive: bool = False
    allow_destructive: bool = False
    rate_limit_attempts: int = 10
    revocation_race_requests: int = 8
    benign_username: str | None = None
    mfa_flow_inputs: dict | None = None
    oauth_flow_inputs: dict | None = None
    reset_token_samples: list[str] | None = None
    reset_token_known_inputs: list[str] | None = None
    # JWT-complement hardening options (Requirements 59.1, 62.1, 67.3, 26.3).
    # All defaults preserve existing behavior so YAML configs that omit these
    # fields load unchanged and resolve to these safe, opt-in defaults.
    #   token_lifetime_threshold: upper bound (in seconds) above which a JWT
    #     lifetime is treated as excessively long (Requirement 59.1). Defaults
    #     to 3600 (one hour).
    #   ecdsa_algorithms: ECDSA algorithms considered when analyzing ES-signed
    #     tokens (Requirement 62.1). Defaults to the standard ES256/ES384/ES512.
    #   canary_value: operator-supplied canary string used by input-driven
    #     probes; None means no canary-based probe runs (Requirement 67.3, 26.3).
    token_lifetime_threshold: int = 3600
    ecdsa_algorithms: list[str] = field(default_factory=lambda: ["ES256", "ES384", "ES512"])
    canary_value: str | None = None
    # -------------------------------------------------------------------
    # OTP / MFA brute-force fields (Levels 2 & Expert).
    # All default to None / 0 so existing configs load unchanged.
    # -------------------------------------------------------------------
    # URL of the OTP/MFA verification endpoint (e.g. /api/v1/auth/otp/verify).
    # Required for OTP brute-force and OTP race-condition probes.
    otp_endpoint: str | None = None
    # Number of digits in the OTP code (4 or 6 are the most common).
    otp_digits: int = 6
    # JSON field name carrying the OTP code in the verification request body.
    otp_field: str = "otp"
    # Session / provisional token field name sent alongside the OTP code.
    otp_session_field: str = "session_token"
    # Operator-supplied provisional/session token obtained before the OTP step.
    otp_session_token: str | None = None
    # Number of parallel goroutines for the OTP race-condition probe.
    otp_race_concurrency: int = 50
    # Additional fixed fields merged into the OTP request body (e.g.
    # {"Email": "...", "NewPassword": "..."}). Lets the OTP probe target
    # password-reset flows that need more than just the OTP + session token.
    otp_extra_fields: dict[str, str] | None = None
    # Success detection for the OTP probe (overrides the default 2xx rule):
    #   otp_success_match -> regex in body marks the OTP as correct.
    #   otp_failure_match -> regex whose ABSENCE marks the OTP as correct.
    #   otp_filter_size   -> response byte size treated as FAILURE (ffuf -fs);
    #                        any other size is treated as success.
    otp_success_match: str | None = None
    otp_failure_match: str | None = None
    otp_filter_size: int | None = None
    # When True, enumerate the FULL OTP space (10**digits) instead of stopping at
    # rate_limit_attempts. Use for real cracking of unprotected OTP endpoints.
    otp_exhaustive: bool = False
    # -------------------------------------------------------------------
    # Password-spraying fields (Level 3 Advanced).
    # -------------------------------------------------------------------
    # Path to a file containing one username / email per line.
    users_wordlist: str | None = None
    # Single password to spray across all usernames.
    spray_password: str | None = None
    # Maximum requests per spray batch before a pause (safety bound).
    spray_batch_size: int = 50
    # Field names for username and password in the login request.
    login_username_field: str = "username"
    login_password_field: str = "password"
    # Explicit login endpoint URL. When set, the password-spray probe targets
    # this URL directly instead of relying on auto-detection from the discovered
    # endpoints (which only recognizes POST/PUT routes matching known login
    # path patterns like /login or /signin).
    login_endpoint: str | None = None
    # How credentials are transmitted to the login endpoint for the spray probe:
    #   "json"  -> JSON body (default): {"username": ..., "password": ...}
    #   "form"  -> application/x-www-form-urlencoded body
    #   "query" -> appended to the URL query string (for GET-style login APIs)
    #   "xml"   -> application/xml body
    login_send_mode: str = "json"
    # HTTP method used for spray login requests. Defaults to POST; use GET for
    # query-string login APIs such as users.php?username=..&password=..
    login_method: str = "POST"
    # -------------------------------------------------------------------
    # Password brute-force fields (Level 3 Advanced): the inverse of spraying,
    # one fixed username tried against a list of candidate passwords.
    # -------------------------------------------------------------------
    # Fixed username/email to brute-force.
    brute_username: str | None = None
    # Path to a file containing one candidate password per line.
    passwords_wordlist: str | None = None
    # Maximum passwords attempted in one brute-force run (safety bound).
    brute_batch_size: int = 100
    # -------------------------------------------------------------------
    # Success-detection fields (shared by spray / brute-force probes).
    # By default success is a 2xx status code. These let the operator define
    # success from the RESPONSE BODY/STATUS, needed for APIs that return 200
    # for both valid and invalid logins (e.g. PHP APIs) or for SQLi payloads.
    # -------------------------------------------------------------------
    # Regex searched in the response body; a match marks the attempt as success.
    success_match: str | None = None
    # Regex searched in the response body; its ABSENCE marks success (the string
    # is the known failure marker, e.g. "Invalid credentials").
    failure_match: str | None = None
    # Explicit set of HTTP status codes that count as success (e.g. {200, 302}).
    # When None, the default 2xx rule applies.
    success_status_codes: list[int] | None = None
    # -------------------------------------------------------------------
    # IP-rotation / header-injection fields (Level 3 Advanced).
    # -------------------------------------------------------------------
    # Number of requests per IP-rotation burst.
    ip_rotation_burst: int = 15
    # Extra override headers to test beyond the built-in list.
    extra_ip_headers: list[str] = field(default_factory=list)
    # -------------------------------------------------------------------
    # Timing / Content-Length oracle fields (Expert level).
    # -------------------------------------------------------------------
    # Number of baseline samples per valid/invalid username for timing oracle.
    timing_samples: int = 10
    # Minimum timing difference (seconds) to classify as a timing leak.
    timing_threshold: float = 0.05


@dataclass
class PropertyTestingConfig:
    """Property level authorization testing configuration"""

    enabled: bool = True
    sensitive_fields: list[str] = field(
        default_factory=lambda: ["password", "api_key", "secret", "token", "ssn", "credit_card"]
    )
    mass_assignment_fields: list[str] = field(
        default_factory=lambda: ["is_admin", "role", "permissions", "user_id"]
    )
    # Per-module Safe_Mode flag (Requirement 21.1). Populated by the engine from
    # the global safe_mode setting (subtask 4.2). Defaults to False.
    safe_mode: bool = False


@dataclass
class ResourceTestingConfig:
    """Resource consumption testing configuration"""

    enabled: bool = True
    burst_size: int = 100
    large_payload_sizes: list[int] = field(default_factory=lambda: [1024 * 1024, 10 * 1024 * 1024])
    json_depth_limit: int = 1000
    # Per-module Safe_Mode flag (Requirement 21.1). Populated by the engine from
    # the global safe_mode setting (subtask 4.2). Defaults to False so existing
    # configs and behavior are unchanged.
    safe_mode: bool = False


@dataclass
class FunctionAuthConfig:
    """Function level authorization testing configuration (OWASP API5)."""

    enabled: bool = True
    # Known administrative URL path prefixes to probe with low-privilege tokens.
    admin_endpoints: list[str] = field(
        default_factory=lambda: ["/admin", "/api/admin", "/management", "/dashboard"]
    )
    # HTTP methods treated as privileged for verb-tampering probes.
    dangerous_methods: list[str] = field(default_factory=lambda: ["DELETE", "PUT", "PATCH"])
    # -----------------------------------------------------------------------
    # Multi-token / grey-box BFLA fields (Levels 1-4).
    # -----------------------------------------------------------------------
    # Safe_Mode: when True only read-only (GET/HEAD/OPTIONS) probes are issued.
    safe_mode: bool = False
    # Opt-in for state-changing (destructive) replay probes (PUT/POST/DELETE).
    # When False only GET replays are issued against discovered admin endpoints.
    allow_destructive: bool = False
    # -----------------------------------------------------------------------
    # Level 3 – Mass-assignment role injection.
    # JSON field names and values tried as privilege-escalation payloads.
    # -----------------------------------------------------------------------
    role_fields: list[str] = field(
        default_factory=lambda: [
            "role",
            "roles",
            "user_role",
            "userRole",
            "user_type",
            "userType",
            "is_admin",
            "isAdmin",
            "admin",
            "privilege",
            "access_level",
            "accessLevel",
            "permission",
            "permissions",
        ]
    )
    role_values: list[str] = field(
        default_factory=lambda: [
            "admin",
            "administrator",
            "ADMIN",
            "SUPER_ADMIN",
            "superadmin",
            "root",
            "owner",
            "manager",
        ]
    )
    # -----------------------------------------------------------------------
    # Level 4 – API version downgrade.
    # Version strings to try when downgrading discovered versioned endpoints.
    # -----------------------------------------------------------------------
    api_versions: list[str] = field(
        default_factory=lambda: [
            "v1",
            "v2",
            "v3",
            "v4",
            "v0",
        ]
    )
    # -----------------------------------------------------------------------
    # Output – persist BFLA matrix to a JSON file for downstream analysis.
    # -----------------------------------------------------------------------
    bfla_output_file: str | None = None


@dataclass
class SSRFConfig:
    """SSRF testing configuration"""

    enabled: bool = True
    internal_targets: list[str] = field(
        default_factory=lambda: [
            "127.0.0.1",
            "localhost",
            "169.254.169.254",
            "metadata.google.internal",
        ]
    )
    file_protocols: list[str] = field(default_factory=lambda: ["file://", "ftp://"])

    # Expanded fields (Requirement 1.1–1.7)
    # Authoritative safe-mode flag — replaces getattr fallbacks (Req 1.1, 10.6).
    safe_mode: bool = False
    # OOB callback listener URL for blind SSRF detection (Req 1.2).
    callback_url: str | None = None
    # --- OAST (out-of-band) blind-SSRF confirmation -----------------------
    # When True, the SSRF module registers an Interactsh collaborator session,
    # injects unique per-payload subdomains, and polls for real DNS/HTTP
    # callbacks — turning heuristic SSRF_BLIND into confirmed SSRF_BLIND_CONFIRMED.
    oast_enabled: bool = False
    # Collaborator hostname. None → default public server (oast.pro). Set to a
    # self-hosted Interactsh host for private infrastructure.
    oast_server: str | None = None
    # Optional Authorization token for an authenticated self-hosted collaborator.
    oast_token: str | None = None
    # Opt-in OAST out-of-band vectors beyond blind SSRF (require --oast).
    # oast_xxe injects XML external-entity payloads; oast_cmdi injects OS
    # command-injection payloads; oast_ssti injects server-side template
    # injection payloads — all confirmed via a collaborator callout.
    oast_xxe: bool = False
    oast_cmdi: bool = False
    oast_ssti: bool = False
    # Extra internal hosts/IPs to probe in addition to internal_targets (Req 1.3).
    additional_internal_targets: list[str] = field(default_factory=list)
    # Extra URL schemes to test in addition to file_protocols (Req 1.4).
    additional_schemes: list[str] = field(default_factory=list)
    # Gate for internal port-scanning probes (Req 1.5).
    allow_port_scan: bool = False
    # Ports to probe when allow_port_scan is True (Req 1.6).
    scan_ports: list[int] = field(
        default_factory=lambda: [22, 80, 443, 8080, 8443, 3306, 5432, 6379, 27017]
    )
    # When True, IP-encoding bypass payloads (decimal, octal, hex, IPv6) are
    # generated and injected alongside the plain internal targets (Req 1.7).
    bypass_encodings: bool = True
    # When True, SSRF payloads are injected into JSON request body fields on
    # POST/PUT/PATCH endpoints (Req 1.4, 3.1–3.5).
    body_injection: bool = False
    # HTTP methods to use for body injection probes. When non-empty, body
    # injection is attempted with each of these methods regardless of the
    # method the discovery engine recorded for the endpoint. This lets the
    # operator force POST/PUT/PATCH body probes even when the endpoint was
    # discovered via GET. Defaults to empty list (use the endpoint's own method).
    body_injection_methods: list[str] = field(default_factory=list)
    # --- Import source fields (--burp-xml / --har / --ssrf-body-field) ----
    # Path to a Burp Suite XML Proxy-History export file.
    burp_xml_path: str | None = None
    # Path to a HAR (HTTP Archive) JSON file.
    har_path: str | None = None
    # Explicit body field names to always probe (merged with auto-detection).
    extra_body_fields: list[str] = field(default_factory=list)
    # --- Response filtering -----------------------------------------------
    # When True, only emit a finding when a known internal-target signature is
    # matched in the response body. Plain 2xx responses without a signature are
    # suppressed. Use this to eliminate false positives on APIs that return 200
    # for any URL parameter regardless of what was fetched.
    require_signature: bool = False
    # HTTP status codes considered a "success hit" for SSRF_INTERNAL_ACCESS
    # detection (in addition to signature matches). Defaults to the 2xx range.
    # Set to a narrower list (e.g. [200]) to reduce noise on APIs that return
    # other 2xx codes normally.
    success_status_codes: list[int] = field(default_factory=lambda: list(range(200, 300)))


@dataclass
class MultiStepFlow:
    """Definition of a multi-step business flow (ordered sequence of endpoints).

    Each entry in ``steps`` is a dict with at least ``method`` and ``path``
    keys (e.g. ``{"method": "POST", "path": "/cart/add"}``). The module will
    execute the steps in order and detect whether the complete sequence can be
    repeated without any rate-limiting or anti-automation control.
    """

    name: str = "unnamed_flow"
    steps: list[dict] = field(default_factory=list)


@dataclass
class BusinessFlowConfig:
    """Business flow (unrestricted access to sensitive flows) testing configuration"""

    enabled: bool = True
    sensitive_flow_patterns: list[str] = field(
        default_factory=lambda: [
            "/checkout",
            "/purchase",
            "/order",
            "/transfer",
            "/register",
            "/coupon",
            "/payment",
            "/booking",
            "/reserve",
            "/redeem",
            "/vote",
            "/referral",
            "/invite",
            "/subscribe",
        ]
    )
    repetition_limit: int = 50
    # Detector 2: quota / resource decrement check.
    # When True the module compares the 1st and Nth response for a field that
    # should decrease (stock, seats, credits, quota, remaining, balance, count).
    # If the value does not change across N repetitions it emits
    # BUSINESS_FLOW_QUOTA_NOT_ENFORCED.
    check_quota_decrement: bool = True
    quota_fields: list[str] = field(
        default_factory=lambda: [
            "stock",
            "quantity",
            "remaining",
            "available",
            "count",
            "seats",
            "quota",
            "credits",
            "balance",
            "limit",
        ]
    )
    # Detector 3: multi-step flow sequences.
    # Each MultiStepFlow defines an ordered list of requests that together
    # constitute a sensitive business transaction. The module runs each sequence
    # repetition_limit times and reports BUSINESS_FLOW_MULTI_STEP_BYPASS when
    # the full sequence completes without any control.
    multi_step_flows: list = field(default_factory=list)  # list[MultiStepFlow]
    # Delay (ms) between repetitions — 0 means no delay (full automation).
    # Used to surface timing-based controls (e.g. "max 1 request per second").
    inter_request_delay_ms: int = 0
    # Per-module Safe_Mode flag (Requirement 21.1). Populated by the engine from
    # the global safe_mode setting (subtask 4.2). Defaults to False so existing
    # configs and behavior are unchanged.
    safe_mode: bool = False


@dataclass
class SecurityMisconfigConfig:
    """Security misconfiguration testing configuration"""

    enabled: bool = True
    required_headers: list[str] = field(
        default_factory=lambda: [
            "Strict-Transport-Security",
            "X-Content-Type-Options",
            "X-Frame-Options",
            "Content-Security-Policy",
        ]
    )
    # Per-module Safe_Mode flag (Requirement 21.1). Populated by the engine from
    # the global safe_mode setting (subtask 4.2). Defaults to False so existing
    # configs and behavior are unchanged.
    safe_mode: bool = False


@dataclass
class InventoryConfig:
    """Improper inventory management testing configuration"""

    enabled: bool = True
    detect_deprecated: bool = True
    # Per-module Safe_Mode flag (Requirement 21.1). Populated by the engine from
    # the global safe_mode setting (subtask 4.2). Defaults to False so existing
    # configs and behavior are unchanged.
    safe_mode: bool = False


@dataclass
class UnsafeConsumptionConfig:
    """Unsafe consumption of APIs testing configuration"""

    enabled: bool = True
    upstream_indicators: list[str] = field(
        default_factory=lambda: ["proxy", "upstream", "external", "aggregate"]
    )
    malformed_payloads: list[str] = field(
        default_factory=lambda: ['{"__proto__":{}}', "<script>", "' OR 1=1--", "\u0000"]
    )
    # Redirect-following detection (OWASP API10 Scenario #2): probe upstream
    # endpoints with a synthetic redirect target and detect whether the API
    # blindly follows it.  ``check_redirects`` enables the probe;
    # ``redirect_test_url`` is the URL injected as the Location target (should
    # point to an attacker-controlled or OOB listener in real scans).
    check_redirects: bool = True
    redirect_test_url: str = "http://169.254.169.254/latest/meta-data/"
    # Cleartext-channel detection (OWASP API10 vector 3): flag endpoints whose
    # URL starts with ``http://`` — the API is integrating with an upstream
    # service over an unencrypted channel.
    check_cleartext_upstream: bool = True
    # Per-module Safe_Mode flag (Requirement 21.1). Populated by the engine from
    # the global safe_mode setting (subtask 4.2). Defaults to False so existing
    # configs and behavior are unchanged.
    safe_mode: bool = False


@dataclass
class ParameterPollutionConfig:
    """HTTP Parameter Pollution testing configuration.

    ``burp_xml_path``/``har_path`` reuse the exact same importers as
    ``SSRFConfig`` (``utils/import_sources.py``'s ``BurpXmlImporter``/
    ``HarImporter``) so a Burp Suite or Caido (via HAR) capture can drive this
    module's probes too, not just SSRF's.
    """

    enabled: bool = True
    safe_mode: bool = False
    burp_xml_path: str | None = None
    har_path: str | None = None
    max_candidates: int = 40


@dataclass
class SpecDrivenTestingConfig:
    """Spec-driven (OpenAPI/Swagger) contract-enforcement testing configuration."""

    enabled: bool = True
    safe_mode: bool = False
    max_operations: int = 30


@dataclass
class OWASPConfig:
    """OWASP testing configuration"""

    enabled_modules: list[str] = field(
        default_factory=lambda: [
            "bola",
            "auth",
            "property",
            "resource",
            "function_auth",
            "ssrf",
            "business_flow",
            "security_misconfig",
            "inventory",
            "unsafe_consumption",
            "parameter_pollution",
            "spec_driven_testing",
        ]
    )
    bola_testing: BOLAConfig = field(default_factory=BOLAConfig)
    auth_testing: AuthTestingConfig = field(default_factory=AuthTestingConfig)
    property_testing: PropertyTestingConfig = field(default_factory=PropertyTestingConfig)
    resource_testing: ResourceTestingConfig = field(default_factory=ResourceTestingConfig)
    function_auth_testing: FunctionAuthConfig = field(default_factory=FunctionAuthConfig)
    ssrf_testing: SSRFConfig = field(default_factory=SSRFConfig)
    business_flow_testing: BusinessFlowConfig = field(default_factory=BusinessFlowConfig)
    security_misconfig_testing: SecurityMisconfigConfig = field(
        default_factory=SecurityMisconfigConfig
    )
    inventory_testing: InventoryConfig = field(default_factory=InventoryConfig)
    unsafe_consumption_testing: UnsafeConsumptionConfig = field(
        default_factory=UnsafeConsumptionConfig
    )
    parameter_pollution_testing: ParameterPollutionConfig = field(
        default_factory=ParameterPollutionConfig
    )
    spec_driven_testing: SpecDrivenTestingConfig = field(default_factory=SpecDrivenTestingConfig)
    # Optional Spec_Schema merged from the repeatable ``--openapi`` / ``--postman``
    # sources supplied to the ``full`` command (Requirement 49.2). Defaults to
    # ``None`` and is NOT sourced from YAML by ``_build_owasp_config``, so
    # existing configuration files load unchanged (Requirement 49.3). The CLI
    # attaches the merged schema post-load so the OWASP modules can test the
    # declared Spec_Operations in addition to discovered endpoints.
    spec_schema: SpecSchema | None = None


@dataclass
class ActorProfile:
    """Per-identity typed inputs keyed by endpoint (Requirement 54.1).

    An Actor_Profile carries the realistic per-actor inputs a specific
    :class:`AuthContext` should use when the OWASP modules issue requests under
    that identity, in addition to the token carried by ``--auth-context``. Both
    maps are keyed by endpoint (path) so a module can look up the values for the
    endpoint it is about to request:

    - ``query``: ``endpoint -> {param: value}`` query-string values.
    - ``body``:  ``endpoint -> {field: value}`` request-body values.

    Consumption (merging the values into requests) is handled by subtask 47.2;
    this model and its loader only make the inputs available.
    """

    context_name: str  # matches AuthContext.name
    query: dict[str, dict[str, Any]] = field(default_factory=dict)  # endpoint -> {param: value}
    body: dict[str, dict[str, Any]] = field(default_factory=dict)  # endpoint -> {field: value}


def load_actor_profiles(source: str) -> dict[str, ActorProfile]:
    """Parse a JSON/YAML Actor_Profile source into ``{context_name: ActorProfile}``.

    The source is a JSON or YAML document (dispatched on the file suffix, with a
    JSON-then-YAML fallback for unrecognized suffixes) whose top level maps each
    Auth_Context name to a profile object carrying optional ``query`` and
    ``body`` maps (Requirement 54.1)::

        {
          "alice": {
            "query": {"/api/orders": {"tenant": "acme"}},
            "body":  {"/api/orders": {"owner": "alice"}}
          },
          "bob": {"body": {"/api/orders": {"owner": "bob"}}}
        }

    Returns a mapping keyed by ``context_name`` so the CLI can attach each
    profile to the matching :class:`AuthContext`.

    Raises a descriptive :class:`ValueError` that names the offending ``source``
    whenever the file is missing, cannot be parsed, or is not shaped as
    described, so the caller can abort BEFORE any request is issued
    (Requirement 54.5).
    """
    profile_file = Path(source)
    if not profile_file.exists():
        raise ValueError(f"Actor profile source '{source}' does not exist")

    try:
        raw_text = profile_file.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"Actor profile source '{source}' cannot be read: {exc}") from exc

    suffix = profile_file.suffix.lower()
    try:
        if suffix in (".yaml", ".yml"):
            data = yaml.safe_load(raw_text)
        elif suffix == ".json":
            data = json.loads(raw_text)
        else:
            # Unknown/absent suffix: try JSON first (a strict subset of YAML),
            # then fall back to YAML so both formats are accepted.
            try:
                data = json.loads(raw_text)
            except json.JSONDecodeError:
                data = yaml.safe_load(raw_text)
    except (yaml.YAMLError, json.JSONDecodeError) as exc:
        raise ValueError(f"Actor profile source '{source}' could not be parsed: {exc}") from exc

    if data is None:
        raise ValueError(
            f"Actor profile source '{source}' is empty; expected a mapping of "
            f"context name to a profile with optional 'query'/'body' maps"
        )
    if not isinstance(data, dict):
        raise ValueError(
            f"Actor profile source '{source}' must be a mapping of context name "
            f"to a profile object (got {type(data).__name__})"
        )

    profiles: dict[str, ActorProfile] = {}
    for context_name, profile_data in data.items():
        if not isinstance(context_name, str):
            raise ValueError(
                f"Actor profile source '{source}' has a non-string context name: {context_name!r}"
            )
        if not isinstance(profile_data, dict):
            raise ValueError(
                f"Actor profile source '{source}' entry for context "
                f"'{context_name}' must be a mapping with optional 'query'/'body' "
                f"maps (got {type(profile_data).__name__})"
            )

        query = profile_data.get("query", {}) or {}
        body = profile_data.get("body", {}) or {}
        for section_name, section in (("query", query), ("body", body)):
            if not isinstance(section, dict):
                raise ValueError(
                    f"Actor profile source '{source}' '{section_name}' for context "
                    f"'{context_name}' must map an endpoint to a {{name: value}} "
                    f"object (got {type(section).__name__})"
                )
            for endpoint, values in section.items():
                if not isinstance(values, dict):
                    raise ValueError(
                        f"Actor profile source '{source}' '{section_name}' for "
                        f"context '{context_name}' endpoint '{endpoint}' must be a "
                        f"{{name: value}} object (got {type(values).__name__})"
                    )

        profiles[context_name] = ActorProfile(
            context_name=context_name,
            query=query,
            body=body,
        )

    return profiles


@dataclass
class UnauthorizedEndpointAssertion:
    """Operator-declared expectation that a set of endpoints are forbidden for
    an identity (Requirement 55.1).

    An Unauthorized_Endpoint_Assertion is scoped to a specific
    :class:`AuthContext` (by ``context_name``) and declares one or more endpoint
    ``patterns`` (regular expressions) that SHOULD be forbidden for that
    identity. The relevant OWASP module later calibrates whether the context is
    actually granted access to a matching endpoint and, if so, reports a
    broken-access-control finding (Requirement 55.2); evaluation is handled by a
    later subtask, this model and its loader only make the assertions available.
    """

    context_name: str  # matches AuthContext.name
    patterns: list[str] = field(default_factory=list)  # endpoint regular expressions


def load_unauthorized_assertions(source: str) -> dict[str, list[re.Pattern]]:
    """Parse an Unauthorized_Endpoint_Assertion source into per-context patterns.

    The source is a JSON or YAML document (dispatched on the file suffix, with a
    JSON-then-YAML fallback for unrecognized suffixes) whose top level maps each
    Auth_Context name to one or more endpoint-pattern regular expressions
    (Requirement 55.1)::

        {
          "alice": ["^/admin", "/api/secret/.*"],
          "bob":   ["^/internal/"]
        }

    A single string is accepted as shorthand for a one-element list. Returns a
    mapping keyed by ``context_name`` to the list of COMPILED regex patterns so
    the CLI can attach the assertions to the matching :class:`AuthContext` and
    the OWASP modules can match endpoints directly.

    Raises a descriptive :class:`ValueError` that names the offending ``source``
    whenever the file is missing, cannot be parsed, is not shaped as described,
    or contains a pattern that fails to compile, so the caller can abort BEFORE
    any request is issued (consistent with Requirement 54.5 and Requirement
    55.1).
    """
    assertion_file = Path(source)
    if not assertion_file.exists():
        raise ValueError(f"Unauthorized assertion source '{source}' does not exist")

    try:
        raw_text = assertion_file.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"Unauthorized assertion source '{source}' cannot be read: {exc}") from exc

    suffix = assertion_file.suffix.lower()
    try:
        if suffix in (".yaml", ".yml"):
            data = yaml.safe_load(raw_text)
        elif suffix == ".json":
            data = json.loads(raw_text)
        else:
            # Unknown/absent suffix: try JSON first (a strict subset of YAML),
            # then fall back to YAML so both formats are accepted.
            try:
                data = json.loads(raw_text)
            except json.JSONDecodeError:
                data = yaml.safe_load(raw_text)
    except (yaml.YAMLError, json.JSONDecodeError) as exc:
        raise ValueError(
            f"Unauthorized assertion source '{source}' could not be parsed: {exc}"
        ) from exc

    if data is None:
        raise ValueError(
            f"Unauthorized assertion source '{source}' is empty; expected a "
            f"mapping of context name to a list of endpoint pattern regular "
            f"expressions"
        )
    if not isinstance(data, dict):
        raise ValueError(
            f"Unauthorized assertion source '{source}' must be a mapping of "
            f"context name to endpoint pattern regular expressions "
            f"(got {type(data).__name__})"
        )

    assertions: dict[str, list[re.Pattern]] = {}
    for context_name, raw_patterns in data.items():
        if not isinstance(context_name, str):
            raise ValueError(
                f"Unauthorized assertion source '{source}' has a non-string "
                f"context name: {context_name!r}"
            )

        # A single string is shorthand for a one-element pattern list.
        if isinstance(raw_patterns, str):
            pattern_list = [raw_patterns]
        elif isinstance(raw_patterns, list):
            pattern_list = raw_patterns
        else:
            raise ValueError(
                f"Unauthorized assertion source '{source}' entry for context "
                f"'{context_name}' must be a string or a list of endpoint "
                f"pattern regular expressions (got {type(raw_patterns).__name__})"
            )

        compiled: list[re.Pattern] = []
        for pattern in pattern_list:
            if not isinstance(pattern, str):
                raise ValueError(
                    f"Unauthorized assertion source '{source}' pattern for "
                    f"context '{context_name}' must be a string (got "
                    f"{type(pattern).__name__})"
                )
            try:
                compiled.append(re.compile(pattern))
            except re.error as exc:
                raise ValueError(
                    f"Unauthorized assertion source '{source}' has an invalid "
                    f"regular expression for context '{context_name}': "
                    f"{pattern!r} ({exc})"
                ) from exc

        assertions[context_name] = compiled

    return assertions
