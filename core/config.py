# SPDX-License-Identifier: Apache-2.0
# Copyright 2024-2026 Moises Tapia
#
# This file is part of APILeaks (https://github.com/MoisesTapia/apileaks),
# an API security testing tool. Licensed under the Apache License, Version
# 2.0; you may not use this file except in compliance with the License. See
# the LICENSE and NOTICE files in the project root for the full terms.

"""
APILeaks Configuration Manager
Handles YAML/JSON configuration loading, validation, and CLI overrides.

The configuration dataclasses live in domain modules (config_base,
config_fuzzing, config_owasp, config_auth, config_runtime, config_cloud) and
are re-exported here so ``from core.config import X`` keeps working for all
existing callers (audit C05). This module keeps the aggregate APILeakConfig
and the ConfigurationManager that loads/validates/overrides config.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field, fields, is_dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

import yaml

from core.config_auth import AuthConfig, AuthContext
from core.config_base import (
    AuthType,
    Severity,
    _default_secret_patterns,
    _looks_like_env_var_ref,
)
from core.config_cloud import CloudAuditConfig, SecretScanConfig
from core.config_fuzzing import (
    EndpointFuzzingConfig,
    FuzzingConfig,
    HeaderFuzzingConfig,
    HitConfirmationConfig,
    ParameterFuzzingConfig,
)
from core.config_owasp import (
    ActorProfile,
    AuthTestingConfig,
    BOLAConfig,
    BusinessFlowConfig,
    FunctionAuthConfig,
    InventoryConfig,
    MultiStepFlow,
    OWASPConfig,
    ParameterPollutionConfig,
    PropertyTestingConfig,
    ResourceTestingConfig,
    SecurityMisconfigConfig,
    SpecDrivenTestingConfig,
    SSRFConfig,
    UnauthorizedEndpointAssertion,
    UnsafeConsumptionConfig,
    load_actor_profiles,
    load_unauthorized_assertions,
)
from core.config_runtime import (
    AdvancedDiscoveryConfig,
    CICDIntegrationConfig,
    HTTPOutputConfig,
    RateLimitConfig,
    ReportConfig,
    TargetConfig,
)
from core.logging import get_logger

if TYPE_CHECKING:
    from utils.ai.provider_base import AIConfig

logger = get_logger(__name__)

__all__ = [
    "APILeakConfig",
    "ActorProfile",
    "AdvancedDiscoveryConfig",
    "AuthConfig",
    "AuthContext",
    "AuthTestingConfig",
    "AuthType",
    "BOLAConfig",
    "BusinessFlowConfig",
    "CICDIntegrationConfig",
    "CloudAuditConfig",
    "ConfigurationManager",
    "EndpointFuzzingConfig",
    "FunctionAuthConfig",
    "FuzzingConfig",
    "HTTPOutputConfig",
    "HeaderFuzzingConfig",
    "HitConfirmationConfig",
    "InventoryConfig",
    "MultiStepFlow",
    "OWASPConfig",
    "ParameterFuzzingConfig",
    "ParameterPollutionConfig",
    "PropertyTestingConfig",
    "RateLimitConfig",
    "ReportConfig",
    "ResourceTestingConfig",
    "SSRFConfig",
    "SecretScanConfig",
    "SecurityMisconfigConfig",
    "Severity",
    "SpecDrivenTestingConfig",
    "TargetConfig",
    "UnauthorizedEndpointAssertion",
    "UnsafeConsumptionConfig",
    "_default_secret_patterns",
    "_looks_like_env_var_ref",
    "load_actor_profiles",
    "load_unauthorized_assertions",
]


@dataclass
class APILeakConfig:
    """Main APILeaks configuration"""

    target: TargetConfig
    fuzzing: FuzzingConfig = field(default_factory=FuzzingConfig)
    owasp_testing: OWASPConfig = field(default_factory=OWASPConfig)
    authentication: AuthConfig = field(default_factory=AuthConfig)
    rate_limiting: RateLimitConfig = field(default_factory=RateLimitConfig)
    reporting: ReportConfig = field(default_factory=ReportConfig)
    advanced_discovery: AdvancedDiscoveryConfig = field(default_factory=AdvancedDiscoveryConfig)
    http_output: HTTPOutputConfig = field(default_factory=HTTPOutputConfig)
    ci_cd_integration: CICDIntegrationConfig = field(default_factory=CICDIntegrationConfig)
    secret_scan: SecretScanConfig = field(default_factory=SecretScanConfig)
    cloud_audit: CloudAuditConfig | None = None
    # AI assistance layer — populated from the ``ai:`` YAML section
    # (Requirements 7.1, 7.4).  ``None`` disables all AI-assisted functions
    # without raising errors (``build_llm_provider`` handles the None case).
    # String annotation avoids a circular import at module load time; the
    # actual type is utils.ai.provider_base.AIConfig.
    ai: AIConfig | None = None
    safe_mode: bool = False
    proxy: str | None = None
    proxy_verify_ssl: bool = False
    # Transport/TLS options for discovery (Requirement 29). These are threaded
    # into the discovery HTTPRequestEngine construction.
    #   client_cert: mTLS client certificate. A path string, or a (cert, key)
    #     tuple when the CLI supplies the cert:key form (29.1).
    #   ca_bundle: custom CA bundle path used to verify target certificates;
    #     overrides the boolean verify only when supplied (29.2).
    #   resolve: a (host, ip) DNS override applied to every Discovery_Request
    #     for the named host (29.4).
    client_cert: str | tuple[str, str] | None = None
    ca_bundle: str | None = None
    resolve: tuple[str, str] | None = None


class ConfigurationManager:
    """
    Configuration Manager with YAML/JSON support.

    Configuration is modelled with plain dataclasses (no Pydantic). Unknown or
    mistyped keys surface as a descriptive ``ValueError`` naming the offending
    section/key via :meth:`_construct`; semantic checks live in
    :meth:`validate_configuration`.
    """

    def __init__(self):
        self.config: APILeakConfig | None = None
        self.logger = get_logger(__name__)

    @staticmethod
    def _construct(config_cls, data: dict[str, Any], section: str):
        """Instantiate a config dataclass from ``data``, turning an unknown or
        mistyped key into a descriptive ``ValueError`` that names the offending
        section and key (instead of a raw, opaque ``TypeError`` — audit A07)."""
        try:
            return config_cls(**data)
        except TypeError as exc:
            valid = {f.name for f in fields(config_cls)} if is_dataclass(config_cls) else set()
            unknown = sorted(k for k in data if k not in valid) if valid else []
            if unknown:
                raise ValueError(
                    f"Unknown key(s) {unknown} in config section '{section}'. "
                    f"Allowed keys: {sorted(valid)}."
                ) from exc
            raise ValueError(f"Invalid value in config section '{section}': {exc}") from exc

    def load_config_from_dict(self, config_data: dict[str, Any]) -> APILeakConfig:
        """
        Load configuration from dictionary

        Args:
            config_data: Configuration dictionary

        Returns:
            Validated APILeakConfig instance

        Raises:
            ValueError: If configuration is invalid (message names the offending
                section/key for unknown or mistyped entries).
        """
        self.logger.info("Loading configuration from dictionary")

        try:
            # Convert dict to APILeakConfig
            self.config = self._dict_to_config(config_data)

            self.logger.info(
                "Configuration loaded successfully from dictionary",
                modules_enabled=len(self.config.owasp_testing.enabled_modules),
                auth_contexts=len(self.config.authentication.contexts),
            )

            return self.config

        except Exception as e:
            self.logger.error(
                "Configuration loading from dictionary failed",
                error=str(e),
                error_type=type(e).__name__,
                exc_info=True,
            )
            raise

    def load_config(self, config_path: str) -> APILeakConfig:
        """
        Load configuration from YAML or JSON file

        Args:
            config_path: Path to configuration file

        Returns:
            Validated APILeakConfig instance

        Raises:
            FileNotFoundError: If config file doesn't exist
            ValidationError: If configuration is invalid
            ValueError: If file format is unsupported
        """
        config_file = Path(config_path)

        if not config_file.exists():
            self.logger.error("Configuration file not found", path=config_path)
            raise FileNotFoundError(f"Configuration file not found: {config_path}")

        self.logger.info("Loading configuration", path=config_path)

        try:
            with open(config_file, encoding="utf-8") as f:
                if config_file.suffix.lower() in [".yaml", ".yml"]:
                    config_data = yaml.safe_load(f)
                elif config_file.suffix.lower() == ".json":
                    config_data = json.load(f)
                else:
                    raise ValueError(f"Unsupported config format: {config_file.suffix}")

            # Convert dict to APILeakConfig
            self.config = self._dict_to_config(config_data)

            self.logger.info(
                "Configuration loaded successfully",
                modules_enabled=len(self.config.owasp_testing.enabled_modules),
                auth_contexts=len(self.config.authentication.contexts),
            )

            return self.config

        except yaml.YAMLError as e:
            self.logger.error(
                "YAML parsing error", error=str(e), error_type=type(e).__name__, exc_info=True
            )
            raise ValueError(f"Invalid YAML format: {e}") from e
        except json.JSONDecodeError as e:
            self.logger.error(
                "JSON parsing error", error=str(e), error_type=type(e).__name__, exc_info=True
            )
            raise ValueError(f"Invalid JSON format: {e}") from e
        except Exception as e:
            self.logger.error(
                "Configuration loading failed",
                error=str(e),
                error_type=type(e).__name__,
                exc_info=True,
            )
            raise

    def _dict_to_config(self, config_data: dict[str, Any]) -> APILeakConfig:
        """Convert dictionary to APILeakConfig with validation"""
        try:
            # Extract target config (required)
            target_data = config_data.get("target", {})
            if not target_data.get("base_url"):
                raise ValueError("target.base_url is required")

            target = TargetConfig(**target_data)

            # Extract optional configs with defaults
            fuzzing_data = config_data.get("fuzzing", {})
            fuzzing = self._build_fuzzing_config(fuzzing_data)

            owasp_data = config_data.get("owasp_testing", {})
            owasp = self._build_owasp_config(owasp_data)

            auth_data = config_data.get("authentication", {})
            auth = self._build_auth_config(auth_data)

            rate_limit_data = config_data.get("rate_limiting", {})
            rate_limiting = self._construct(RateLimitConfig, rate_limit_data, "rate_limiting")

            report_data = config_data.get("reporting", {})
            reporting = self._construct(ReportConfig, report_data, "reporting")

            advanced_data = config_data.get("advanced_discovery", {})
            advanced_discovery = self._construct(
                AdvancedDiscoveryConfig, advanced_data, "advanced_discovery"
            )

            http_output_data = config_data.get("http_output", {})
            http_output = self._construct(HTTPOutputConfig, http_output_data, "http_output")

            ci_cd_data = config_data.get("ci_cd_integration", {})
            ci_cd_integration = self._construct(
                CICDIntegrationConfig, ci_cd_data, "ci_cd_integration"
            )

            secret_scan_data = config_data.get("secret_scan", {})
            secret_scan = self._build_secret_scan_config(secret_scan_data)

            cloud_audit_data = config_data.get("cloud_audit")
            cloud_audit = (
                self._build_cloud_audit_config(cloud_audit_data)
                if cloud_audit_data is not None
                else None
            )

            ai_data = config_data.get("ai")
            ai = self._build_ai_config(ai_data) if ai_data is not None else None

            return APILeakConfig(
                target=target,
                fuzzing=fuzzing,
                owasp_testing=owasp,
                authentication=auth,
                rate_limiting=rate_limiting,
                reporting=reporting,
                advanced_discovery=advanced_discovery,
                http_output=http_output,
                ci_cd_integration=ci_cd_integration,
                secret_scan=secret_scan,
                cloud_audit=cloud_audit,
                ai=ai,
                safe_mode=config_data.get("safe_mode", False),
                proxy=config_data.get("proxy"),
                proxy_verify_ssl=config_data.get("proxy_verify_ssl", False),
                client_cert=config_data.get("client_cert"),
                ca_bundle=config_data.get("ca_bundle"),
                resolve=config_data.get("resolve"),
            )

        except ValueError:
            # _construct (and other intentional checks) already raise a clear,
            # section-named message — pass it through unwrapped (audit A07).
            raise
        except Exception as e:
            self.logger.error(
                "Configuration validation failed",
                error=str(e),
                error_type=type(e).__name__,
                exc_info=True,
            )
            raise ValueError(f"Configuration validation failed: {e}") from e

    def _build_fuzzing_config(self, data: dict[str, Any]) -> FuzzingConfig:
        """Build fuzzing configuration from dict"""
        endpoints_data = data.get("endpoints", {})
        endpoints = EndpointFuzzingConfig(**endpoints_data)

        # Map ``fuzzing.parameters.*`` into the extended ParameterFuzzingConfig
        # (Requirements 11.4, 12.4; design §4). The dataclass was extended in
        # task 4.1 with defaulted fields ``methods``, ``confirm_hits``,
        # ``max_requests``, ``query_candidates`` and ``body_candidates`` in
        # addition to the original ``enabled``/``query_wordlist``/
        # ``body_wordlist``/``boundary_testing`` fields. The ``**params_data``
        # unpacking maps every key the CLI threads under this path
        # (apileaks.py::par writes methods/confirm_hits/max_requests/
        # query_candidates/body_candidates) onto the matching dataclass field;
        # any key the CLI omits falls back to the field's default. This is the
        # single mapping site, so ``validate_configuration()`` (invoked by the
        # CLI immediately after ``load_config_from_dict`` and before any request)
        # always runs against the fully-populated config.
        params_data = data.get("parameters", {})
        parameters = ParameterFuzzingConfig(**params_data)

        headers_data = data.get("headers", {})
        headers = HeaderFuzzingConfig(**headers_data)

        # Hit_Confirmation (Requirement 35). Defaults to disabled; when present
        # in the config dict it is built from the supplied mapping so it can be
        # threaded in by the CLI (subtask 40.3) via
        # ``config_dict['fuzzing']['hit_confirmation']``. Accept either a prebuilt
        # HitConfirmationConfig or a plain dict.
        hit_confirmation_data = data.get("hit_confirmation")
        if isinstance(hit_confirmation_data, HitConfirmationConfig):
            hit_confirmation = hit_confirmation_data
        elif hit_confirmation_data:
            hit_confirmation = HitConfirmationConfig(**hit_confirmation_data)
        else:
            hit_confirmation = HitConfirmationConfig()

        return FuzzingConfig(
            endpoints=endpoints,
            parameters=parameters,
            headers=headers,
            recursive=data.get("recursive", True),
            max_depth=data.get("max_depth", 3),
            max_requests=data.get("max_requests"),
            concurrency=data.get("concurrency", 50),
            retries=data.get("retries", 2),
            # Runtime selection objects threaded in by the CLI (subtask 38.4):
            # the parsed Path_Scope / Storage_Status_Selection objects flow
            # through ``config_dict['fuzzing']['path_scope']`` /
            # ``['storage_status']`` so they reach the EndpointFuzzer's
            # FuzzingConfig. Both default to None when absent so the keys always
            # exist on the config object (Requirements 33.1-33.7).
            path_scope=data.get("path_scope"),
            storage_status=data.get("storage_status"),
            # Recursion_Scope selection threaded in by the CLI; defaults to None
            # when absent so recursion uses its default eligibility (Req 34.3, 34.4).
            recursion_scope=data.get("recursion_scope"),
            # Hit_Confirmation built above; defaults to disabled (Req 35.1, 35.6).
            hit_confirmation=hit_confirmation,
            # Response matchers/filters threaded in by the ``par`` CLI
            # (Requirements 12.1-12.3). These are the parsed ``ResponseSelector``
            # objects from ``parse_selectors``; both default to empty lists when
            # absent so parameter-finding selection is a no-op unless selectors
            # were supplied, and dir/scan/full are unaffected.
            matchers=data.get("matchers", []),
            filters=data.get("filters", []),
            # Machine-readable output settings threaded in by the ``par`` CLI
            # (Requirements 12.5, 12.6). Both default to None when absent so no
            # machine output is written unless the operator requested it, and
            # dir/scan/full are unaffected.
            output_format=data.get("output_format"),
            output_file=data.get("output_file"),
        )

    def _build_secret_scan_config(self, data: dict[str, Any]) -> SecretScanConfig:
        """Build secret/leak detection configuration from dict (Requirement 30).

        ``enabled`` defaults to ``False`` (Requirement 30.1). When ``patterns``
        is omitted or empty, the built-in :data:`DEFAULT_SECRET_PATTERNS` are
        used via the dataclass default factory (Requirement 30.6); a supplied
        non-empty name -> regex map overrides them.
        """
        enabled = data.get("enabled", False)
        patterns = data.get("patterns")
        if patterns:
            return SecretScanConfig(enabled=enabled, patterns=dict(patterns))
        return SecretScanConfig(enabled=enabled)

    def _build_cloud_audit_config(self, data: dict[str, Any]) -> CloudAuditConfig:
        """Parse the ``cloud_audit`` YAML section into a :class:`CloudAuditConfig`.

        Supports all provider credential fields (Requirements 8.1, 8.2). Any
        field absent from *data* falls back to its dataclass default.  The
        ``CloudAuditConfig.__post_init__`` validator is executed automatically
        on construction and will log a warning if a plaintext credential is
        detected.

        Multi-account / multi-project / multi-subscription scanning (Req 8.2)
        is handled by accepting list values for ``aws_profiles``,
        ``aws_role_arns``, ``gcp_project_ids`` and ``azure_subscription_ids``.
        """

        # Normalise single-value strings to lists for the multi-account fields.
        def _as_list(value: Any) -> list[str]:
            if value is None:
                return []
            if isinstance(value, str):
                return [value]
            return list(value)

        providers_raw = data.get("providers", ["aws"])
        providers = (
            _as_list(providers_raw) if isinstance(providers_raw, str) else list(providers_raw)
        )

        return CloudAuditConfig(
            providers=providers,
            aws_profiles=_as_list(data.get("aws_profiles")),
            aws_role_arns=_as_list(data.get("aws_role_arns")),
            aws_regions=_as_list(data.get("aws_regions")) or ["us-east-1"],
            gcp_project_ids=_as_list(data.get("gcp_project_ids")),
            gcp_service_account_file=data.get("gcp_service_account_file"),
            azure_subscription_ids=_as_list(data.get("azure_subscription_ids")),
            azure_resource_groups=_as_list(data.get("azure_resource_groups")),
            azure_tenant_id=data.get("azure_tenant_id"),
            azure_client_id=data.get("azure_client_id"),
            azure_client_secret=data.get("azure_client_secret"),
            allow_destructive=bool(data.get("allow_destructive", False)),
        )

    def _build_ai_config(self, data: dict[str, Any]) -> AIConfig:
        """Build AI assistance configuration from the ``ai:`` YAML dict.

        Supports both explicit sub-keys (``provider``, ``model``,
        ``timeout_seconds``, ``max_retries``) and the shorthand aliases
        ``ai_provider`` / ``ai_model`` at the top level of the ``ai:`` block
        so that users can write either::

            ai:
              provider: anthropic
              model: claude-3-5-sonnet-20241022

        or the shorthand form::

            ai:
              ai_provider: anthropic
              ai_model: claude-3-5-sonnet-20241022

        (Requirements 7.1, 7.4)

        Args:
            data: The parsed YAML dict for the ``ai:`` section.

        Returns:
            A fully populated :class:`~utils.ai.provider_base.AIConfig`.
        """
        # Local import breaks the circular dependency:
        # core.config → utils.ai.provider_base → utils/__init__ →
        # utils.findings → core.config
        from utils.ai.provider_base import AIConfig  # noqa: PLC0415

        # ``ai_provider`` / ``ai_model`` are accepted as aliases for users who
        # mirror the CLI flag names; ``provider`` / ``model`` take precedence.
        provider = data.get("provider") or data.get("ai_provider")
        model = data.get("model") or data.get("ai_model")

        return AIConfig(
            provider=provider,
            model=model,
            timeout_seconds=float(data.get("timeout_seconds", 30.0)),
            max_retries=int(data.get("max_retries", 3)),
        )

    def _build_owasp_config(self, data: dict[str, Any]) -> OWASPConfig:
        """Build OWASP configuration from dict"""
        return OWASPConfig(
            enabled_modules=data.get(
                "enabled_modules",
                [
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
                ],
            ),
            bola_testing=BOLAConfig(**data.get("bola_testing", {})),
            auth_testing=AuthTestingConfig(**data.get("auth_testing", {})),
            property_testing=PropertyTestingConfig(**data.get("property_testing", {})),
            resource_testing=ResourceTestingConfig(**data.get("resource_testing", {})),
            function_auth_testing=FunctionAuthConfig(**data.get("function_auth_testing", {})),
            ssrf_testing=self._build_ssrf_config(data.get("ssrf_testing", {})),
            business_flow_testing=BusinessFlowConfig(**data.get("business_flow_testing", {})),
            security_misconfig_testing=SecurityMisconfigConfig(
                **data.get("security_misconfig_testing", {})
            ),
            inventory_testing=InventoryConfig(**data.get("inventory_testing", {})),
            unsafe_consumption_testing=UnsafeConsumptionConfig(
                **data.get("unsafe_consumption_testing", {})
            ),
            parameter_pollution_testing=ParameterPollutionConfig(
                **data.get("parameter_pollution_testing", {})
            ),
            spec_driven_testing=SpecDrivenTestingConfig(**data.get("spec_driven_testing", {})),
        )

    def _build_ssrf_config(self, data: dict[str, Any]) -> SSRFConfig:
        """Build SSRFConfig from a YAML/JSON config dict, mapping all known
        fields explicitly so new fields are always populated correctly even when
        the caller passes a partial or empty dict."""
        return SSRFConfig(
            enabled=data.get("enabled", True),
            internal_targets=data.get(
                "internal_targets",
                ["127.0.0.1", "localhost", "169.254.169.254", "metadata.google.internal"],
            ),
            file_protocols=data.get("file_protocols", ["file://", "ftp://"]),
            # Safe mode and probe gating (Requirement 1.1–1.7)
            safe_mode=data.get("safe_mode", False),
            callback_url=data.get("callback_url", None),
            # OAST (out-of-band) blind-SSRF confirmation
            oast_enabled=data.get("oast_enabled", False),
            oast_server=data.get("oast_server", None),
            oast_token=data.get("oast_token", None),
            oast_xxe=data.get("oast_xxe", False),
            oast_cmdi=data.get("oast_cmdi", False),
            oast_ssti=data.get("oast_ssti", False),
            additional_internal_targets=data.get("additional_internal_targets", []),
            additional_schemes=data.get("additional_schemes", []),
            allow_port_scan=data.get("allow_port_scan", False),
            scan_ports=data.get("scan_ports", [22, 80, 443, 8080, 8443, 3306, 5432, 6379, 27017]),
            bypass_encodings=data.get("bypass_encodings", True),
            # Body injection fields (BUG-005 fix: these were silently ignored before)
            body_injection=data.get("body_injection", False),
            body_injection_methods=data.get("body_injection_methods", []),
            burp_xml_path=data.get("burp_xml_path", None),
            har_path=data.get("har_path", None),
            extra_body_fields=data.get("extra_body_fields", []),
            # Response filtering fields (BUG-005 fix)
            require_signature=data.get("require_signature", False),
            success_status_codes=data.get("success_status_codes", list(range(200, 300))),
        )

    def _build_auth_config(self, data: dict[str, Any]) -> AuthConfig:
        """Build authentication configuration from dict"""
        contexts_data = data.get("contexts", [])
        contexts = []

        for ctx_data in contexts_data:
            auth_type = AuthType(ctx_data.get("type", "bearer"))
            context = AuthContext(
                name=ctx_data["name"],
                type=auth_type,
                token=ctx_data["token"],
                username=ctx_data.get("username"),
                password=ctx_data.get("password"),
                headers=ctx_data.get("headers", {}),
                privilege_level=ctx_data.get("privilege_level", 1),
            )
            contexts.append(context)

        return AuthConfig(contexts=contexts, default_context=data.get("default_context"))

    def validate_configuration(self) -> list[str]:
        """
        Validate current configuration

        Returns:
            List of validation errors (empty if valid)
        """
        if not self.config:
            return ["No configuration loaded"]

        errors = []

        # Validate target URL
        if not self.config.target.base_url:
            errors.append("target.base_url is required")

        # Validate wordlist files exist — but only for phases that are enabled.
        # A disabled phase must not fail validation on a wordlist it will never
        # read (audit A07).
        wordlists = []
        if self.config.fuzzing.endpoints.enabled:
            wordlists.append(self.config.fuzzing.endpoints.wordlist)
        if self.config.fuzzing.parameters.enabled:
            wordlists.append(self.config.fuzzing.parameters.query_wordlist)
        if self.config.fuzzing.headers.enabled:
            wordlists.append(self.config.fuzzing.headers.wordlist)

        from utils.resources import resolve_wordlist_path

        for wordlist in wordlists:
            if wordlist and not Path(resolve_wordlist_path(wordlist)).exists():
                errors.append(f"Wordlist file not found: {wordlist}")

        # Validate auth contexts
        for ctx in self.config.authentication.contexts:
            # Allow anonymous contexts (empty token and no username/password)
            if ctx.name.lower() == "anonymous":
                continue
            if not ctx.token and not (ctx.username and ctx.password):
                errors.append(f"Auth context '{ctx.name}' missing credentials")

        return errors

    def get_fuzzing_config(self) -> FuzzingConfig:
        """Get fuzzing configuration"""
        if not self.config:
            raise ValueError("No configuration loaded")
        return self.config.fuzzing

    def get_owasp_config(self) -> OWASPConfig:
        """Get OWASP testing configuration"""
        if not self.config:
            raise ValueError("No configuration loaded")
        return self.config.owasp_testing

    def get_auth_contexts(self) -> list[AuthContext]:
        """Get authentication contexts"""
        if not self.config:
            raise ValueError("No configuration loaded")
        return self.config.authentication.contexts

    def merge_cli_overrides(self, cli_args: dict[str, Any]) -> None:
        """
        Merge CLI arguments with configuration

        Args:
            cli_args: Dictionary of CLI arguments to override
        """
        if not self.config:
            raise ValueError("No configuration loaded")

        self.logger.debug("Merging CLI overrides", overrides=list(cli_args.keys()))

        # Override target URL if provided
        if "target_url" in cli_args:
            self.config.target.base_url = cli_args["target_url"]

        # Override rate limiting if provided
        if "rate_limit" in cli_args:
            self.config.rate_limiting.requests_per_second = cli_args["rate_limit"]

        # Override output directory if provided
        if "output_dir" in cli_args:
            self.config.reporting.output_dir = cli_args["output_dir"]

        # Override enabled modules if provided
        if "modules" in cli_args:
            self.config.owasp_testing.enabled_modules = cli_args["modules"]
