# SPDX-License-Identifier: Apache-2.0
# Copyright 2024-2026 Moises Tapia
#
# This file is part of APILeaks (https://github.com/MoisesTapia/apileaks),
# an API security testing tool. Licensed under the Apache License, Version
# 2.0; you may not use this file except in compliance with the License. See
# the LICENSE and NOTICE files in the project root for the full terms.

"""Fuzzing configuration dataclasses (endpoint/parameter/header fuzzing)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from utils.discovery_scope import PathScope, RecursionScope, StorageStatusSelection
    from utils.spec_import import SpecSchema


@dataclass
class EndpointFuzzingConfig:
    """Endpoint fuzzing configuration"""

    enabled: bool = True
    wordlist: str = "wordlists/endpoints.txt"
    methods: list[str] = field(default_factory=lambda: ["GET", "POST", "PUT", "DELETE"])
    follow_redirects: bool = True
    # Cross-domain redirect scope (Requirement 29.3). When False (the default),
    # discovery follows redirects only to the same domain as the originating
    # request, preserving the existing same-domain behavior. When True
    # (--allow-cross-domain-redirects), cross-domain redirect targets are also
    # followed.
    allow_cross_domain_redirects: bool = False
    extensions: list[str] = field(default_factory=list)
    # Method_Enumeration (Requirement 26). When enabled, an OPTIONS Discovery_Request
    # is issued for each discovered endpoint and its ``Allow`` response header is
    # parsed into the endpoint's allowed_methods. Disabled by default (26.1).
    enumerate_methods: bool = False
    # GraphQL endpoint discovery (Requirement 27). When enabled, common GraphQL
    # paths are probed against the base URL and, on detecting a GraphQL endpoint,
    # a read-only introspection query is issued to report whether introspection
    # is enabled. Disabled by default (27.1). The introspection query is a single
    # read-only operation (no mutation) so it remains Safe_Mode compatible (27.5).
    graphql: bool = False
    # In-memory merged candidate set (Spec_Import seeds + wordlist entries). When
    # not None, discovery uses these candidates directly instead of loading the
    # single ``wordlist`` file (Requirement 25.3/25.4). An empty list means no
    # candidates are available and discovery issues no Discovery_Request
    # (Requirement 25.7). None preserves the backward-compatible single-file path.
    candidate_set: list[str] | None = None
    # Per-candidate HTTP methods contributed by Spec_Import seeds, keyed by the
    # normalized candidate path. These extend the per-path method set for spec
    # seeds; brute-force entries keep ``methods`` (Requirement 25.3).
    seed_methods: dict[str, list[str]] = field(default_factory=dict)
    # Fuzz_Marker keyword substituted in the target for marker-mode discovery
    # (Requirement 39.1). Defaults to "FUZZ"; the CLI validates/overrides it.
    fuzz_keyword: str = "FUZZ"
    # Marker combination strategy across multiple Fuzz_Markers (Requirement
    # 43.1). "clusterbomb" (the default) takes the cartesian product of the
    # per-marker wordlists; "pitchfork" iterates them in lock-step.
    fuzz_mode: str = "clusterbomb"
    # Per-marker wordlists in marker order (Requirement 39/43). ``None`` means no
    # marker mode is configured, preserving the wordlist/candidate_set paths.
    marker_wordlists: list[list[str]] | None = None
    # Rich SpecSchema loaded from --openapi / --postman sources. When not None,
    # the EndpointFuzzer uses the declared per-route parameters, headers, and
    # request body to send contextually correct requests (spec-aware mode).
    # None (the default) preserves the existing brute-force behavior.
    spec_schema: SpecSchema | None = None
    # Spec-methods-only mode (--spec-methods-only). When True and a spec is
    # supplied, each spec-seeded path is probed with ONLY the method(s) declared
    # in the spec; the base ``methods`` set is suppressed for those paths.
    # Paths that come from the wordlist (not from the spec) continue using the
    # base ``methods`` set unchanged. False (the default) preserves the existing
    # extend behavior where spec methods are added on top of the base set.
    spec_methods_only: bool = False
    # Live quarantine threshold: if the host returns N consecutive "interesting"
    # (non-404) responses during scanning, discovery is halted early and the host
    # is flagged as a wildcard. 0 disables the feature. Defaults to 10, matching
    # the EndpointFuzzer.DEFAULT_QUARANTINE_THRESHOLD.
    quarantine_threshold: int | None = None  # None => use class default (10)


@dataclass
class ParameterFuzzingConfig:
    """Parameter fuzzing configuration"""

    enabled: bool = True
    query_wordlist: str = "wordlists/parameters.txt"
    body_wordlist: str = "wordlists/parameters.txt"
    boundary_testing: bool = True
    # HTTP methods that drive injection-point selection (Requirement 6.1). The
    # fuzzer derives query fuzzing from query-carrying methods (GET/DELETE) and
    # body fuzzing from body-carrying methods (POST/PUT/PATCH). Defaults to
    # ["GET", "POST"] so both injection points run by default.
    methods: list[str] = field(default_factory=lambda: ["GET", "POST"])
    # Hit_Confirmation retest count (Requirement 5.1). None/0 => confirmation is
    # disabled and candidates are reported immediately; >=1 => the candidate is
    # re-tested N additional times (default 2 when enabled) and only reported if
    # every retest reproduces the signal.
    confirm_hits: int | None = None
    # Request_Budget upper bound (Requirement 11.1/11.5). None => unbounded; when
    # set, the total number of HTTP requests issued by the run must never exceed
    # this value.
    max_requests: int | None = None
    # In-memory merged/deduped query candidate set (Requirement 10.1/10.2). When
    # not None, it overrides the ``query_wordlist`` file for query fuzzing.
    query_candidates: list[str] | None = None
    # In-memory merged/deduped body candidate set (Requirement 10.1/10.2). When
    # not None, it overrides the ``body_wordlist`` file for body fuzzing.
    body_candidates: list[str] | None = None
    # Marker_Mode fields (identical shape to EndpointFuzzingConfig, Requirements
    # 1.1, 5.1, 7.1). All three are optional/defaulted so existing construction
    # calls are unaffected. ``marker_wordlists is None`` is the
    # Name_Discovery_Mode sentinel that keeps the existing query/body fuzzing
    # path untouched (R2.1).
    fuzz_keyword: str = "FUZZ"
    fuzz_mode: str = "clusterbomb"
    marker_wordlists: list[list[str]] | None = None


@dataclass
class HeaderFuzzingConfig:
    """Header fuzzing configuration"""

    enabled: bool = True
    wordlist: str = "wordlists/headers.txt"
    custom_headers: dict[str, str] = field(default_factory=dict)
    random_user_agent: bool = False
    user_agent_list: list[str] | None = None
    user_agent_rotation: bool = False


@dataclass
class HitConfirmationConfig:
    """Hit_Confirmation: re-request interesting candidates to reduce false
    positives (Requirement 35).

    Opt-in step in which Endpoint_Discovery re-requests each candidate
    interesting result ``count`` additional times and records it as a
    Discovery_Result only when the responses are consistent across the
    confirmation requests. ``enabled=False`` (the default) preserves the
    existing single-request behavior (Requirement 35.1).
    """

    enabled: bool = False
    count: int = 1


@dataclass
class FuzzingConfig:
    """Fuzzing configuration"""

    endpoints: EndpointFuzzingConfig = field(default_factory=EndpointFuzzingConfig)
    parameters: ParameterFuzzingConfig = field(default_factory=ParameterFuzzingConfig)
    headers: HeaderFuzzingConfig = field(default_factory=HeaderFuzzingConfig)
    recursive: bool = True
    max_depth: int = 3
    response_filter: list[int] = field(default_factory=list)
    max_requests: int | None = None  # Request_Budget; None = unbounded
    concurrency: int = 50  # Concurrency_Limit; matches the prior hardcoded batch size
    # Retry_Limit (Requirement 28). The number of automatic retries for a single
    # failed Discovery_Request. RetryConfig counts total attempts, so the engine
    # uses max_attempts = retries + 1 (the initial attempt plus the retries).
    # Defaults to 2 retries (3 attempts), preserving the prior hardcoded behavior.
    retries: int = 2
    # Discovery scope selections (Requirement 33). These are runtime selection
    # objects (not plain config primitives) compiled from CLI flags and populated
    # later by the CLI (subtask 38.4); they default to None so the keys always
    # exist on the config object.
    #   path_scope: Path_Scope include/exclude regex selection (33.1-33.4).
    #   storage_status: Storage_Status_Selection include/exclude status selection
    #     applied at storage time (33.5, 33.6).
    path_scope: PathScope | None = None
    storage_status: StorageStatusSelection | None = None
    # Recursion_Scope selection (Requirement 34). Optional runtime selection
    # object compiled from CLI flags (--recursion-status/--recursion-type) that
    # only ever narrows recursion eligibility, never relaxes it (34.3, 34.4).
    # Defaults to None so the key always exists on the config object and recursion
    # uses its default eligibility when no scope is supplied.
    recursion_scope: RecursionScope | None = None
    # Hit_Confirmation selection (Requirement 35). Off by default so discovery
    # keeps its existing single-request behavior (35.1); when enabled, interesting
    # candidates are re-requested ``count`` times and only recorded when the
    # responses are consistent (35.2-35.6).
    hit_confirmation: HitConfirmationConfig = field(default_factory=HitConfirmationConfig)
    # Response matchers/filters (Requirement 12.1-12.3). Shared with the ``dir``
    # selection pipeline: these are the SAME ``ResponseSelector`` objects
    # produced by ``utils.response_selector.parse_selectors`` that ``dir`` builds
    # from its ``--match-*``/``--filter-*`` flags. The ``par`` command threads
    # its parsed selectors through ``config_dict['fuzzing']['matchers']`` /
    # ``['filters']`` so parameter findings are narrowed by the identical
    # matcher-before-filter code path (retain every matcher, then exclude any
    # filter). Both default to empty lists so, when no selectors are supplied
    # (and for dir/scan/full, which never thread them here), selection is a
    # no-op and behavior is unchanged (Requirement 2 preservation).
    matchers: list[Any] = field(default_factory=list)
    filters: list[Any] = field(default_factory=list)
    # Machine-readable output settings for ``par`` findings (Requirement 12.5,
    # 12.6). Shared with the ``dir`` machine-output surface: ``par`` threads its
    # ``--output-format``/``--output-file`` selections through
    # ``config_dict['fuzzing']['output_format']`` / ``['output_file']`` so the
    # engine writes parameter findings (including their detection-signal fields)
    # through the same CSV/JSON Lines machine writer. Both default to None so,
    # when no machine output is requested (and for dir/scan/full, which never
    # thread them here), no file is written and behavior is unchanged
    # (Requirement 2 preservation).
    output_format: str | None = None
    output_file: str | None = None
