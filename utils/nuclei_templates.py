# SPDX-License-Identifier: Apache-2.0
# Copyright 2024-2026 Moises Tapia
#
# This file is part of APILeaks (https://github.com/MoisesTapia/apileaks),
# an API security testing tool. Licensed under the Apache License, Version
# 2.0; you may not use this file except in compliance with the License. See
# the LICENSE and NOTICE files in the project root for the full terms.

"""
utils.nuclei_templates — turn apileaks findings into Nuclei v3 templates.

A confirmed apileaks finding becomes a reusable, shareable Nuclei template so a
team can regression-test the exact issue in CI or hand it to anyone running
Nuclei. The highest-fidelity mapping is for the out-of-band vectors: an
OAST-confirmed finding becomes a template that injects Nuclei's own
``{{interactsh-url}}`` and matches on ``interactsh_protocol`` — the same
"a DNS callback is hard to argue with" proof, reproducible by Nuclei.

Mapping overview:
- OOB vectors (ssrf/xxe/cmdi/ssti): inject ``{{interactsh-url}}`` at the exact
  injection point and match ``part: interactsh_protocol`` (dns/http).
- In-band SSRF (internal/metadata/file/scheme): inject the payload and match the
  internal-target signatures in the response body.
- Anything else: request the endpoint and match the observed status code, with
  the finding's evidence in the description so the operator can refine matchers.

Finding input is the dict form from an apileaks JSON report (``report["findings"]``).
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any
from urllib.parse import urlsplit

import yaml

_SEVERITY_MAP = {
    "CRITICAL": "critical",
    "HIGH": "high",
    "MEDIUM": "medium",
    "LOW": "low",
    "INFO": "info",
}

# OAST vectors whose findings map to Nuclei's native interactsh matcher.
_OOB_VECTORS = {"ssrf", "xxe", "cmdi", "ssti"}

# Response-body signatures that indicate an in-band SSRF reached an internal
# target or cloud metadata (mirrors modules.owasp.ssrf_testing signatures).
_INTERNAL_SIGNATURES = [
    "root:x:",
    "ami-id",
    "instance-id",
    "iam/security-credentials",
    "meta-data",
    "computeMetadata",
]

_SSRF_INBAND_CATEGORIES = {
    "SSRF_INTERNAL_ACCESS",
    "SSRF_CLOUD_METADATA",
    "SSRF_SCHEME_BYPASS",
    "FILE_PROTOCOL_ACCESS",
    "SSRF_BLIND",
}

# Nuclei variable for the collaborator URL (its native OAST support).
_INTERACTSH = "{{interactsh-url}}"
_BASEURL = "{{BaseURL}}"

# payload forms emitted by the SSRF module:
#   "<vector>:<injection>[<param>] -> <uid>.<oast>"   (OAST-confirmed)
#   "<injection>[<param>]=<value>"                    (in-band / heuristic)
_OOB_PAYLOAD_RE = re.compile(r"^(?P<vector>\w+):(?P<inj>[\w-]+)\[(?P<param>[^\]]*)\]")
_INBAND_PAYLOAD_RE = re.compile(r"^(?P<inj>[\w-]+)\[(?P<param>[^\]]*)\]=(?P<value>.*)$", re.DOTALL)


def _severity(raw: str | None) -> str:
    return _SEVERITY_MAP.get(str(raw or "").upper(), "info")


def _slug(text: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", str(text).lower()).strip("-")
    return slug or "finding"


def _parse_payload(payload: str | None) -> dict[str, Any]:
    """Extract (vector, injection_type, param) from a finding payload string."""
    if not payload:
        return {}
    oob = _OOB_PAYLOAD_RE.match(payload)
    if oob:
        param = oob.group("param").split("#", 1)[0].split("=", 1)[0]
        return {
            "vector": oob.group("vector"),
            "injection_type": oob.group("inj"),
            "param": param,
        }
    inband = _INBAND_PAYLOAD_RE.match(payload)
    if inband:
        return {
            "vector": None,
            "injection_type": inband.group("inj"),
            "param": inband.group("param"),
            "value": inband.group("value").strip(),
        }
    return {}


def _oob_value(vector: str) -> str:
    """The injected value for an OOB vector, using Nuclei's interactsh variable."""
    if vector == "cmdi":
        return f";curl http://{_INTERACTSH};"
    if vector == "ssti":
        # Jinja2 {{...}} payloads collide with Nuclei's own templating, so use
        # engine syntaxes that do not use double braces (ERB / Freemarker / Smarty).
        return f"<%= `curl http://{_INTERACTSH}` %>"
    # ssrf and any other OOB vector: a plain collaborator URL.
    return f"http://{_INTERACTSH}"


_XXE_BODY = (
    '<?xml version="1.0" encoding="UTF-8"?>\n'
    f'<!DOCTYPE root [<!ENTITY xxe SYSTEM "http://{_INTERACTSH}/xxe">]>\n'
    "<root>&xxe;</root>"
)


def _template_id(finding: dict[str, Any]) -> str:
    basis = "|".join(str(finding.get(k, "")) for k in ("category", "endpoint", "method", "payload"))
    digest = hashlib.sha1(basis.encode("utf-8", "ignore")).hexdigest()[:10]
    return f"apileaks-{_slug(finding.get('category', 'finding'))}-{digest}"


def _tags(category: str, vector: str | None, owasp: str | None) -> str:
    parts = ["apileaks"]
    if owasp:
        parts.append(str(owasp).lower())
    if vector:
        parts.append(vector)
    parts.append(_slug(category))
    if "ssrf" in category.lower():
        parts.append("ssrf")
    if vector in _OOB_VECTORS or "confirmed" in category.lower():
        parts.append("oast")
    # De-duplicate while preserving order.
    seen: set[str] = set()
    uniq: list[str] = []
    for part in parts:
        if part not in seen:
            seen.add(part)
            uniq.append(part)
    return ",".join(uniq)


def _build_request(finding: dict[str, Any], parsed: dict[str, Any]) -> dict[str, Any]:
    """Build the single Nuclei ``http`` request entry for the finding."""
    method = str(finding.get("method") or "GET").upper()
    path = urlsplit(str(finding.get("endpoint") or "")).path or "/"
    vector = parsed.get("vector")
    injection = parsed.get("injection_type")
    param = parsed.get("param") or ""
    category = str(finding.get("category") or "")
    is_oob = vector in _OOB_VECTORS

    # cmdi/ssti payloads contain spaces and shell/template syntax that cannot be
    # placed raw in a URL query. Carry them in a JSON body (spaces are safe there)
    # regardless of the original injection point, so the template stays valid.
    if vector in {"cmdi", "ssti"} and injection in {"query", "header"} and param:
        injection = "body"

    # Resolve the injected value: interactsh for OOB, the observed payload value
    # for in-band, and a safe default otherwise.
    if is_oob:
        value = _oob_value(str(vector))
    else:
        value = str(parsed.get("value") or f"http://{_INTERACTSH}")

    request: dict[str, Any] = {"method": method}
    headers: dict[str, str] = {}
    body: str | None = None

    if injection == "xml-body":
        headers["Content-Type"] = "application/xml"
        body = _XXE_BODY
        request["path"] = [f"{_BASEURL}{path}"]
    elif injection == "query" and param:
        request["path"] = [f"{_BASEURL}{path}?{param}={value}"]
    elif injection == "header" and param:
        headers[param] = value
        request["path"] = [f"{_BASEURL}{path}"]
    elif injection == "body" and param:
        headers["Content-Type"] = "application/json"
        body = json.dumps({param: value})
        request["path"] = [f"{_BASEURL}{path}"]
    else:
        # No parseable injection point — just request the endpoint as-is.
        request["path"] = [f"{_BASEURL}{path}"]

    if headers:
        request["headers"] = headers
    if body is not None:
        request["body"] = body

    # Matchers.
    if is_oob:
        request["matchers"] = [
            {"type": "word", "part": "interactsh_protocol", "words": ["dns", "http"]}
        ]
    elif category in _SSRF_INBAND_CATEGORIES:
        request["matchers-condition"] = "or"
        request["matchers"] = [
            {
                "type": "word",
                "part": "body",
                "words": list(_INTERNAL_SIGNATURES),
                "condition": "or",
            }
        ]
    else:
        status = finding.get("status_code") or 200
        try:
            status_int = int(status)
        except (TypeError, ValueError):
            status_int = 200
        request["matchers"] = [{"type": "status", "status": [status_int]}]

    return request


def finding_to_template(finding: dict[str, Any]) -> dict[str, Any]:
    """Convert one apileaks finding (report dict form) into a Nuclei v3 template."""
    category = str(finding.get("category") or "finding")
    parsed = _parse_payload(finding.get("payload"))
    vector = parsed.get("vector")
    owasp = finding.get("owasp_category")
    path = urlsplit(str(finding.get("endpoint") or "")).path or "/"
    method = str(finding.get("method") or "GET").upper()

    description = str(finding.get("evidence") or category).strip()
    if len(description) > 500:
        description = description[:497] + "..."

    info: dict[str, Any] = {
        "name": f"{category} — {method} {path}",
        "author": "apileaks",
        "severity": _severity(finding.get("severity")),
        "description": description,
        "tags": _tags(category, vector, owasp),
    }
    remediation = finding.get("recommendation")
    if remediation:
        info["remediation"] = str(remediation).strip()
    metadata: dict[str, Any] = {"apileaks-category": category}
    if owasp:
        metadata["owasp-api"] = str(owasp)
    info["metadata"] = metadata

    return {
        "id": _template_id(finding),
        "info": info,
        "http": [_build_request(finding, parsed)],
    }


def template_to_yaml(template: dict[str, Any]) -> str:
    """Serialise a template dict to Nuclei-style YAML (declaration order kept)."""
    return yaml.safe_dump(
        template, sort_keys=False, default_flow_style=False, width=100, allow_unicode=True
    )


def findings_to_templates(
    findings: list[dict[str, Any]],
) -> list[tuple[str, dict[str, Any]]]:
    """Map findings to ``(template_id, template)`` pairs, de-duplicated by id.

    Two findings that reduce to the same request/category/endpoint collapse to a
    single template so the output directory has no redundant duplicates.
    """
    seen: set[str] = set()
    out: list[tuple[str, dict[str, Any]]] = []
    for finding in findings:
        template = finding_to_template(finding)
        tid = template["id"]
        if tid in seen:
            continue
        seen.add(tid)
        out.append((tid, template))
    return out
