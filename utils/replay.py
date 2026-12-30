# SPDX-License-Identifier: Apache-2.0
# Copyright 2024-2026 Moises Tapia
#
# This file is part of APILeaks (https://github.com/MoisesTapia/apileaks),
# an API security testing tool. Licensed under the Apache License, Version
# 2.0; you may not use this file except in compliance with the License. See
# the LICENSE and NOTICE files in the project root for the full terms.

"""
Request Replay Utility
Reconstructs and re-issues HTTP requests from prior apileaks scan reports.

Given a JSON report (produced by ``dir``, ``par``, or ``scan``), this module
lets the user pick a specific endpoint or finding by URL/index and replay
the exact request — optionally forwarding through an intercepting proxy
(Burp/Caido/Hetty) for manual inspection.

Design goals:
- Zero new dependencies beyond what apileaks already uses (httpx, click).
- Works with both "discovered_endpoints" and "findings" sections.
- Reconstructs the request as faithfully as the report allows: method,
  headers, query params, and JSON body (when available in finding metadata).
- Outputs a clear request/response dump to stdout so the result is immediately
  actionable.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import click

from cli import console
from core.logging import get_logger

logger = get_logger(__name__)


# ---------------------------------------------------------------------------
# Report loading
# ---------------------------------------------------------------------------


def load_report(report_path: str) -> dict[str, Any]:
    """Load and parse a JSON report file produced by apileaks.

    Raises:
        SystemExit: If the file is missing or not valid JSON.
    """
    path = Path(report_path)
    if not path.exists():
        logger.error("Report file not found", path=report_path)
        sys.exit(f"Error: report file not found: {report_path}")
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except json.JSONDecodeError as exc:
        sys.exit(f"Error: report file is not valid JSON: {report_path} ({exc})")


# ---------------------------------------------------------------------------
# Request extraction
# ---------------------------------------------------------------------------


def _extract_requests_from_report(report: dict[str, Any]) -> list[dict[str, Any]]:
    """Flatten all replayable requests from a report into a uniform list.

    Each entry is a dict with at minimum:
        url       (str)
        method    (str, upper-cased)
        headers   (dict, may be empty)
        params    (dict of query params, may be empty)
        json_body (dict or None)
        source    ("endpoint" | "finding")
        label     (human-readable one-line description)
    """
    requests: list[dict[str, Any]] = []

    # Discovered endpoints (from ``dir``)
    for ep in report.get("discovered_endpoints") or []:
        url = ep.get("url", "")
        method = (ep.get("method") or "GET").upper()
        if not url:
            continue
        requests.append(
            {
                "url": url,
                "method": method,
                "headers": {},
                "params": {},
                "json_body": None,
                "source": "endpoint",
                "label": f"[endpoint] {method} {url}  [{ep.get('status_code', '?')}]",
            }
        )

    # Security findings (from ``scan``, ``owasp``, ``par``)
    for finding in report.get("findings") or []:
        url = finding.get("endpoint", "")
        method = (finding.get("method") or "GET").upper()
        if not url:
            continue
        meta = finding.get("metadata") or {}
        # Best-effort reconstruction of payload / headers from finding metadata
        raw_payload = finding.get("payload") or meta.get("payload")
        json_body = None
        if isinstance(raw_payload, dict):
            json_body = raw_payload
        elif isinstance(raw_payload, str) and raw_payload.strip().startswith("{"):
            try:
                json_body = json.loads(raw_payload)
            except (json.JSONDecodeError, ValueError):
                pass

        extra_headers: dict[str, str] = {}
        if isinstance(meta.get("headers"), dict):
            extra_headers = {k: str(v) for k, v in meta["headers"].items() if k and v is not None}

        severity = finding.get("severity", "")
        category = finding.get("category", "")
        status = finding.get("status_code", "?")
        label = f"[finding|{severity}] {method} {url}  [{status}]  {category}"
        requests.append(
            {
                "url": url,
                "method": method,
                "headers": extra_headers,
                "params": {},
                "json_body": json_body,
                "source": "finding",
                "label": label,
                "finding_id": finding.get("id"),
                "evidence": finding.get("evidence", ""),
            }
        )

    return requests


# ---------------------------------------------------------------------------
# Filtering / selection
# ---------------------------------------------------------------------------


def filter_requests(
    requests: list[dict[str, Any]],
    *,
    url_filter: str | None = None,
    method_filter: str | None = None,
    source_filter: str | None = None,
    index: int | None = None,
) -> list[dict[str, Any]]:
    """Apply optional filters to the flat request list.

    Args:
        requests:      Full list from :func:`_extract_requests_from_report`.
        url_filter:    Substring match against the request URL.
        method_filter: Case-insensitive HTTP method match (e.g. "POST").
        source_filter: ``"endpoint"`` | ``"finding"`` | None (all).
        index:         Return only the item at this 0-based index (after
                       applying the other filters).

    Returns:
        Filtered (and optionally single-element) list.
    """
    result = list(requests)

    if url_filter:
        result = [r for r in result if url_filter.lower() in r["url"].lower()]
    if method_filter:
        result = [r for r in result if r["method"] == method_filter.upper()]
    if source_filter:
        result = [r for r in result if r["source"] == source_filter]
    if index is not None:
        if 0 <= index < len(result):
            result = [result[index]]
        else:
            result = []

    return result


# ---------------------------------------------------------------------------
# HTTP replay
# ---------------------------------------------------------------------------


async def replay_request(
    entry: dict[str, Any],
    *,
    extra_headers: dict[str, str] | None = None,
    jwt_token: str | None = None,
    proxy: str | None = None,
    verify_ssl: bool = True,
    timeout: float = 30.0,
    verbose: bool = True,
) -> dict[str, Any]:
    """Re-issue a single request described by ``entry`` and return a result dict.

    Uses the apileaks ``HTTPRequestEngine`` so the same proxy / TLS / UA logic
    applies consistently.

    Args:
        entry:         Dict from :func:`_extract_requests_from_report`.
        extra_headers: Additional headers injected on top of the entry headers
                       (e.g. operator-supplied ``-H`` values).
        jwt_token:     Bearer token applied to the ``Authorization`` header.
        proxy:         Intercepting proxy URL (http://127.0.0.1:8080, etc.).
        verify_ssl:    Verify TLS certificates.
        timeout:       Per-request timeout in seconds.
        verbose:       Print request/response dump to stdout.

    Returns:
        Dict with keys: method, url, request_headers, request_body,
        status_code, response_headers, response_body, elapsed.
    """
    from core.config import RateLimitConfig
    from utils.http_client import HTTPRequestEngine, RateLimiter, RetryConfig

    # Build merged headers: entry headers < extra_headers < JWT
    merged_headers: dict[str, str] = {}
    merged_headers.update(entry.get("headers") or {})
    if extra_headers:
        merged_headers.update(extra_headers)
    if jwt_token:
        merged_headers["Authorization"] = f"Bearer {jwt_token}"

    # RateLimiter takes a single RateLimitConfig, not bare kwargs (BUG: was
    # `RateLimiter(requests_per_second=10)`, which raised TypeError on every
    # real `apileaks replay <index>` call — see technical-debt/audit-2026-12-full-module-audit.md (Apéndice A)).
    rate_limiter = RateLimiter(RateLimitConfig(requests_per_second=10))
    retry_config = RetryConfig(max_attempts=1)  # replay: no retries

    engine = HTTPRequestEngine(
        rate_limiter=rate_limiter,
        retry_config=retry_config,
        timeout=timeout,
        verify_ssl=verify_ssl if not proxy else False,
        proxy=proxy,
        default_headers=merged_headers,
    )

    method = entry["method"]
    url = entry["url"]
    json_body = entry.get("json_body")
    params = entry.get("params") or {}

    req_kwargs: dict[str, Any] = {}
    if params:
        req_kwargs["params"] = params
    if json_body:
        req_kwargs["json"] = json_body
        merged_headers.setdefault("Content-Type", "application/json")

    try:
        async with engine:
            response = await engine.request(method, url, **req_kwargs)
    except Exception as exc:
        logger.error(
            "Replay request failed",
            url=url,
            method=method,
            error=str(exc),
            error_type=type(exc).__name__,
            exc_info=True,
        )
        raise

    # ---- verbose dump -------------------------------------------------------
    if verbose:
        _print_replay_dump(
            method=method,
            url=url,
            req_headers=merged_headers,
            req_body=json_body,
            status=response.status_code,
            resp_headers=response.headers,
            resp_body=response.text,
            elapsed=response.elapsed,
        )

    return {
        "method": method,
        "url": url,
        "request_headers": merged_headers,
        "request_body": json_body,
        "status_code": response.status_code,
        "response_headers": dict(response.headers),
        "response_body": response.text,
        "elapsed": response.elapsed,
    }


# ---------------------------------------------------------------------------
# Output formatting
# ---------------------------------------------------------------------------

# ANSI colour constants (single source of truth: cli.console)
_RESET = console.RESET
_BOLD = console.BOLD
_CYAN = console.CYAN
_GREEN = console.GREEN
_YELLOW = console.YELLOW
_RED = console.RED
_GRAY = console.GRAY
_MAGENTA = console.MAGENTA


def _status_color(code: int) -> str:
    # Codes below 200 (incl. 0 / 1xx) reset to default, matching the historical
    # behavior; the shared palette helper colors the 2xx-5xx classes.
    if code < 200:
        return _RESET
    return console.status_color(code)


def _print_replay_dump(
    *,
    method: str,
    url: str,
    req_headers: dict[str, str],
    req_body: Any | None,
    status: int,
    resp_headers: dict[str, str],
    resp_body: str,
    elapsed: float,
) -> None:
    """Print a human-readable request/response dump to stdout."""
    sep = "─" * 60

    # ---- REQUEST -----------------------------------------------------------
    click.echo(f"\n{_BOLD}{_CYAN}{'═' * 60}")
    click.echo("  REPLAY REQUEST")
    click.echo(f"{'═' * 60}{_RESET}")

    parsed = urlparse(url)
    path_qs = parsed.path + (f"?{parsed.query}" if parsed.query else "")
    click.echo(f"{_BOLD}{_MAGENTA}{method}{_RESET} {path_qs}  {_GRAY}HTTP/1.1{_RESET}")
    click.echo(f"{_GRAY}Host: {parsed.netloc}{_RESET}")

    for name, value in sorted(req_headers.items()):
        # Redact auth values in output
        if name.lower() == "authorization":
            parts = value.split(" ", 1)
            token_preview = (
                parts[1][:12] + "…"
                if len(parts) > 1 and len(parts[1]) > 12
                else (parts[1] if len(parts) > 1 else "")
            )
            click.echo(f"{_GRAY}{name}: {parts[0]} {token_preview}{_RESET}")
        else:
            click.echo(f"{_GRAY}{name}: {value}{_RESET}")

    if req_body:
        click.echo()
        click.echo(json.dumps(req_body, indent=2))

    # ---- RESPONSE ----------------------------------------------------------
    col = _status_color(status)
    click.echo(f"\n{_BOLD}{_CYAN}{sep}")
    click.echo("  RESPONSE")
    click.echo(f"{sep}{_RESET}")
    click.echo(f"{col}{_BOLD}HTTP/1.1 {status}{_RESET}  {_GRAY}({elapsed:.3f}s){_RESET}")

    # Print response headers (truncated)
    SKIP_HEADERS = {"transfer-encoding", "connection"}
    for name, value in sorted(resp_headers.items()):
        if name.lower() in SKIP_HEADERS:
            continue
        click.echo(f"{_GRAY}{name}: {value}{_RESET}")

    # Print response body (truncated at 4 KB)
    click.echo()
    MAX_BODY = 4096
    body_preview = resp_body[:MAX_BODY] if resp_body else ""
    if len(resp_body or "") > MAX_BODY:
        body_preview += f"\n{_YELLOW}… (truncated, {len(resp_body)} bytes total){_RESET}"

    # Try pretty-print JSON body
    try:
        parsed_body = json.loads(body_preview)
        click.echo(json.dumps(parsed_body, indent=2, ensure_ascii=False))
    except (json.JSONDecodeError, ValueError):
        click.echo(body_preview)

    click.echo(f"{_BOLD}{_CYAN}{'═' * 60}{_RESET}\n")


def print_request_list(requests: list[dict[str, Any]]) -> None:
    """Print an indexed list of replayable requests to stdout."""
    if not requests:
        click.echo("No replayable requests found in report.")
        return
    click.echo(f"\n{_BOLD}{'#':>4}  {'SRC':<9} {'METHOD':<7} {'STATUS':<7} URL{_RESET}")
    click.echo("─" * 80)
    for i, req in enumerate(requests):
        src = req["source"]
        method = req["method"]
        status = req.get("status_code") or (
            req["label"].split("[")[-1].rstrip("]").strip() if "[" in req["label"] else "?"
        )
        url = req["url"]
        # Truncate long URLs
        url_display = url if len(url) <= 55 else url[:52] + "…"
        src_col = _CYAN if src == "endpoint" else _MAGENTA
        click.echo(f"{i:>4}  {src_col}{src:<9}{_RESET} {method:<7} {str(status):<7} {url_display}")
    click.echo()
