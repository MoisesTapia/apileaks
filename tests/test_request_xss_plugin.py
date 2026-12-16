"""Unit tests for the reflected-XSS plugin in ``cli.commands.request_cmd``.

These tests cover the XSS plugin that mirrors the existing SQL-injection
plugin on the ``request`` command:

* ``_check_xss_reflection`` — true only when the active markup is reflected
  verbatim (unescaped) in the response body;
* ``_run_xss_plugin`` — reports a finding when a payload is reflected
  unescaped, and reports none when the application HTML-encodes the input;
* the ``request`` command wires ``--plugin xss --parameters ...`` through to
  the plugin.

No network is used: ``_execute_request`` is patched to return canned bodies
driven by whichever payload was injected.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import patch
from urllib.parse import parse_qs, urlparse

from click.testing import CliRunner

from apileaks import cli
from cli.commands import request_cmd


def _injected_value(url: str, params: dict[str, str] | None, param: str) -> str:
    """Return the value of ``param`` as the plugin injected it.

    The plugin places the payload in the URL query string (URL-encoded) when
    the parameter is not an explicit ``--param``; fall back to the params dict
    otherwise.
    """
    qs = parse_qs(urlparse(url).query, keep_blank_values=True)
    if param in qs:
        return qs[param][0]
    return (params or {}).get(param, "")


# --------------------------------------------------------------------------- #
# _check_xss_reflection
# --------------------------------------------------------------------------- #


def test_reflection_detected_when_markup_verbatim():
    body = "<html><body>Results for <script>alert(1)</script></body></html>"
    assert request_cmd._check_xss_reflection(body, "<script>alert(1)</script>") is True


def test_reflection_not_detected_when_encoded():
    body = "<html><body>Results for &lt;script&gt;alert(1)&lt;/script&gt;</body></html>"
    assert request_cmd._check_xss_reflection(body, "<script>alert(1)</script>") is False


def test_reflection_not_detected_when_absent():
    body = "<html><body>No results found</body></html>"
    assert request_cmd._check_xss_reflection(body, "<svg/onload=alert(1)>") is False


# --------------------------------------------------------------------------- #
# Fake request backends
# --------------------------------------------------------------------------- #


def _make_reflecting_backend(param: str):
    """Return a fake _execute_request that echoes the injected value unescaped."""

    async def _fake(method: str, url: str, **kwargs: Any) -> dict[str, Any]:
        value = _injected_value(url, kwargs.get("params"), param)
        body = f"<html><body>You searched for: {value}</body></html>"
        return {
            "method": method,
            "url": url,
            "status_code": 200,
            "response_body": body,
            "response_headers": {},
            "request_headers": {},
            "request_body": None,
            "elapsed": 0.01,
        }

    return _fake


def _make_encoding_backend(param: str):
    """Return a fake _execute_request that HTML-encodes the injected value."""

    async def _fake(method: str, url: str, **kwargs: Any) -> dict[str, Any]:
        value = _injected_value(url, kwargs.get("params"), param)
        # Strict context: encode the characters every built-in marker relies on
        # (angle brackets and parentheses) so no payload is reflected verbatim.
        safe = (
            value.replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace("(", "&#40;")
            .replace(")", "&#41;")
        )
        body = f"<html><body>You searched for: {safe}</body></html>"
        return {
            "method": method,
            "url": url,
            "status_code": 200,
            "response_body": body,
            "response_headers": {},
            "request_headers": {},
            "request_body": None,
            "elapsed": 0.01,
        }

    return _fake


# --------------------------------------------------------------------------- #
# request command integration (--plugin xss)
# --------------------------------------------------------------------------- #


def test_plugin_xss_reports_reflected_finding():
    runner = CliRunner()
    with patch.object(request_cmd, "_execute_request", _make_reflecting_backend("query")):
        result = runner.invoke(
            cli,
            [
                "--no-banner",
                "request",
                "GET",
                "http://target.local/search?query=test",
                "--plugin",
                "xss",
                "--parameters",
                "query",
            ],
        )

    assert result.exit_code == 0, result.output
    assert "REFLECTED XSS PLUGIN" in result.output
    # At least one payload should be flagged as reflected.
    assert "reflected XSS finding" in result.output


def test_plugin_xss_reports_no_finding_when_encoded():
    runner = CliRunner()
    with patch.object(request_cmd, "_execute_request", _make_encoding_backend("query")):
        result = runner.invoke(
            cli,
            [
                "--no-banner",
                "request",
                "GET",
                "http://target.local/search?query=test",
                "--plugin",
                "xss",
                "--parameters",
                "query",
            ],
        )

    assert result.exit_code == 0, result.output
    assert "REFLECTED XSS PLUGIN" in result.output
    assert "No unescaped reflections detected" in result.output


def test_plugin_xss_requires_parameters():
    runner = CliRunner()
    result = runner.invoke(
        cli,
        [
            "--no-banner",
            "request",
            "GET",
            "http://target.local/search?query=test",
            "--plugin",
            "xss",
        ],
    )
    assert result.exit_code != 0
    assert "--parameters" in (result.output + (result.stderr or ""))


def test_plugin_choice_accepts_xss_and_sqlinjection():
    assert "xss" in request_cmd.SUPPORTED_PLUGINS
    assert "sqlinjection" in request_cmd.SUPPORTED_PLUGINS
