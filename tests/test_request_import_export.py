# SPDX-License-Identifier: Apache-2.0
# Copyright 2024-2026 Moises Tapia
#
# This file is part of APILeaks (https://github.com/MoisesTapia/apileaks),
# an API security testing tool. Licensed under the Apache License, Version
# 2.0; you may not use this file except in compliance with the License. See
# the LICENSE and NOTICE files in the project root for the full terms.

"""Tests for `req` Burp/HAR import and sqlmap export (request_cmd)."""
from __future__ import annotations

import base64
import json
from typing import Any
from unittest.mock import patch

import click
import pytest
from click.testing import CliRunner

from apileaks import cli
from cli.commands import request_cmd


def _combined(result) -> str:
    out = result.output or ""
    try:
        err = result.stderr or ""
    except (ValueError, AttributeError):
        err = ""
    return out + err


def _capturing_backend(calls: list[dict[str, Any]]):
    """Async stand-in for _execute_request that records how it was called."""

    async def _fake(method: str, url: str, **kwargs: Any) -> dict[str, Any]:
        calls.append({"method": method.upper(), "url": url, "kwargs": kwargs})
        return {
            "method": method.upper(),
            "url": url,
            "request_headers": dict(kwargs.get("headers") or {}),
            "request_body": None,
            "status_code": 200,
            "response_headers": {"Content-Type": "application/json"},
            "response_body": '{"ok": true}',
            "elapsed": 0.01,
        }

    return _fake


def _invoke(args, backend=None):
    runner = CliRunner()
    full = ["--no-banner", "request", *args]
    if backend is not None:
        with patch.object(request_cmd, "_execute_request", backend):
            return runner.invoke(cli, full)
    return runner.invoke(cli, full)


def _write_burp(tmp_path, raw: bytes, b64: bool = True) -> str:
    payload = base64.b64encode(raw).decode() if b64 else raw.decode("latin-1")
    attr = "true" if b64 else "false"
    xml = f'<?xml version="1.0"?>\n<items>\n  <item>\n    <request base64="{attr}">{payload}</request>\n  </item>\n</items>\n'
    p = tmp_path / "burp.xml"
    p.write_text(xml, encoding="utf-8")
    return str(p)


def _write_har(tmp_path) -> str:
    har = {
        "log": {
            "entries": [
                {
                    "request": {
                        "method": "POST",
                        "url": "http://ignored-host/api/v1/thing?a=1",
                        "headers": [
                            {"name": "Host", "value": "api.example.com"},
                            {"name": "Content-Type", "value": "application/json"},
                        ],
                        "postData": {"mimeType": "application/json", "text": '{"q":"x"}'},
                    }
                }
            ]
        }
    }
    p = tmp_path / "history.har"
    p.write_text(json.dumps(har), encoding="utf-8")
    return str(p)


# --------------------------------------------------------------------------- #
# sqlmap export
# --------------------------------------------------------------------------- #


def test_export_sqlmap_writes_file_and_prints(tmp_path):
    out = tmp_path / "req.txt"
    calls: list[dict[str, Any]] = []
    result = _invoke(
        [
            "POST",
            "http://api.example.com/search",
            "--json",
            '{"q":"x"}',
            "--export-sqlmap",
            str(out),
        ],
        backend=_capturing_backend(calls),
    )
    assert result.exit_code == 0, _combined(result)
    assert "sqlmap -r" in _combined(result)
    with open(out, encoding="utf-8", newline="") as fh:  # preserve CRLF
        content = fh.read()
    body = json.dumps({"q": "x"})
    assert content.startswith("POST /search HTTP/1.1\r\n")
    assert "Host: api.example.com" in content
    assert "Content-Type: application/json" in content
    assert f"Content-Length: {len(body.encode())}" in content
    assert content.rstrip().endswith(body)


def test_export_sqlmap_quiet_prints_bare_command(tmp_path):
    out = tmp_path / "req.txt"
    result = _invoke(
        ["GET", "http://api.example.com/x", "--export-sqlmap", str(out), "-q"],
        backend=_capturing_backend([]),
    )
    assert result.exit_code == 0, _combined(result)
    assert "sqlmap -r" in result.output


def test_write_sqlmap_request_file_form(tmp_path):
    out = tmp_path / "f.txt"
    request_cmd._write_sqlmap_request_file(
        path=str(out),
        method="POST",
        url="http://h/login?x=1",
        headers={"User-Agent": "ua"},
        json_body=None,
        form_data={"user": "a", "pass": "b"},
        raw_body=None,
    )
    content = out.read_text(encoding="utf-8")
    assert "POST /login?x=1 HTTP/1.1" in content
    assert "Content-Type: application/x-www-form-urlencoded" in content
    assert content.rstrip().endswith("user=a&pass=b")


# --------------------------------------------------------------------------- #
# Burp / HAR import
# --------------------------------------------------------------------------- #


def test_from_burp_replays_imported_request(tmp_path):
    raw = (
        b"GET /api/v1/search/users?q=test HTTP/1.1\r\n"
        b"Host: target.local\r\n"
        b"X-Custom: abc\r\n\r\n"
    )
    path = _write_burp(tmp_path, raw)
    calls: list[dict[str, Any]] = []
    result = _invoke(["--from-burp", path, "--scheme", "http"], backend=_capturing_backend(calls))
    assert result.exit_code == 0, _combined(result)
    assert len(calls) == 1
    assert calls[0]["method"] == "GET"
    assert calls[0]["url"] == "http://target.local/api/v1/search/users?q=test"
    assert calls[0]["kwargs"]["headers"].get("X-Custom") == "abc"
    # Host/Content-Length are stripped from imported headers
    assert "Host" not in calls[0]["kwargs"]["headers"]


def test_from_har_replays_imported_request(tmp_path):
    path = _write_har(tmp_path)
    calls: list[dict[str, Any]] = []
    result = _invoke(["--from-har", path, "--scheme", "https"], backend=_capturing_backend(calls))
    assert result.exit_code == 0, _combined(result)
    assert calls[0]["method"] == "POST"
    assert calls[0]["url"] == "https://api.example.com/api/v1/thing?a=1"


def test_from_burp_then_export_sqlmap(tmp_path):
    raw = b"GET /x?q=1 HTTP/1.1\r\nHost: h.local\r\n\r\n"
    path = _write_burp(tmp_path, raw)
    out = tmp_path / "r.txt"
    result = _invoke(
        ["--from-burp", path, "--scheme", "http", "--export-sqlmap", str(out)],
        backend=_capturing_backend([]),
    )
    assert result.exit_code == 0, _combined(result)
    assert "GET /x?q=1 HTTP/1.1" in out.read_text(encoding="utf-8")


def test_user_header_overrides_imported(tmp_path):
    raw = b"GET /x HTTP/1.1\r\nHost: h.local\r\nX-Custom: fromfile\r\n\r\n"
    path = _write_burp(tmp_path, raw)
    calls: list[dict[str, Any]] = []
    result = _invoke(
        ["--from-burp", path, "--scheme", "http", "-H", "X-Custom: override"],
        backend=_capturing_backend(calls),
    )
    assert result.exit_code == 0, _combined(result)
    assert calls[0]["kwargs"]["headers"]["X-Custom"] == "override"


# --------------------------------------------------------------------------- #
# Error paths
# --------------------------------------------------------------------------- #


def test_burp_and_har_mutually_exclusive(tmp_path):
    burp = _write_burp(tmp_path, b"GET / HTTP/1.1\r\nHost: h\r\n\r\n")
    har = _write_har(tmp_path)
    result = _invoke(["--from-burp", burp, "--from-har", har])
    assert result.exit_code != 0
    assert "only one of --from-burp or --from-har" in _combined(result)


def test_import_with_body_option_conflicts(tmp_path):
    burp = _write_burp(tmp_path, b"GET / HTTP/1.1\r\nHost: h\r\n\r\n")
    result = _invoke(["--from-burp", burp, "--json", "{}"])
    assert result.exit_code != 0
    assert "cannot be combined" in _combined(result)


def test_missing_method_url_without_import():
    result = _invoke([])
    assert result.exit_code != 0
    assert "--from-burp" in _combined(result)


def test_request_index_out_of_range(tmp_path):
    burp = _write_burp(tmp_path, b"GET / HTTP/1.1\r\nHost: h\r\n\r\n")
    result = _invoke(["--from-burp", burp, "--request-index", "7"])
    assert result.exit_code != 0
    assert "out of range" in _combined(result)


# --------------------------------------------------------------------------- #
# Unit: URL reconstruction
# --------------------------------------------------------------------------- #


def test_reconstruct_url_from_import_path_and_host():
    imp = request_cmd.ImportedRequest(
        method="GET", path="/a/b?x=1", headers={"Host": "h.local"},
        body=None, url_like_fields=[], raw_body=None,
    )
    assert request_cmd._reconstruct_url_from_import(imp, "http") == "http://h.local/a/b?x=1"


def test_reconstruct_url_absolute_path_passthrough():
    imp = request_cmd.ImportedRequest(
        method="GET", path="https://full.example/x", headers={}, body=None,
        url_like_fields=[], raw_body=None,
    )
    assert request_cmd._reconstruct_url_from_import(imp, "http") == "https://full.example/x"


def test_reconstruct_url_no_host_raises():
    imp = request_cmd.ImportedRequest(
        method="GET", path="/x", headers={}, body=None, url_like_fields=[], raw_body=None,
    )
    with pytest.raises(click.ClickException):
        request_cmd._reconstruct_url_from_import(imp, "https")
