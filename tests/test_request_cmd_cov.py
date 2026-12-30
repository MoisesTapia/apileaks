"""Coverage-focused tests for ``cli.commands.request_cmd``.

These exercise the ``req``/``request`` Click command end to end plus its
helper functions, with the HTTP layer fully mocked -- no real network is
used. The command's main request is driven by patching
``request_cmd._execute_request`` (mirroring the existing request tests),
and ``_execute_request`` itself is covered separately by patching the
``HTTPRequestEngine`` it imports.
"""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import click
import pytest
from click.testing import CliRunner

from apileaks import cli
from cli.commands import request_cmd

# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #


def _combined(result) -> str:
    """Return stdout + stderr for a CliRunner result (stderr may be separate)."""
    out = result.output or ""
    try:
        err = result.stderr or ""
    except (ValueError, AttributeError):
        err = ""
    return out + err


def _make_backend(
    *,
    status_code: int = 200,
    body: str = '{"ok": true}',
    headers: dict[str, str] | None = None,
    request_body: Any = None,
):
    """Return an async stand-in for ``_execute_request`` with canned output."""

    async def _fake(method: str, url: str, **kwargs: Any) -> dict[str, Any]:
        return {
            "method": method.upper(),
            "url": url,
            "request_headers": dict(kwargs.get("headers") or {}),
            "request_body": request_body,
            "status_code": status_code,
            "response_headers": headers or {"Content-Type": "application/json"},
            "response_body": body,
            "elapsed": 0.0123,
        }

    return _fake


def _invoke(args, backend=None):
    runner = CliRunner()
    full = ["--no-banner", "request", *args]
    if backend is not None:
        with patch.object(request_cmd, "_execute_request", backend):
            return runner.invoke(cli, full)
    return runner.invoke(cli, full)


# --------------------------------------------------------------------------- #
# _status_color
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    "code,expected",
    [
        (204, request_cmd._GREEN),
        (301, request_cmd._YELLOW),
        (404, request_cmd._GRAY),
        (503, request_cmd._RED),
        (100, request_cmd._RESET),
    ],
)
def test_status_color(code, expected):
    assert request_cmd._status_color(code) == expected


# --------------------------------------------------------------------------- #
# _parse_fields / _parse_kvpairs
# --------------------------------------------------------------------------- #


def test_parse_fields_string_and_typed():
    out = request_cmd._parse_fields(("name=alice", "age:=30", "tags:=[1,2]"))
    assert out == {"name": "alice", "age": 30, "tags": [1, 2]}


def test_parse_fields_typed_invalid_json_falls_back_to_string():
    out = request_cmd._parse_fields(("x:=not json",))
    assert out == {"x": "not json"}


def test_parse_fields_invalid_raises():
    with pytest.raises(click.BadParameter):
        request_cmd._parse_fields(("novalue",))


def test_parse_kvpairs_ok_and_error():
    assert request_cmd._parse_kvpairs(("a=1", "b=2"), "--param") == {"a": "1", "b": "2"}
    with pytest.raises(click.BadParameter):
        request_cmd._parse_kvpairs(("bad",), "--param")


# --------------------------------------------------------------------------- #
# _highlight_keywords
# --------------------------------------------------------------------------- #


def test_highlight_keywords_wraps_key():
    text = '{\n  "token": "abc"\n}'
    out = request_cmd._highlight_keywords(text, frozenset({"token"}))
    assert request_cmd._MAGENTA in out
    assert "abc" in out


# --------------------------------------------------------------------------- #
# _print_request_dump
# --------------------------------------------------------------------------- #


def _capture(func, *args, **kwargs) -> str:
    """Run a function that uses click.echo and capture the output."""
    runner = CliRunner()

    @click.command()
    def _cmd():
        func(*args, **kwargs)

    return runner.invoke(_cmd, []).output


def test_print_request_dump_json_body_and_auth_header():
    out = _capture(
        request_cmd._print_request_dump,
        method="POST",
        url="https://api.example.com/users?a=1",
        req_headers={
            "Authorization": "Bearer " + ("x" * 40),
            "Host": "ignored",
            "X-Test": "v",
        },
        req_body={"token": "secret-value"},
        req_params={"extra": "y"},
        status=200,
        resp_headers={
            "Content-Type": "application/json",
            "Transfer-Encoding": "chunked",
        },
        resp_body='{"access_token": "zzz"}',
        elapsed=0.5,
    )
    assert "HTTP REQUEST" in out
    assert "RESPONSE" in out
    # long bearer token gets truncated with ellipsis
    assert "..." in out


def test_print_request_dump_short_auth_and_plain_body():
    out = _capture(
        request_cmd._print_request_dump,
        method="GET",
        url="https://api.example.com/",
        req_headers={"Authorization": "Basic short"},
        req_body="raw string body",
        req_params=None,
        status=302,
        resp_headers={"Content-Type": "text/plain"},
        resp_body="hello plain",
        elapsed=0.1,
    )
    assert "raw string body" in out
    assert "hello plain" in out


def test_print_request_dump_json_detected_by_body_prefix():
    out = _capture(
        request_cmd._print_request_dump,
        method="GET",
        url="https://api.example.com/",
        req_headers={},
        req_body=None,
        req_params=None,
        status=200,
        resp_headers={},  # no content-type -> inferred from leading '{'
        resp_body='{"a": 1}',
        elapsed=0.1,
    )
    assert '"a"' in out


def test_print_request_dump_invalid_json_fallback():
    out = _capture(
        request_cmd._print_request_dump,
        method="GET",
        url="https://api.example.com/",
        req_headers={},
        req_body=None,
        req_params=None,
        status=200,
        resp_headers={"Content-Type": "application/json"},
        resp_body="{not valid json",
        elapsed=0.1,
    )
    assert "not valid json" in out


def test_print_request_dump_truncates_large_body():
    big = "x" * 9000
    out = _capture(
        request_cmd._print_request_dump,
        method="GET",
        url="https://api.example.com/",
        req_headers={},
        req_body=None,
        req_params=None,
        status=200,
        resp_headers={"Content-Type": "text/plain"},
        resp_body=big,
        elapsed=0.1,
    )
    assert "body truncated" in out


# --------------------------------------------------------------------------- #
# _print_scan_results
# --------------------------------------------------------------------------- #


def test_print_scan_results_empty():
    out = _capture(request_cmd._print_scan_results, secrets=[], url="u", method="GET")
    assert "no patterns matched" in out


def test_print_scan_results_with_findings():
    secret = SimpleNamespace(pattern_name="aws_access_key", redacted="AKIA…")
    out = _capture(request_cmd._print_scan_results, secrets=[secret], url="u", method="GET")
    assert "SECRET SCAN" in out
    assert "aws_access_key" in out


# --------------------------------------------------------------------------- #
# _inject_param
# --------------------------------------------------------------------------- #


def test_inject_param_in_query_string():
    url, params = request_cmd._inject_param(
        "http://h/p?token=orig", {}, "token", "PAYLOAD"
    )
    assert "token=PAYLOAD" in url
    assert params == {}


def test_inject_param_in_params_dict():
    url, params = request_cmd._inject_param("http://h/p", {"id": "1"}, "id", "PAYLOAD")
    assert url == "http://h/p"
    assert params["id"] == "PAYLOAD"


def test_inject_param_new_added_to_query():
    url, params = request_cmd._inject_param("http://h/p", {}, "new", "PAYLOAD")
    assert "new=PAYLOAD" in url


# --------------------------------------------------------------------------- #
# _load_payloads_from_file
# --------------------------------------------------------------------------- #


def test_load_payloads_plain_text(tmp_path):
    f = tmp_path / "p.txt"
    f.write_text("' OR 1=1--\n# comment\n\nadmin'--\n", encoding="utf-8")
    out = request_cmd._load_payloads_from_file(str(f))
    assert [e["payload"] for e in out] == ["' OR 1=1--", "admin'--"]


def test_load_payloads_json_array_of_strings(tmp_path):
    f = tmp_path / "p.json"
    f.write_text('["a", "b"]', encoding="utf-8")
    out = request_cmd._load_payloads_from_file(str(f))
    assert [e["payload"] for e in out] == ["a", "b"]


def test_load_payloads_json_array_of_objects(tmp_path):
    f = tmp_path / "p.json"
    f.write_text('[{"payload": "x", "label": "L"}]', encoding="utf-8")
    out = request_cmd._load_payloads_from_file(str(f))
    assert out == [{"payload": "x", "label": "L"}]


def test_load_payloads_bad_json(tmp_path):
    f = tmp_path / "p.json"
    f.write_text("[not json", encoding="utf-8")
    with pytest.raises(click.BadParameter):
        request_cmd._load_payloads_from_file(str(f))


def test_load_payloads_json_not_a_list(tmp_path):
    f = tmp_path / "p.json"
    f.write_text('{"a": 1}', encoding="utf-8")
    with pytest.raises(click.BadParameter):
        request_cmd._load_payloads_from_file(str(f))


def test_load_payloads_json_bad_item(tmp_path):
    f = tmp_path / "p.json"
    f.write_text("[123]", encoding="utf-8")
    with pytest.raises(click.BadParameter):
        request_cmd._load_payloads_from_file(str(f))


def test_load_payloads_empty_json_array(tmp_path):
    f = tmp_path / "p.json"
    f.write_text("[]", encoding="utf-8")
    with pytest.raises(click.BadParameter):
        request_cmd._load_payloads_from_file(str(f))


def test_load_payloads_empty_text(tmp_path):
    f = tmp_path / "p.txt"
    f.write_text("# only comment\n\n", encoding="utf-8")
    with pytest.raises(click.BadParameter):
        request_cmd._load_payloads_from_file(str(f))


def test_load_payloads_unreadable_path(tmp_path):
    with pytest.raises(click.BadParameter):
        request_cmd._load_payloads_from_file(str(tmp_path / "missing.txt"))


# --------------------------------------------------------------------------- #
# _check_sqli_indicators / _xss_snippet
# --------------------------------------------------------------------------- #


def test_check_sqli_indicators_matches():
    body = "You have an error in your SQL syntax near line 1"
    assert request_cmd._check_sqli_indicators(body)


def test_check_sqli_indicators_clean():
    assert request_cmd._check_sqli_indicators("all good") == []


def test_xss_snippet_found_and_missing():
    body = "prefix " + ("a" * 100) + "<svg/onload=alert(1)>" + ("b" * 100)
    snippet = request_cmd._xss_snippet(body, "<svg/onload=alert(1)>")
    assert "<svg/onload=alert(1)>" in snippet
    assert request_cmd._xss_snippet("short", "nope") == "short"


# --------------------------------------------------------------------------- #
# _save_to_session
# --------------------------------------------------------------------------- #


def _result_dict(**overrides):
    base = {
        "method": "GET",
        "url": "https://api.example.com/x",
        "request_headers": {"X": "y"},
        "request_body": {"a": 1},
        "status_code": 200,
        "response_headers": {"Content-Type": "application/json"},
        "response_body": "body",
        "elapsed": 0.1,
    }
    base.update(overrides)
    return base


def test_save_to_session_new_file(tmp_path):
    path = tmp_path / "session.json"
    request_cmd._save_to_session(_result_dict(), str(path))
    data = json.loads(path.read_text(encoding="utf-8"))
    assert len(data["findings"]) == 1
    assert data["findings"][0]["method"] == "GET"


def test_save_to_session_appends_existing(tmp_path):
    path = tmp_path / "session.json"
    path.write_text(json.dumps({"findings": [{"id": "req-1"}]}), encoding="utf-8")
    request_cmd._save_to_session(_result_dict(request_body=None), str(path))
    data = json.loads(path.read_text(encoding="utf-8"))
    assert len(data["findings"]) == 2
    assert data["findings"][1]["payload"] is None


def test_save_to_session_corrupt_file_resets(tmp_path):
    path = tmp_path / "session.json"
    path.write_text("not json", encoding="utf-8")
    request_cmd._save_to_session(_result_dict(), str(path))
    data = json.loads(path.read_text(encoding="utf-8"))
    assert len(data["findings"]) == 1


# --------------------------------------------------------------------------- #
# _execute_request  (mock the HTTP engine, no network)
# --------------------------------------------------------------------------- #


class _FakeResponse:
    def __init__(self, status_code=200, headers=None, text="resp", elapsed=0.02):
        self.status_code = status_code
        self.headers = headers or {"Content-Type": "application/json"}
        self.text = text
        self.elapsed = elapsed


class _FakeEngine:
    last_init: dict[str, Any] = {}
    last_request: dict[str, Any] = {}
    raise_exc: Exception | None = None

    def __init__(self, **kwargs):
        _FakeEngine.last_init = kwargs

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def request(self, method, url, **kwargs):
        _FakeEngine.last_request = {"method": method, "url": url, "kwargs": kwargs}
        if _FakeEngine.raise_exc is not None:
            raise _FakeEngine.raise_exc
        return _FakeResponse()


def _run_execute(**overrides):
    kwargs = {
        "headers": {"H": "v"},
        "json_body": None,
        "form_data": None,
        "raw_body": None,
        "params": {},
        "proxy": None,
        "verify_ssl": True,
        "timeout": 5.0,
        "follow_redirects": False,
    }
    kwargs.update(overrides)
    return asyncio.run(request_cmd._execute_request("get", "https://h/p", **kwargs))


def test_execute_request_json_body():
    _FakeEngine.raise_exc = None
    with patch("utils.http_client.HTTPRequestEngine", _FakeEngine):
        out = _run_execute(json_body={"a": 1}, params={"q": "1"})
    assert out["status_code"] == 200
    assert out["method"] == "GET"
    assert _FakeEngine.last_request["kwargs"]["json"] == {"a": 1}
    assert _FakeEngine.last_request["kwargs"]["params"] == {"q": "1"}


def test_execute_request_form_data():
    _FakeEngine.raise_exc = None
    with patch("utils.http_client.HTTPRequestEngine", _FakeEngine):
        _run_execute(form_data={"a": "1"})
    assert _FakeEngine.last_request["kwargs"]["data"] == {"a": "1"}


def test_execute_request_raw_body():
    _FakeEngine.raise_exc = None
    with patch("utils.http_client.HTTPRequestEngine", _FakeEngine):
        _run_execute(raw_body="hello")
    assert _FakeEngine.last_request["kwargs"]["data"] == b"hello"


def test_execute_request_proxy_disables_verify():
    _FakeEngine.raise_exc = None
    with patch("utils.http_client.HTTPRequestEngine", _FakeEngine):
        _run_execute(proxy="http://127.0.0.1:8080", verify_ssl=True)
    assert _FakeEngine.last_init["verify_ssl"] is False
    assert _FakeEngine.last_init["proxy"] == "http://127.0.0.1:8080"


def test_execute_request_wraps_exception():
    _FakeEngine.raise_exc = RuntimeError("boom")
    with patch("utils.http_client.HTTPRequestEngine", _FakeEngine):
        with pytest.raises(click.ClickException) as ei:
            _run_execute()
    assert "Request failed" in str(ei.value)
    _FakeEngine.raise_exc = None


# --------------------------------------------------------------------------- #
# request command -- display paths
# --------------------------------------------------------------------------- #


def test_cmd_text_output_default():
    result = _invoke(["GET", "https://api.example.com/x"], backend=_make_backend())
    assert result.exit_code == 0, result.output
    assert "HTTP REQUEST" in result.output


def test_cmd_quiet_prints_only_body():
    result = _invoke(
        ["GET", "https://api.example.com/x", "--quiet"],
        backend=_make_backend(body="BODYONLY"),
    )
    assert result.exit_code == 0
    assert "BODYONLY" in result.output
    assert "HTTP REQUEST" not in result.output


def test_cmd_json_output():
    result = _invoke(
        ["GET", "https://api.example.com/x", "--output", "json"],
        backend=_make_backend(),
    )
    assert result.exit_code == 0
    parsed = json.loads(result.output)
    assert parsed["status_code"] == 200
    assert parsed["method"] == "GET"


def test_cmd_json_output_with_scan():
    finding = SimpleNamespace(pattern_name="aws_access_key", redacted="AKIA…")
    with patch("utils.secret_scanner.scan_for_secrets", return_value=[finding]):
        result = _invoke(
            ["GET", "https://api.example.com/x", "--output", "json", "--scan-response"],
            backend=_make_backend(),
        )
    assert result.exit_code == 0
    parsed = json.loads(result.output)
    assert parsed["secrets_found"][0]["pattern"] == "aws_access_key"


def test_cmd_text_with_scan_findings():
    finding = SimpleNamespace(pattern_name="jwt", redacted="eyJ…")
    with patch("utils.secret_scanner.scan_for_secrets", return_value=[finding]):
        result = _invoke(
            ["GET", "https://api.example.com/x", "--scan-response"],
            backend=_make_backend(),
        )
    assert result.exit_code == 0
    assert "SECRET SCAN" in result.output


def test_cmd_text_with_scan_clean():
    with patch("utils.secret_scanner.scan_for_secrets", return_value=[]):
        result = _invoke(
            ["GET", "https://api.example.com/x", "--scan-response"],
            backend=_make_backend(),
        )
    assert result.exit_code == 0
    assert "no patterns matched" in result.output


# --------------------------------------------------------------------------- #
# request command -- parsing branches
# --------------------------------------------------------------------------- #


def test_cmd_fields_build_json_body():
    captured: dict[str, Any] = {}

    async def _fake(method, url, **kwargs):
        captured["json_body"] = kwargs.get("json_body")
        captured["headers"] = kwargs.get("headers")
        return {
            "method": method.upper(),
            "url": url,
            "request_headers": dict(kwargs.get("headers") or {}),
            "request_body": kwargs.get("json_body"),
            "status_code": 200,
            "response_headers": {},
            "response_body": "{}",
            "elapsed": 0.01,
        }

    result = _invoke(
        ["POST", "https://api.example.com/x", "name=alice", "age:=30"],
        backend=_fake,
    )
    assert result.exit_code == 0, result.output
    assert captured["json_body"] == {"name": "alice", "age": 30}
    assert captured["headers"]["Content-Type"] == "application/json"


def test_cmd_form_and_param_and_jwt():
    captured: dict[str, Any] = {}

    async def _fake(method, url, **kwargs):
        captured.update(kwargs)
        return {
            "method": method.upper(),
            "url": url,
            "request_headers": dict(kwargs.get("headers") or {}),
            "request_body": kwargs.get("form_data"),
            "status_code": 200,
            "response_headers": {},
            "response_body": "{}",
            "elapsed": 0.01,
        }

    result = _invoke(
        [
            "POST",
            "https://api.example.com/x",
            "--form",
            "a=1",
            "--param",
            "q=2",
            "--jwt",
            "mytoken",
        ],
        backend=_fake,
    )
    assert result.exit_code == 0, result.output
    assert captured["form_data"] == {"a": "1"}
    assert captured["params"] == {"q": "2"}
    assert captured["headers"]["Authorization"] == "Bearer mytoken"
    assert captured["headers"]["Content-Type"] == "application/x-www-form-urlencoded"


def test_cmd_raw_body():
    captured: dict[str, Any] = {}

    async def _fake(method, url, **kwargs):
        captured.update(kwargs)
        return {
            "method": method.upper(),
            "url": url,
            "request_headers": {},
            "request_body": None,
            "status_code": 200,
            "response_headers": {},
            "response_body": "{}",
            "elapsed": 0.01,
        }

    result = _invoke(
        ["POST", "https://api.example.com/x", "--raw", "payload"],
        backend=_fake,
    )
    assert result.exit_code == 0, result.output
    assert captured["raw_body"] == "payload"


def test_cmd_json_string_body():
    result = _invoke(
        ["POST", "https://api.example.com/x", "--json", '{"k": "v"}'],
        backend=_make_backend(),
    )
    assert result.exit_code == 0, result.output


# --------------------------------------------------------------------------- #
# request command -- error / warning branches
# --------------------------------------------------------------------------- #


def test_cmd_bad_json_body():
    result = _invoke(
        ["POST", "https://api.example.com/x", "--json", "{not json"],
        backend=_make_backend(),
    )
    assert result.exit_code != 0
    assert "not valid JSON" in _combined(result)


def test_cmd_conflicting_body_options():
    result = _invoke(
        ["POST", "https://api.example.com/x", "--json", "{}", "--raw", "x"],
        backend=_make_backend(),
    )
    assert result.exit_code != 0
    assert "Conflicting body options" in _combined(result)


def test_cmd_nonstandard_method_warns():
    result = _invoke(["FOO", "https://api.example.com/x"], backend=_make_backend())
    assert result.exit_code == 0
    assert "not a standard HTTP method" in _combined(result)


def test_cmd_url_auto_prefix_https():
    captured: dict[str, Any] = {}

    async def _fake(method, url, **kwargs):
        captured["url"] = url
        return {
            "method": method.upper(),
            "url": url,
            "request_headers": {},
            "request_body": None,
            "status_code": 200,
            "response_headers": {},
            "response_body": "{}",
            "elapsed": 0.01,
        }

    result = _invoke(["GET", "api.example.com/x"], backend=_fake)
    assert result.exit_code == 0, result.output
    assert captured["url"].startswith("https://")
    assert "Prefixed URL" in _combined(result)


def test_cmd_plugin_requires_parameters():
    result = _invoke(
        ["GET", "https://api.example.com/x", "--plugin", "sqlinjection"],
        backend=_make_backend(),
    )
    assert result.exit_code != 0
    assert "--parameters" in _combined(result)


def test_cmd_fail_on_error_exit_1():
    result = _invoke(
        ["GET", "https://api.example.com/x", "--fail-on-error"],
        backend=_make_backend(status_code=500),
    )
    assert result.exit_code == 1


def test_cmd_request_failure_surfaces_click_exception():
    async def _boom(method, url, **kwargs):
        raise click.ClickException("Request failed: X")

    result = _invoke(["GET", "https://api.example.com/x"], backend=_boom)
    assert result.exit_code != 0
    assert "Request failed" in _combined(result)


def test_cmd_unexpected_error_wrapped():
    async def _boom(method, url, **kwargs):
        raise RuntimeError("weird")

    result = _invoke(["GET", "https://api.example.com/x"], backend=_boom)
    assert result.exit_code != 0
    assert "Unexpected error" in _combined(result)


# --------------------------------------------------------------------------- #
# request command -- session + plugins
# --------------------------------------------------------------------------- #


def test_cmd_save_session(tmp_path):
    path = tmp_path / "sess.json"
    result = _invoke(
        ["GET", "https://api.example.com/x", "--save-session", str(path)],
        backend=_make_backend(),
    )
    assert result.exit_code == 0, _combined(result)
    data = json.loads(path.read_text(encoding="utf-8"))
    assert len(data["findings"]) == 1


def test_cmd_plugin_sqli_runs():
    result = _invoke(
        [
            "GET",
            "https://api.example.com/x?token=t",
            "--plugin",
            "sqlinjection",
            "--parameters",
            "token",
        ],
        backend=_make_backend(body="normal response"),
    )
    assert result.exit_code == 0, _combined(result)
    assert "SQL INJECTION PLUGIN" in result.output


def test_cmd_plugin_sqli_detects_error_pattern():
    async def _fake(method, url, **kwargs):
        # Any injected request returns an SQL error -> POSSIBLE HIT
        return {
            "method": method.upper(),
            "url": url,
            "request_headers": {},
            "request_body": None,
            "status_code": 200,
            "response_headers": {},
            "response_body": "You have an error in your SQL syntax",
            "elapsed": 0.01,
        }

    result = _invoke(
        [
            "GET",
            "https://api.example.com/x?token=t",
            "--plugin",
            "sqlinjection",
            "--parameters",
            "token",
        ],
        backend=_fake,
    )
    assert result.exit_code == 0, _combined(result)
    assert "potential SQLi finding" in result.output


def test_cmd_plugin_xss_runs():
    result = _invoke(
        [
            "GET",
            "https://api.example.com/x?q=t",
            "--plugin",
            "xss",
            "--parameters",
            "q",
        ],
        backend=_make_backend(body="<html>safe</html>"),
    )
    assert result.exit_code == 0, _combined(result)
    assert "REFLECTED XSS PLUGIN" in result.output


def test_cmd_plugin_sqli_with_payload_file(tmp_path):
    pf = tmp_path / "payloads.txt"
    pf.write_text("' OR 1=1--\nadmin'--\n", encoding="utf-8")
    result = _invoke(
        [
            "GET",
            "https://api.example.com/x?token=t",
            "--plugin",
            "sqlinjection",
            "--parameters",
            "token",
            "--payload-file",
            str(pf),
        ],
        backend=_make_backend(body="clean"),
    )
    assert result.exit_code == 0, _combined(result)
    assert "Loaded 2 payloads" in _combined(result)


def test_cmd_plugin_xss_with_payload_file(tmp_path):
    pf = tmp_path / "payloads.txt"
    pf.write_text("<script>alert(1)</script>\n", encoding="utf-8")
    result = _invoke(
        [
            "GET",
            "https://api.example.com/x?q=t",
            "--plugin",
            "xss",
            "--parameters",
            "q",
            "--payload-file",
            str(pf),
        ],
        backend=_make_backend(body="clean"),
    )
    assert result.exit_code == 0, _combined(result)
    assert "Loaded 1 payloads" in _combined(result)


def test_cmd_plugin_sqli_request_error_marks_error():
    calls = {"n": 0}

    async def _fake(method, url, **kwargs):
        calls["n"] += 1
        if calls["n"] == 1:
            # baseline request succeeds
            return {
                "method": method.upper(),
                "url": url,
                "request_headers": {},
                "request_body": None,
                "status_code": 200,
                "response_headers": {},
                "response_body": "ok",
                "elapsed": 0.01,
            }
        raise click.ClickException("Request failed: boom")

    result = _invoke(
        [
            "GET",
            "https://api.example.com/x?token=t",
            "--plugin",
            "sqlinjection",
            "--parameters",
            "token",
        ],
        backend=_fake,
    )
    assert result.exit_code == 0, _combined(result)
    assert "ERROR" in result.output
