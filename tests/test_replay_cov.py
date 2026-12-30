"""
Coverage-focused tests for utils/replay.py.

Exercise the HTTP replay path (replay_request), the output formatter
(_print_replay_dump / _status_color), and the malformed-payload branch of
request extraction. No real network traffic: the HTTP engine is replaced
with an in-memory fake via monkeypatch.
"""

from __future__ import annotations

import asyncio

import pytest

import utils.http_client as http_client
from utils.replay import (
    _extract_requests_from_report,
    _print_replay_dump,
    _status_color,
    replay_request,
)

# ---------------------------------------------------------------------------
# Fake HTTP engine
# ---------------------------------------------------------------------------


class FakeResponse:
    def __init__(self, *, status_code=200, headers=None, text="{}", elapsed=0.123):
        self.status_code = status_code
        self.headers = headers or {"Content-Type": "application/json"}
        self.text = text
        self.elapsed = elapsed


class FakeEngine:
    """Records construction kwargs and returns a canned response."""

    last_instance: FakeEngine | None = None

    def __init__(self, **kwargs):
        self.kwargs = kwargs
        self.request_calls: list[tuple] = []
        self.response = FakeResponse()
        self.raise_on_request: Exception | None = None
        self.entered = False
        FakeEngine.last_instance = self

    async def __aenter__(self):
        self.entered = True
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        return False

    async def request(self, method, url, **kwargs):
        self.request_calls.append((method, url, kwargs))
        if self.raise_on_request is not None:
            raise self.raise_on_request
        return self.response


@pytest.fixture
def patched_engine(monkeypatch):
    """Patch the engine class the replay module imports at call time."""
    monkeypatch.setattr(http_client, "HTTPRequestEngine", FakeEngine)
    FakeEngine.last_instance = None
    return FakeEngine


def _entry(**overrides):
    base = {
        "url": "https://api.example.com/users/1",
        "method": "GET",
        "headers": {"X-Base": "1"},
        "params": {},
        "json_body": None,
        "source": "finding",
        "label": "x",
    }
    base.update(overrides)
    return base


# ---------------------------------------------------------------------------
# replay_request
# ---------------------------------------------------------------------------


class TestReplayRequest:
    def test_success_verbose_dump(self, patched_engine, capsys):
        entry = _entry(
            method="POST",
            json_body={"a": 1},
            params={"q": "x"},
            headers={"X-Base": "1"},
        )
        result = asyncio.run(
            replay_request(
                entry,
                extra_headers={"X-Extra": "2"},
                jwt_token="supersecrettoken1234567890",
                verbose=True,
            )
        )

        assert result["status_code"] == 200
        assert result["method"] == "POST"
        assert result["request_headers"]["X-Extra"] == "2"
        # JWT applied + content-type set because of json body
        assert result["request_headers"]["Authorization"].startswith("Bearer ")
        assert result["request_headers"]["Content-Type"] == "application/json"
        # engine saw params + json
        eng = patched_engine.last_instance
        method, url, kwargs = eng.request_calls[0]
        assert method == "POST"
        assert kwargs["params"] == {"q": "x"}
        assert kwargs["json"] == {"a": 1}
        out = capsys.readouterr().out
        assert "REPLAY REQUEST" in out
        assert "RESPONSE" in out
        # Authorization value is redacted in the dump (token not printed whole)
        assert "supersecrettoken1234567890" not in out

    def test_non_verbose_no_output(self, patched_engine, capsys):
        result = asyncio.run(replay_request(_entry(), verbose=False))
        assert result["status_code"] == 200
        # The request/response dump is not emitted when verbose is False.
        assert "REPLAY REQUEST" not in capsys.readouterr().out

    def test_proxy_disables_ssl_verify(self, patched_engine):
        asyncio.run(
            replay_request(_entry(), proxy="http://127.0.0.1:8080", verify_ssl=True, verbose=False)
        )
        eng = patched_engine.last_instance
        assert eng.kwargs["proxy"] == "http://127.0.0.1:8080"
        # verify_ssl forced False when a proxy is used
        assert eng.kwargs["verify_ssl"] is False

    def test_no_proxy_keeps_ssl_verify(self, patched_engine):
        asyncio.run(replay_request(_entry(), verify_ssl=True, verbose=False))
        assert patched_engine.last_instance.kwargs["verify_ssl"] is True

    def test_request_error_is_reraised(self, patched_engine):
        class Boom(RuntimeError):
            pass

        original_init = FakeEngine.__init__

        def init_with_error(self, **kwargs):
            original_init(self, **kwargs)
            self.raise_on_request = Boom("connection refused")

        patched_engine.__init__ = init_with_error
        try:
            with pytest.raises(Boom):
                asyncio.run(replay_request(_entry(), verbose=False))
        finally:
            patched_engine.__init__ = original_init


# ---------------------------------------------------------------------------
# _status_color
# ---------------------------------------------------------------------------


class TestStatusColor:
    @pytest.mark.parametrize(
        "code",
        [200, 301, 404, 500, 100],
    )
    def test_returns_string_for_each_class(self, code):
        assert isinstance(_status_color(code), str)

    def test_distinct_classes(self):
        colors = {
            _status_color(200),
            _status_color(302),
            _status_color(404),
            _status_color(503),
        }
        # 2xx/3xx/4xx/5xx map to four distinct escape codes
        assert len(colors) == 4


# ---------------------------------------------------------------------------
# _print_replay_dump
# ---------------------------------------------------------------------------


class TestPrintReplayDump:
    def test_json_body_and_auth_redaction(self, capsys):
        _print_replay_dump(
            method="POST",
            url="https://api.example.com/x?y=1",
            req_headers={"Authorization": "Bearer abcdefghijklmnopqrstuvwxyz", "X-A": "b"},
            req_body={"k": "v"},
            status=200,
            resp_headers={"Content-Type": "application/json", "Connection": "keep-alive"},
            resp_body='{"ok": true}',
            elapsed=0.5,
        )
        out = capsys.readouterr().out
        assert "REPLAY REQUEST" in out
        assert "RESPONSE" in out
        # full token not shown
        assert "abcdefghijklmnopqrstuvwxyz" not in out
        # skipped header not shown
        assert "keep-alive" not in out

    def test_short_auth_token_not_truncated(self, capsys):
        _print_replay_dump(
            method="GET",
            url="https://api.example.com/x",
            req_headers={"Authorization": "Bearer short"},
            req_body=None,
            status=404,
            resp_headers={},
            resp_body="plain text body",
            elapsed=0.01,
        )
        out = capsys.readouterr().out
        assert "short" in out
        assert "plain text body" in out

    def test_auth_header_without_scheme(self, capsys):
        _print_replay_dump(
            method="GET",
            url="https://api.example.com/x",
            req_headers={"Authorization": "tokenonly"},
            req_body=None,
            status=301,
            resp_headers={},
            resp_body="",
            elapsed=0.02,
        )
        # no crash; single-token authorization handled
        assert "REPLAY REQUEST" in capsys.readouterr().out

    def test_large_body_truncated(self, capsys):
        big = "A" * 5000
        _print_replay_dump(
            method="GET",
            url="https://api.example.com/big",
            req_headers={},
            req_body=None,
            status=500,
            resp_headers={},
            resp_body=big,
            elapsed=1.5,
        )
        out = capsys.readouterr().out
        assert "truncated" in out
        assert "5000 bytes total" in out


# ---------------------------------------------------------------------------
# _extract_requests_from_report — malformed JSON-string payload branch
# ---------------------------------------------------------------------------


def test_extract_malformed_json_payload_is_ignored():
    report = {
        "findings": [
            {
                "endpoint": "https://api.example.com/x",
                "method": "POST",
                "status_code": 200,
                "severity": "LOW",
                "category": "C",
                "evidence": "",
                "recommendation": "",
                "payload": "{not valid json",
            }
        ]
    }
    reqs = _extract_requests_from_report(report)
    assert len(reqs) == 1
    assert reqs[0]["json_body"] is None
