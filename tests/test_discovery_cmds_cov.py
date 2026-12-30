"""Coverage-focused unit tests for ``cli.commands.discovery_cmds``.

These tests exercise the discovery command family (``dir``, ``par``, ``brute``)
and their helper functions WITHOUT performing any real network/scan work. The
single orchestration entry point ``cli.runner.run_enhanced_apileak`` is patched
out (and the spec-brute async core is patched/faked) so option parsing,
validation, flag plumbing, wordlist resolution and error paths are covered in
isolation.

Pure helpers are called directly; the Click commands are driven through
``click.testing.CliRunner`` against the registered root ``cli`` group.
"""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import click
import pytest
from click.testing import CliRunner

import cli.commands.discovery_cmds as dc
from apileaks import cli
from utils.discovery_session import DiscoveryResult

TARGET = "https://api.example.com"


def _runner():
    return CliRunner()


# ===========================================================================
# _validate_secret_patterns
# ===========================================================================

def test_validate_secret_patterns_none_returns_none():
    assert dc._validate_secret_patterns(None, None, None) is None


def test_validate_secret_patterns_valid(tmp_path):
    p = tmp_path / "patterns.json"
    p.write_text(json.dumps({"aws": r"AKIA[0-9A-Z]{16}"}), encoding="utf-8")
    result = dc._validate_secret_patterns(None, None, str(p))
    assert result == {"aws": r"AKIA[0-9A-Z]{16}"}


def test_validate_secret_patterns_invalid_json(tmp_path):
    p = tmp_path / "bad.json"
    p.write_text("{not json", encoding="utf-8")
    with pytest.raises(click.BadParameter, match="not valid JSON"):
        dc._validate_secret_patterns(None, None, str(p))


def test_validate_secret_patterns_not_object(tmp_path):
    p = tmp_path / "list.json"
    p.write_text(json.dumps([1, 2, 3]), encoding="utf-8")
    with pytest.raises(click.BadParameter, match="non-empty JSON object"):
        dc._validate_secret_patterns(None, None, str(p))


def test_validate_secret_patterns_empty_object(tmp_path):
    p = tmp_path / "empty.json"
    p.write_text("{}", encoding="utf-8")
    with pytest.raises(click.BadParameter, match="non-empty JSON object"):
        dc._validate_secret_patterns(None, None, str(p))


def test_validate_secret_patterns_non_string_entry(tmp_path):
    p = tmp_path / "bad_entry.json"
    p.write_text(json.dumps({"name": 123}), encoding="utf-8")
    with pytest.raises(click.BadParameter, match="string name to a string"):
        dc._validate_secret_patterns(None, None, str(p))


def test_validate_secret_patterns_bad_regex(tmp_path):
    p = tmp_path / "bad_regex.json"
    p.write_text(json.dumps({"broken": "("}), encoding="utf-8")
    with pytest.raises(click.BadParameter, match="is invalid"):
        dc._validate_secret_patterns(None, None, str(p))


# ===========================================================================
# _read_wordlist_entries
# ===========================================================================

def test_read_wordlist_entries_from_file(tmp_path):
    p = tmp_path / "wl.txt"
    p.write_text("admin\n# comment\n\n  users  \n", encoding="utf-8")
    assert dc._read_wordlist_entries(str(p)) == ["admin", "users"]


def test_read_wordlist_entries_from_stdin(monkeypatch):
    monkeypatch.setattr(dc.sys, "stdin", SimpleNamespace(read=lambda: "a\n#c\nb\n"))
    assert dc._read_wordlist_entries("-") == ["a", "b"]


def test_read_wordlist_entries_assetnote(tmp_path):
    resolved = tmp_path / "cache.txt"
    resolved.write_text("p1\np2\n", encoding="utf-8")
    with patch("utils.wordlist_manager.resolve_wordlist", return_value=str(resolved)):
        assert dc._read_wordlist_entries("assetnote:api-routes") == ["p1", "p2"]


# ===========================================================================
# _load_spec_seeds / _build_dir_spec_schema
# ===========================================================================

def test_load_spec_seeds_openapi_error(tmp_path):
    p = tmp_path / "spec.json"
    p.write_text("{}", encoding="utf-8")
    with patch.object(dc, "_parse_spec_document", side_effect=dc.SpecImportError("boom")):
        with pytest.raises(dc.SpecImportError, match="OpenAPI source"):
            dc._load_spec_seeds([str(p)], [])


def test_load_spec_seeds_postman_error(tmp_path):
    p = tmp_path / "coll.json"
    p.write_text("{}", encoding="utf-8")
    with patch.object(dc, "_parse_spec_document", side_effect=dc.SpecImportError("boom")):
        with pytest.raises(dc.SpecImportError, match="Postman source"):
            dc._load_spec_seeds([], [str(p)])


def test_load_spec_seeds_success():
    seed = SimpleNamespace(path="/a", method="GET")
    with patch.object(dc, "_parse_spec_document", return_value={}), patch.object(
        dc, "import_openapi", return_value=[seed]
    ), patch.object(dc, "import_postman", return_value=[]):
        seeds = dc._load_spec_seeds(["x"], [])
    assert seeds == [seed]


def test_build_dir_spec_schema_none_when_no_sources():
    assert dc._build_dir_spec_schema([], []) is None


def test_build_dir_spec_schema_empty_schema_returns_none():
    empty = SimpleNamespace(operations=[], security_schemes=[], seeds=[])
    with patch.object(dc, "_parse_spec_document", return_value={}), patch.object(
        dc, "import_schema", return_value=empty
    ):
        assert dc._build_dir_spec_schema(["spec.json"], []) is None


def test_build_dir_spec_schema_with_operations():
    schema = SimpleNamespace(
        operations=["op1"], security_schemes=["sec"], seeds=["s1"]
    )
    postman = SimpleNamespace(operations=["op2"], security_schemes=[], seeds=["s2"])
    with patch.object(dc, "_parse_spec_document", return_value={}), patch.object(
        dc, "import_schema", return_value=schema
    ), patch.object(dc, "import_postman_schema", return_value=postman):
        result = dc._build_dir_spec_schema(["o.json"], ["p.json"])
    assert result is not None
    assert "op1" in result.operations and "op2" in result.operations


def test_build_dir_spec_schema_reraises_spec_error():
    with patch.object(dc, "_parse_spec_document", side_effect=dc.SpecImportError("x")):
        with pytest.raises(dc.SpecImportError):
            dc._build_dir_spec_schema(["o.json"], [])


# ===========================================================================
# _resolve_dir_candidates
# ===========================================================================

def test_resolve_dir_candidates_single_file_backward_compat():
    candidate_set, seed_methods, wordlist_path = dc._resolve_dir_candidates(
        ["only.txt"], [], []
    )
    assert candidate_set is None
    assert seed_methods == {}
    assert wordlist_path == "only.txt"


def test_resolve_dir_candidates_default_wordlist():
    candidate_set, seed_methods, wordlist_path = dc._resolve_dir_candidates([], [], [])
    assert candidate_set is None
    assert wordlist_path is None


def test_resolve_dir_candidates_merged_with_specs(tmp_path):
    wl = tmp_path / "wl.txt"
    wl.write_text("admin\nusers\n", encoding="utf-8")
    seed = SimpleNamespace(path="/pets", method="GET")
    with patch.object(dc, "_load_spec_seeds", return_value=[seed]), patch.object(
        dc, "merge_candidates", return_value={"/admin", "/users", "/pets"}
    ), patch.object(dc, "normalize_candidate_path", side_effect=lambda p: p):
        candidate_set, seed_methods, wordlist_path = dc._resolve_dir_candidates(
            [str(wl), str(wl)], ["spec.json"], []
        )
    assert wordlist_path is None
    assert seed_methods == {"/pets": ["GET"]}
    assert candidate_set == {"/admin", "/users", "/pets"}


def test_resolve_dir_candidates_seed_without_path(tmp_path):
    wl = tmp_path / "wl.txt"
    wl.write_text("a\n", encoding="utf-8")
    seed = SimpleNamespace(path="", method="GET")
    with patch.object(dc, "_load_spec_seeds", return_value=[seed]), patch.object(
        dc, "merge_candidates", return_value=set()
    ), patch.object(dc, "normalize_candidate_path", return_value=""):
        _, seed_methods, _ = dc._resolve_dir_candidates([str(wl)], ["spec.json"], [])
    assert seed_methods == {}


# ===========================================================================
# _resolve_par_candidates
# ===========================================================================

def test_resolve_par_candidates_merges_and_dedups(tmp_path):
    a = tmp_path / "a.txt"
    a.write_text("id\npage\n", encoding="utf-8")
    b = tmp_path / "b.txt"
    b.write_text("page\nlimit\n", encoding="utf-8")
    assert dc._resolve_par_candidates([str(a), str(b)]) == ["id", "page", "limit"]


def test_resolve_par_candidates_unreadable_raises():
    with pytest.raises(ValueError, match="unreadable wordlist file"):
        dc._resolve_par_candidates(["/no/such/file/at/all.txt"])


def test_resolve_par_candidates_default(tmp_path):
    fake = tmp_path / "params.txt"
    fake.write_text("q\n", encoding="utf-8")
    with patch.object(dc, "DEFAULT_PARAMETER_WORDLIST", str(fake)):
        assert dc._resolve_par_candidates([]) == ["q"]


# ===========================================================================
# _looks_like_spec
# ===========================================================================

def test_looks_like_spec_non_2xx():
    assert dc._looks_like_spec(404, b'{"openapi":"3.0"}', "application/json") is False


def test_looks_like_spec_html_rejected():
    assert dc._looks_like_spec(200, b"<html></html>", "text/html") is False


def test_looks_like_spec_match():
    assert dc._looks_like_spec(200, b'{"openapi":"3.0.0"}', "application/json") is True


def test_looks_like_spec_no_keyword():
    assert dc._looks_like_spec(200, b"plain body nothing", "text/plain") is False


# ===========================================================================
# _load_spec_brute_wordlist
# ===========================================================================

def test_load_spec_brute_wordlist_strips(tmp_path):
    p = tmp_path / "spec_files.txt"
    p.write_text("/swagger.json\n# comment\n\nopenapi.json\n", encoding="utf-8")
    assert dc._load_spec_brute_wordlist(str(p)) == ["swagger.json", "openapi.json"]


def test_load_spec_brute_wordlist_oserror():
    with pytest.raises(click.BadParameter, match="cannot be read"):
        dc._load_spec_brute_wordlist("/no/such/spec/wordlist.txt")


# ===========================================================================
# _build_discovery_progress
# ===========================================================================

def test_build_discovery_progress_disabled_in_ci():
    prog = dc._build_discovery_progress(ci_mode=True, max_requests=100)
    assert prog.enabled is False


def test_build_discovery_progress_enabled_when_tty(monkeypatch):
    monkeypatch.setattr(dc.sys, "stdout", SimpleNamespace(isatty=lambda: True))
    prog = dc._build_discovery_progress(ci_mode=False, max_requests=50)
    assert prog.enabled is True


# ===========================================================================
# select_scope_records / ScanScopeError
# ===========================================================================

def _rec(status, endpoint_status="valid"):
    return DiscoveryResult(
        url=f"{TARGET}/x", method="GET", status_code=status, endpoint_status=endpoint_status
    )


def test_select_scope_records_status_class():
    recs = [_rec(200), _rec(301), _rec(404)]
    selected = dc.select_scope_records(recs, "2xx")
    assert selected == [recs[0]]


def test_select_scope_records_endpoint_status():
    recs = [_rec(200, "valid"), _rec(401, "auth_required")]
    selected = dc.select_scope_records(recs, "auth_required")
    assert selected == [recs[1]]


def test_select_scope_records_unknown_raises():
    with pytest.raises(dc.ScanScopeError, match="Unrecognized"):
        dc.select_scope_records([], "nonsense")


# ===========================================================================
# dir command — error / validation paths
# ===========================================================================

def test_dir_requires_target():
    with patch("cli.runner.run_enhanced_apileak") as run:
        result = _runner().invoke(cli, ["--no-banner", "dir"])
    assert result.exit_code != 0
    run.assert_not_called()


def test_dir_basic_auth_jwt_conflict():
    with patch("cli.runner.run_enhanced_apileak") as run:
        result = _runner().invoke(
            cli,
            [
                "--no-banner", "dir", "--target", TARGET,
                "--basic-auth", "user:pass", "--jwt", "token",
            ],
        )
    assert result.exit_code != 0
    run.assert_not_called()


def test_dir_marker_only_no_marker_errors():
    with patch("cli.runner.run_enhanced_apileak") as run:
        result = _runner().invoke(
            cli,
            ["--no-banner", "dir", "--target", TARGET, "--fuzz-keyword", "FUZZ"],
        )
    assert result.exit_code != 0
    assert "no Fuzz_Marker" in result.output
    run.assert_not_called()


def test_dir_invalid_scan_scope_errors():
    with patch("cli.runner.run_enhanced_apileak") as run:
        result = _runner().invoke(
            cli,
            ["--no-banner", "dir", "--target", TARGET, "--scan-scope", "bogus"],
        )
    assert result.exit_code != 0
    assert "Unrecognized" in result.output
    run.assert_not_called()


def test_dir_invalid_match_expression_errors():
    with patch("cli.runner.run_enhanced_apileak") as run:
        result = _runner().invoke(
            cli,
            ["--no-banner", "dir", "--target", TARGET, "--match-size", "notanumber"],
        )
    assert result.exit_code != 0
    run.assert_not_called()


def test_dir_resume_missing_checkpoint_errors():
    with patch("cli.runner.run_enhanced_apileak") as run:
        result = _runner().invoke(
            cli,
            ["--no-banner", "dir", "--target", TARGET, "--resume", "/no/such/cp.json"],
        )
    assert result.exit_code != 0
    run.assert_not_called()


def test_dir_empty_candidate_set_reports_and_skips(tmp_path):
    empty_wl = tmp_path / "empty.txt"
    empty_wl.write_text("# only comments\n\n", encoding="utf-8")
    other = tmp_path / "other.txt"
    other.write_text("# also empty\n", encoding="utf-8")
    with patch("cli.runner.run_enhanced_apileak") as run:
        # Two wordlists -> merged candidate-set mode; both empty => no candidates.
        result = _runner().invoke(
            cli,
            [
                "--no-banner", "dir", "--target", TARGET,
                "--wordlist", str(empty_wl), "--wordlist", str(other),
            ],
        )
    assert result.exit_code == 0
    assert "No candidates available" in result.output
    run.assert_not_called()


def test_dir_success_runs_engine(tmp_path):
    wl = tmp_path / "wl.txt"
    wl.write_text("admin\nusers\n", encoding="utf-8")
    with patch("cli.runner.run_enhanced_apileak", new_callable=AsyncMock) as run:
        result = _runner().invoke(
            cli,
            ["--no-banner", "dir", "--target", TARGET, "--wordlist", str(wl)],
        )
    assert result.exit_code == 0, result.output
    run.assert_awaited()


def test_dir_triage_path_delegates(tmp_path):
    wl = tmp_path / "wl.txt"
    wl.write_text("admin\n", encoding="utf-8")
    with patch.object(dc, "_run_dir_triage") as triage:
        result = _runner().invoke(
            cli,
            [
                "--no-banner", "dir", "--target", TARGET,
                "--wordlist", str(wl), "--interactive", "--ci-mode",
            ],
        )
    assert result.exit_code == 0, result.output
    triage.assert_called_once()


def test_dir_brute_spec_mode_delegates():
    with patch.object(dc, "_run_spec_brute") as brute:
        result = _runner().invoke(
            cli,
            ["--no-banner", "dir", "--target", TARGET, "--brute-spec"],
        )
    assert result.exit_code == 0, result.output
    brute.assert_called_once()


def test_dir_brute_spec_requires_target():
    with patch.object(dc, "_run_spec_brute") as brute:
        result = _runner().invoke(cli, ["--no-banner", "dir", "--brute-spec"])
    assert result.exit_code != 0
    assert "requires --target" in result.output
    brute.assert_not_called()


def test_dir_multi_target_runs_each(tmp_path):
    hosts = tmp_path / "hosts.txt"
    hosts.write_text("https://a.example.com\nhttps://b.example.com\n", encoding="utf-8")
    summary = {
        "target": "x", "endpoints": 1, "valid": 1, "auth_required": 0,
        "error": None, "report_files": [],
    }
    with patch.object(dc, "_run_dir_core", return_value=dict(summary)) as core:
        result = _runner().invoke(
            cli,
            ["--no-banner", "dir", "--target-file", str(hosts)],
        )
    assert result.exit_code == 0, result.output
    assert core.call_count == 2
    assert "MULTI-TARGET SUMMARY" in result.output


def test_dir_single_target_error_propagates(tmp_path):
    wl = tmp_path / "wl.txt"
    wl.write_text("a\n", encoding="utf-8")
    summary = {
        "target": TARGET, "endpoints": 0, "valid": 0, "auth_required": 0,
        "error": "something broke", "report_files": [],
    }
    with patch.object(dc, "_run_dir_core", return_value=summary):
        result = _runner().invoke(
            cli,
            ["--no-banner", "dir", "--target", TARGET, "--wordlist", str(wl)],
        )
    assert result.exit_code != 0
    assert "something broke" in result.output


# ===========================================================================
# par command
# ===========================================================================

def test_par_requires_target():
    with patch("cli.runner.run_enhanced_apileak") as run:
        result = _runner().invoke(cli, ["--no-banner", "par"])
    assert result.exit_code != 0
    run.assert_not_called()


def test_par_user_agent_conflict():
    with patch("cli.runner.run_enhanced_apileak") as run:
        result = _runner().invoke(
            cli,
            [
                "--no-banner", "par", "--target", TARGET,
                "--user-agent-random", "--user-agent-custom", "x",
            ],
        )
    assert result.exit_code != 0
    run.assert_not_called()


def test_par_invalid_selector_errors():
    with patch("cli.runner.run_enhanced_apileak") as run:
        result = _runner().invoke(
            cli,
            ["--no-banner", "par", "--target", TARGET, "--filter-size", "bad"],
        )
    assert result.exit_code != 0
    run.assert_not_called()


def test_par_marker_only_no_marker_errors():
    with patch("cli.runner.run_enhanced_apileak") as run:
        result = _runner().invoke(
            cli,
            ["--no-banner", "par", "--target", TARGET, "--fuzz-keyword", "FUZZ"],
        )
    assert result.exit_code != 0
    assert "no Fuzz_Marker" in result.output
    run.assert_not_called()


def test_par_empty_candidates_skips(tmp_path):
    empty = tmp_path / "empty.txt"
    empty.write_text("# nothing\n", encoding="utf-8")
    with patch("cli.runner.run_enhanced_apileak") as run:
        result = _runner().invoke(
            cli,
            ["--no-banner", "par", "--target", TARGET, "--wordlist", str(empty)],
        )
    assert result.exit_code == 0
    assert "No candidate parameters available" in result.output
    run.assert_not_called()


def test_par_success_runs_engine(tmp_path):
    wl = tmp_path / "params.txt"
    wl.write_text("id\npage\n", encoding="utf-8")
    with patch("cli.runner.run_enhanced_apileak", new_callable=AsyncMock) as run:
        result = _runner().invoke(
            cli,
            ["--no-banner", "par", "--target", TARGET, "--wordlist", str(wl)],
        )
    assert result.exit_code == 0, result.output
    run.assert_awaited()


def test_par_marker_mode_success(tmp_path):
    wl = tmp_path / "params.txt"
    wl.write_text("a\nb\n", encoding="utf-8")
    with patch("cli.runner.run_enhanced_apileak", new_callable=AsyncMock) as run:
        result = _runner().invoke(
            cli,
            [
                "--no-banner", "par",
                "--target", "https://api.example.com/FUZZ",
                "--wordlist", str(wl),
            ],
        )
    assert result.exit_code == 0, result.output
    run.assert_awaited()


def test_par_multi_target_delegates(tmp_path):
    hosts = tmp_path / "hosts.txt"
    hosts.write_text("https://a.example.com\nhttps://b.example.com\n", encoding="utf-8")
    with patch.object(dc, "_run_par_multi_target") as multi:
        result = _runner().invoke(
            cli,
            ["--no-banner", "par", "--target-file", str(hosts)],
        )
    assert result.exit_code == 0, result.output
    multi.assert_called_once()


# ===========================================================================
# brute command
# ===========================================================================

def test_brute_requires_target():
    with patch.object(dc, "_run_spec_brute") as brute:
        result = _runner().invoke(cli, ["--no-banner", "brute"])
    assert result.exit_code != 0
    assert "must be supplied" in result.output
    brute.assert_not_called()


def test_brute_single_target(tmp_path):
    with patch.object(dc, "_run_spec_brute", return_value=([], [])) as brute:
        result = _runner().invoke(
            cli,
            ["--no-banner", "brute", "--target", TARGET, "--quiet"],
        )
    assert result.exit_code == 0, result.output
    brute.assert_called_once()


def test_brute_target_file_empty(tmp_path):
    hosts = tmp_path / "hosts.txt"
    hosts.write_text("# nothing but comments\n", encoding="utf-8")
    with patch.object(dc, "_run_spec_brute") as brute:
        result = _runner().invoke(
            cli,
            ["--no-banner", "brute", "--target-file", str(hosts)],
        )
    assert result.exit_code != 0
    assert "no valid targets" in result.output
    brute.assert_not_called()


def test_brute_multi_target_consolidated(tmp_path):
    hosts = tmp_path / "hosts.txt"
    hosts.write_text("https://a.example.com\nhttps://b.example.com\n", encoding="utf-8")
    out = tmp_path / "results.json"
    spec_hit = {"url": f"{TARGET}/swagger.json", "status": 200, "size": 10}
    with patch.object(dc, "_run_spec_brute", return_value=([], [spec_hit])) as brute:
        result = _runner().invoke(
            cli,
            [
                "--no-banner", "brute", "--target-file", str(hosts),
                "--quiet", "--output", str(out),
            ],
        )
    assert result.exit_code == 0, result.output
    assert brute.call_count == 2
    assert "Brute-Scan complete" in result.output
    assert out.exists()


# ===========================================================================
# _run_spec_brute (patching the async core)
# ===========================================================================

def _patch_brute_async(hits, spec_hits):
    async def _fake(*args, **kwargs):
        return hits, spec_hits
    return patch.object(dc, "_brute_spec_async", side_effect=_fake)


def test_run_spec_brute_empty_wordlist_exits(tmp_path):
    empty = tmp_path / "empty.txt"
    empty.write_text("# only a comment\n", encoding="utf-8")
    with pytest.raises(SystemExit):
        dc._run_spec_brute(TARGET, brute_spec_wordlist=str(empty), quiet=True)


def test_run_spec_brute_bad_wordlist_exits():
    with pytest.raises(SystemExit):
        dc._run_spec_brute(TARGET, brute_spec_wordlist="/no/such/file.txt", quiet=True)


def test_run_spec_brute_with_extensions_and_spec_hits(tmp_path):
    wl = tmp_path / "wl.txt"
    wl.write_text("swagger.json\nopenapi\n", encoding="utf-8")
    out = tmp_path / "out.json"
    spec_hit = {"url": f"{TARGET}/swagger.json", "status": 200, "size": 42, "spec": True}
    with _patch_brute_async([spec_hit], [spec_hit]):
        hits, spec_hits = dc._run_spec_brute(
            TARGET,
            brute_spec_wordlist=str(wl),
            brute_spec_extensions=True,
            output_file=str(out),
            quiet=True,
        )
    assert spec_hits == [spec_hit]
    assert out.exists()
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["target"] == TARGET


def test_run_spec_brute_non_spec_hits(tmp_path):
    wl = tmp_path / "wl.txt"
    wl.write_text("a\n", encoding="utf-8")
    hit = {"url": f"{TARGET}/a", "status": 200, "size": 5, "spec": False}
    with _patch_brute_async([hit], []):
        hits, spec_hits = dc._run_spec_brute(TARGET, brute_spec_wordlist=str(wl), quiet=True)
    assert hits == [hit]
    assert spec_hits == []


# ===========================================================================
# _brute_spec_async (fake httpx client)
# ===========================================================================

class _FakeResponse:
    def __init__(self, url, status_code, content, content_type):
        self.url = url
        self.status_code = status_code
        self.content = content
        self.headers = {"content-type": content_type}


class _FakeAsyncClient:
    def __init__(self, *args, **kwargs):
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def get(self, url):
        if url.endswith("swagger.json"):
            return _FakeResponse(url, 200, b'{"openapi":"3.0.0"}', "application/json")
        if url.endswith("missing"):
            return _FakeResponse(url, 404, b"", "text/plain")
        return _FakeResponse(url, 200, b"hello world", "text/plain")


def test_brute_spec_async_classifies_hits(monkeypatch):
    import httpx

    monkeypatch.setattr(httpx, "AsyncClient", _FakeAsyncClient)
    hits, spec_hits = asyncio.run(
        dc._brute_spec_async(
            TARGET,
            ["swagger.json", "missing", "plain"],
            quiet=True,
            user_agent_custom="x",
        )
    )
    urls = {h["url"] for h in hits}
    assert any(u.endswith("swagger.json") for u in urls)
    assert all(not u.endswith("missing") for u in urls)  # 404 filtered out
    assert len(spec_hits) == 1


def test_brute_spec_async_request_error(monkeypatch):
    import httpx

    class _ErrClient(_FakeAsyncClient):
        async def get(self, url):
            raise httpx.RequestError("boom")

    monkeypatch.setattr(httpx, "AsyncClient", _ErrClient)
    hits, spec_hits = asyncio.run(
        dc._brute_spec_async(TARGET, ["a", "b"], quiet=True, user_agent_random=True)
    )
    assert hits == []
    assert spec_hits == []


# ===========================================================================
# dir triage reload path (--load-session) exercising save/export/output
# ===========================================================================

def _session_with(records):
    return SimpleNamespace(results=list(records))


def test_dir_load_session_renders_and_persists(tmp_path):
    recs = [_rec(200), _rec(401, "auth_required"), _rec(404)]
    session_file = tmp_path / "session.json"
    session_file.write_text("{}", encoding="utf-8")
    save_target = tmp_path / "out_session.json"
    export_target = tmp_path / "export.md"
    output_target = tmp_path / "machine.jsonl"

    with patch.object(dc.DiscoverySession, "load", return_value=_session_with(recs)), \
         patch.object(dc.DiscoverySession, "save") as save, \
         patch.object(dc, "write_discovery_export") as wexport, \
         patch.object(dc, "write_discovery_output") as woutput:
        result = _runner().invoke(
            cli,
            [
                "--no-banner", "dir", "--target", TARGET,
                "--load-session", str(session_file),
                "--save-session", str(save_target),
                "--export", "md", "--export-file", str(export_target),
                "--output-file", str(output_target),
                "--ci-mode",
            ],
        )
    assert result.exit_code == 0, result.output
    save.assert_called_once()
    wexport.assert_called_once()
    woutput.assert_called_once()


def test_dir_load_session_scan_scope_triggers_scoped_scan(tmp_path):
    recs = [_rec(200), _rec(301)]
    session_file = tmp_path / "session.json"
    session_file.write_text("{}", encoding="utf-8")
    with patch.object(dc.DiscoverySession, "load", return_value=_session_with(recs)), \
         patch.object(dc, "_run_scoped_owasp_scan") as scoped:
        result = _runner().invoke(
            cli,
            [
                "--no-banner", "dir", "--target", TARGET,
                "--load-session", str(session_file),
                "--scan-scope", "2xx", "--ci-mode",
            ],
        )
    assert result.exit_code == 0, result.output
    scoped.assert_called_once()


def test_dir_load_session_error_surfaced(tmp_path):
    session_file = tmp_path / "session.json"
    session_file.write_text("{}", encoding="utf-8")
    with patch.object(
        dc.DiscoverySession, "load", side_effect=dc.DiscoverySessionError("corrupt")
    ):
        result = _runner().invoke(
            cli,
            [
                "--no-banner", "dir", "--target", TARGET,
                "--load-session", str(session_file), "--ci-mode",
                "--interactive",
            ],
        )
    assert result.exit_code != 0
    assert "corrupt" in result.output


# ===========================================================================
# _run_targeted_follow_up_scan / _run_scoped_owasp_scan (direct)
# ===========================================================================

def test_run_targeted_follow_up_scan_runs_engine():
    selected = _rec(200)
    log = dc.get_logger("test")
    with patch("cli.runner.run_enhanced_apileak", new_callable=AsyncMock) as run:
        dc._run_targeted_follow_up_scan(
            selected,
            rate_limit=5,
            user_agent_random=False,
            user_agent_custom="UA",
            user_agent_file=None,
            jwt="tok",
            response="200",
            output=None,
            detect_framework=False,
            fuzz_versions=False,
            logger=log,
        )
    run.assert_awaited()


def test_run_scoped_owasp_scan_empty_scope_noop(capsys):
    log = dc.get_logger("test")
    with patch("cli.runner.run_enhanced_apileak", new_callable=AsyncMock) as run:
        dc._run_scoped_owasp_scan(
            [],
            target=TARGET,
            rate_limit=None,
            user_agent_random=False,
            user_agent_custom=None,
            user_agent_file=None,
            jwt=None,
            response=None,
            output=None,
            logger=log,
        )
    run.assert_not_called()


def test_run_scoped_owasp_scan_runs_engine():
    recs = [_rec(200), _rec(401, "auth_required")]
    log = dc.get_logger("test")
    with patch("cli.runner.run_enhanced_apileak", new_callable=AsyncMock) as run:
        dc._run_scoped_owasp_scan(
            recs,
            target=TARGET,
            rate_limit=3,
            user_agent_random=True,
            user_agent_custom=None,
            user_agent_file=None,
            jwt="tok",
            response="200",
            output=None,
            logger=log,
        )
    run.assert_awaited()


# ===========================================================================
# run_interactive_triage (direct) — selection branches
# ===========================================================================

def test_interactive_triage_disabled_by_flag():
    assert dc.run_interactive_triage([_rec(200)], False, False) is None


def test_interactive_triage_ci_mode_disabled():
    assert dc.run_interactive_triage([_rec(200)], True, True) is None


def test_interactive_triage_empty_records():
    assert dc.run_interactive_triage([], False, True) is None


def test_interactive_triage_single_selection_follow_up():
    recs = [_rec(200)]
    follow = []
    result = dc.run_interactive_triage(
        recs, False, True,
        follow_up=lambda r: follow.append(r),
        prompt_func=lambda m: "1",
        echo=lambda *a, **k: None,
    )
    assert result is recs[0]
    assert follow == [recs[0]]


def test_interactive_triage_multi_selection_batch():
    recs = [_rec(200), _rec(301)]
    batch = []
    result = dc.run_interactive_triage(
        recs, False, True,
        batch_follow_up=lambda rs: batch.append(rs),
        prompt_func=lambda m: "1,2",
        echo=lambda *a, **k: None,
    )
    assert isinstance(result, list)
    assert len(batch) == 1


def test_interactive_triage_abandoned_after_invalid():
    recs = [_rec(200)]
    result = dc.run_interactive_triage(
        recs, False, True,
        prompt_func=lambda m: "999",
        echo=lambda *a, **k: None,
        max_invalid_attempts=2,
    )
    assert result is None


# ===========================================================================
# parallel multi-target dir path
# ===========================================================================

def test_dir_multi_target_parallel(tmp_path):
    hosts = tmp_path / "hosts.txt"
    hosts.write_text(
        "https://a.example.com\nhttps://b.example.com\nhttps://c.example.com\n",
        encoding="utf-8",
    )
    summary = {
        "target": "x", "endpoints": 2, "valid": 2, "auth_required": 0,
        "error": None, "report_files": [],
    }
    with patch.object(dc, "_run_dir_core", return_value=dict(summary)) as core:
        result = _runner().invoke(
            cli,
            [
                "--no-banner", "dir", "--target-file", str(hosts),
                "--parallel-hosts", "2", "--output", "myrun",
            ],
        )
    assert result.exit_code == 0, result.output
    assert core.call_count == 3
    assert "parallel" in result.output


# ===========================================================================
# _discover_endpoints_for_triage (direct, mocked core)
# ===========================================================================

def _fake_config():
    return SimpleNamespace(target=SimpleNamespace(base_url=TARGET))


def test_discover_endpoints_for_triage_healthy():
    core = MagicMock()
    core.health_check = AsyncMock(return_value={"status": "healthy"})
    core.run_scan = AsyncMock()
    core.get_discovered_endpoints.return_value = ["ep1"]
    core.fuzzing_orchestrator = None
    with patch.object(dc, "APILeakCore", return_value=core), \
         patch.object(dc, "_echo_discovery_control_status"):
        endpoints, baseline = asyncio.run(
            dc._discover_endpoints_for_triage(_fake_config())
        )
    assert endpoints == ["ep1"]
    assert baseline is None
    core.run_scan.assert_awaited()


def test_discover_endpoints_for_triage_unhealthy_with_streaming(tmp_path):
    handle = MagicMock()
    fuzzer = SimpleNamespace(streaming_output_handle=handle)
    orchestrator = SimpleNamespace(endpoint_fuzzer=fuzzer)
    core = MagicMock()
    core.health_check = AsyncMock(return_value={"status": "degraded"})
    core.run_scan = AsyncMock()
    core.get_discovered_endpoints.return_value = []
    core.fuzzing_orchestrator = orchestrator
    stream_path = str(tmp_path / "out.jsonl")
    with patch.object(dc, "APILeakCore", return_value=core), \
         patch.object(dc, "_echo_discovery_control_status"), \
         patch.object(dc, "calibrate_soft_404", return_value="baseline"):
        endpoints, baseline = asyncio.run(
            dc._discover_endpoints_for_triage(
                _fake_config(),
                checkpoint_path="cp.json",
                resume_checkpoint=object(),
                streaming_output_path=stream_path,
            )
        )
    assert baseline == "baseline"
    handle.close.assert_called_once()


# ===========================================================================
# live-discovery triage path (config build, no --load-session)
# ===========================================================================

def test_dir_triage_live_discovery_path(tmp_path):
    wl = tmp_path / "wl.txt"
    wl.write_text("admin\n", encoding="utf-8")
    recs = [_rec(200)]
    with patch.object(
        dc, "_discover_endpoints_for_triage", return_value=([MagicMock()], None)
    ), patch.object(dc.DiscoveryResult, "from_endpoint", side_effect=lambda ep: recs[0]):
        result = _runner().invoke(
            cli,
            [
                "--no-banner", "dir", "--target", TARGET,
                "--wordlist", str(wl), "--interactive", "--ci-mode",
            ],
        )
    assert result.exit_code == 0, result.output


# ===========================================================================
# _run_par_multi_target (real, via par --target-file)
# ===========================================================================

def test_par_multi_target_real(tmp_path):
    hosts = tmp_path / "hosts.txt"
    hosts.write_text("https://a.example.com\nhttps://b.example.com\n", encoding="utf-8")
    wl = tmp_path / "params.txt"
    wl.write_text("id\n", encoding="utf-8")
    with patch("cli.runner.run_enhanced_apileak", new_callable=AsyncMock) as run:
        result = _runner().invoke(
            cli,
            [
                "--no-banner", "par", "--target-file", str(hosts),
                "--wordlist", str(wl), "--output", "myrun",
            ],
        )
    assert result.exit_code == 0, result.output
    assert "MULTI-TARGET PAR SUMMARY" in result.output
    assert run.await_count == 2


# ===========================================================================
# dir / par success with many option branches threaded into the config
# ===========================================================================

def test_dir_success_all_option_branches(tmp_path):
    wl = tmp_path / "wl.txt"
    wl.write_text("admin\nusers\n", encoding="utf-8")
    with patch("cli.runner.run_enhanced_apileak", new_callable=AsyncMock) as run:
        result = _runner().invoke(
            cli,
            [
                "--no-banner", "dir", "--target", TARGET,
                "--wordlist", str(wl),
                "--methods", "GET,POST",
                "--confirm-hits", "2",
                "--timeout", "5",
                "--retries", "3",
                "--rate-limit", "4",
                "--concurrency", "2",
                "--max-requests", "100",
                "--enumerate-methods",
                "--graphql",
                "--extensions", "json,php",
                "--jwt", "tok",
                "--response", "200",
                "--detect-secrets",
                "--recursive",
            ],
        )
    assert result.exit_code == 0, result.output
    run.assert_awaited()


def test_par_success_all_option_branches(tmp_path):
    wl = tmp_path / "params.txt"
    wl.write_text("id\npage\n", encoding="utf-8")
    with patch("cli.runner.run_enhanced_apileak", new_callable=AsyncMock) as run:
        result = _runner().invoke(
            cli,
            [
                "--no-banner", "par", "--target", TARGET,
                "--wordlist", str(wl),
                "--methods", "GET,POST",
                "--confirm-hits", "2",
                "--timeout", "5",
                "--retries", "3",
                "--rate-limit", "4",
                "--concurrency", "2",
                "--max-requests", "50",
                "--jwt", "tok",
                "--response", "200",
                "--match-size", ">10",
                "--filter-words", "0",
                "--output-format", "jsonl",
            ],
        )
    assert result.exit_code == 0, result.output
    run.assert_awaited()


def test_par_config_validation_error(tmp_path):
    wl = tmp_path / "params.txt"
    wl.write_text("id\n", encoding="utf-8")
    with patch.object(
        dc.ConfigurationManager,
        "validate_configuration",
        return_value=["bad config"],
    ):
        result = _runner().invoke(
            cli,
            ["--no-banner", "par", "--target", TARGET, "--wordlist", str(wl)],
        )
    assert result.exit_code != 0
    assert "bad config" in result.output
