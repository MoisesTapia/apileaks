"""
Additional coverage for ``utils/wordlist_manager.py``.

Extends ``tests/test_wordlist_manager.py`` without duplicating it. Focuses on
the internal catalogue machinery and the download/caching code paths that the
existing suite leaves uncovered:

- ``_catalogue_path`` / ``_catalogue_is_fresh`` — cache-path and TTL logic
- ``_fetch_text`` — httpx success and error wrapping
- ``_load_catalogue`` — fresh-cache hit, fetch+persist, corrupt-cache fallback,
  network-failure-with-stale-cache, and network-failure-without-cache
- ``_normalise_catalogue`` — absolute-URL filenames and non-dict item skipping
- ``list_wordlists`` — filtering, cache annotation, and limit handling
- ``resolve_wordlist`` — head-syntax parsing, cached-head, download success,
  download-then-head, and download failure
- ``_make_head_file`` — returns an already-generated head file untouched
- ``fetch_wordlist`` — delegates to ``resolve_wordlist``

All network I/O is mocked: ``httpx.Client`` is patched (the module imports
``httpx`` lazily and uses ``httpx.Client``), and ``_fetch_text`` /
``_load_catalogue`` are monkeypatched where a lower-level stub is clearer. The
cache directory is always redirected to ``tmp_path`` so nothing touches the
real ``~/.cache`` location.
"""

import json
import os
import time
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from utils import wordlist_manager as wm
from utils.wordlist_manager import ASSETNOTE_PREFIX

# Catalogue entries shaped like the module's normalised output.
_ENTRIES = [
    {
        "alias": "apiroutes-210328",
        "name": "httparchive_apiroutes_2021_03_28.txt",
        "url": "https://cdn.example.com/data/httparchive_apiroutes_2021_03_28.txt",
        "count": 1000,
        "filesize": "1mb",
    },
    {
        "alias": "raft-large-words",
        "name": "raft-large-words.txt",
        "url": "https://cdn.example.com/data/raft-large-words.txt",
        "count": 80000,
        "filesize": "4mb",
    },
]


def _raising(exc):
    """Return a function that raises ``exc`` with any arguments."""

    def _inner(*_args, **_kwargs):
        raise exc

    return _inner


# ---------------------------------------------------------------------------
# _catalogue_path
# ---------------------------------------------------------------------------


def test_catalogue_path_uses_last_url_segment(monkeypatch, tmp_path):
    """The cache filename is derived from the last URL path segment."""
    monkeypatch.setattr(wm, "_CACHE_ROOT", tmp_path)
    path = wm._catalogue_path("https://wordlists-cdn.assetnote.io/data/automated.json")
    assert path == tmp_path / "_catalogue_automated.json"


# ---------------------------------------------------------------------------
# _catalogue_is_fresh
# ---------------------------------------------------------------------------


def test_catalogue_is_fresh_missing_file(tmp_path):
    """A non-existent catalogue is never fresh."""
    assert wm._catalogue_is_fresh(tmp_path / "missing.json") is False


def test_catalogue_is_fresh_recent_file(tmp_path):
    """A just-written catalogue is within the TTL."""
    path = tmp_path / "cat.json"
    path.write_text("[]")
    assert wm._catalogue_is_fresh(path) is True


def test_catalogue_is_fresh_stale_file(tmp_path):
    """A catalogue older than the TTL is not fresh."""
    path = tmp_path / "cat.json"
    path.write_text("[]")
    old = time.time() - (wm._CATALOGUE_TTL + 1000)
    os.utime(path, (old, old))
    assert wm._catalogue_is_fresh(path) is False


# ---------------------------------------------------------------------------
# _fetch_text
# ---------------------------------------------------------------------------


def test_fetch_text_success():
    """A successful GET returns the response body text."""
    response = MagicMock()
    response.text = "payload"
    client = MagicMock()
    client.get.return_value = response
    client_cm = MagicMock()
    client_cm.__enter__.return_value = client

    with patch("httpx.Client", return_value=client_cm):
        assert wm._fetch_text("https://example.com/x.json") == "payload"

    response.raise_for_status.assert_called_once()


def test_fetch_text_wraps_errors_as_runtimeerror():
    """Any transport error is re-raised as a RuntimeError naming the URL."""
    with patch("httpx.Client", side_effect=Exception("connection refused")):
        with pytest.raises(RuntimeError) as exc_info:
            wm._fetch_text("https://example.com/x.json")
    assert "https://example.com/x.json" in str(exc_info.value)


# ---------------------------------------------------------------------------
# _load_catalogue
# ---------------------------------------------------------------------------


def test_load_catalogue_fresh_cache_skips_fetch(monkeypatch, tmp_path):
    """A fresh on-disk catalogue is read without any network fetch."""
    monkeypatch.setattr(wm, "_CACHE_ROOT", tmp_path)
    for url in wm._CATALOGUE_URLS:
        wm._catalogue_path(url).write_text(json.dumps([{"name": "foo.txt", "count": 5}]))
    monkeypatch.setattr(wm, "_fetch_text", _raising(AssertionError("fetch must not happen")))

    entries = wm._load_catalogue()

    # One entry per catalogue file.
    assert len(entries) == len(wm._CATALOGUE_URLS)
    assert all(e["name"] == "foo.txt" for e in entries)


def test_load_catalogue_fetches_and_persists(monkeypatch, tmp_path):
    """With refresh=True the catalogue is fetched and written to cache."""
    monkeypatch.setattr(wm, "_CACHE_ROOT", tmp_path)
    monkeypatch.setattr(
        wm, "_fetch_text", lambda url, timeout=30.0: json.dumps([{"name": "bar.txt"}])
    )

    entries = wm._load_catalogue(refresh=True)

    assert len(entries) == len(wm._CATALOGUE_URLS)
    for url in wm._CATALOGUE_URLS:
        assert wm._catalogue_path(url).exists()


def test_load_catalogue_corrupt_fresh_cache_refetches(monkeypatch, tmp_path):
    """A corrupt but fresh cache falls through to a fetch."""
    monkeypatch.setattr(wm, "_CACHE_ROOT", tmp_path)
    for url in wm._CATALOGUE_URLS:
        wm._catalogue_path(url).write_text("{ not valid json")
    monkeypatch.setattr(
        wm, "_fetch_text", lambda url, timeout=30.0: json.dumps([{"name": "ok.txt"}])
    )

    entries = wm._load_catalogue()

    assert len(entries) == len(wm._CATALOGUE_URLS)
    assert all(e["name"] == "ok.txt" for e in entries)


def test_load_catalogue_network_failure_uses_stale_cache(monkeypatch, tmp_path):
    """When fetching fails, a stale cache is used as a fallback."""
    monkeypatch.setattr(wm, "_CACHE_ROOT", tmp_path)
    for url in wm._CATALOGUE_URLS:
        path = wm._catalogue_path(url)
        path.write_text(json.dumps([{"name": "stale.txt"}]))
        old = time.time() - (wm._CATALOGUE_TTL + 1000)
        os.utime(path, (old, old))
    monkeypatch.setattr(wm, "_fetch_text", _raising(RuntimeError("network down")))

    entries = wm._load_catalogue()

    assert len(entries) == len(wm._CATALOGUE_URLS)
    assert all(e["name"] == "stale.txt" for e in entries)


def test_load_catalogue_network_failure_corrupt_stale_cache(monkeypatch, tmp_path):
    """A failed fetch plus an unreadable stale cache yields no entries."""
    monkeypatch.setattr(wm, "_CACHE_ROOT", tmp_path)
    for url in wm._CATALOGUE_URLS:
        path = wm._catalogue_path(url)
        path.write_text("{ corrupt")
        old = time.time() - (wm._CATALOGUE_TTL + 1000)
        os.utime(path, (old, old))
    monkeypatch.setattr(wm, "_fetch_text", _raising(RuntimeError("network down")))

    assert wm._load_catalogue() == []


def test_load_catalogue_network_failure_no_cache(monkeypatch, tmp_path):
    """A failed fetch with no cache at all yields an empty catalogue."""
    monkeypatch.setattr(wm, "_CACHE_ROOT", tmp_path)
    monkeypatch.setattr(wm, "_fetch_text", _raising(RuntimeError("network down")))

    assert wm._load_catalogue() == []


# ---------------------------------------------------------------------------
# _normalise_catalogue
# ---------------------------------------------------------------------------


def test_normalise_catalogue_absolute_url_filename():
    """An item whose name is a full URL keeps the URL and shortens the name."""
    raw = [{"name": "https://cdn.example.com/data/foo.txt", "count": 3}]
    result = wm._normalise_catalogue(raw, "https://example.com/")
    assert len(result) == 1
    assert result[0]["url"] == "https://cdn.example.com/data/foo.txt"
    assert result[0]["name"] == "foo.txt"


def test_normalise_catalogue_skips_non_dict_items():
    """Non-dict catalogue items are ignored."""
    raw = ["not-a-dict", 123, {"name": "ok.txt"}]
    result = wm._normalise_catalogue(raw, "https://example.com/")
    assert len(result) == 1
    assert result[0]["name"] == "ok.txt"


# ---------------------------------------------------------------------------
# list_wordlists
# ---------------------------------------------------------------------------


def test_list_wordlists_filter_and_cache_annotation(monkeypatch, tmp_path):
    """Filtering narrows results and the cached flag reflects disk state."""
    monkeypatch.setattr(wm, "_CACHE_ROOT", tmp_path)
    monkeypatch.setattr(wm, "_load_catalogue", lambda refresh=False: [dict(e) for e in _ENTRIES])
    (tmp_path / "raft-large-words.txt").write_text("x")

    result = wm.list_wordlists(filter_term="raft")

    assert len(result) == 1
    assert result[0]["alias"] == "raft-large-words"
    assert result[0]["cached"] is True


def test_list_wordlists_limit_and_unlimited(monkeypatch, tmp_path):
    """A positive limit truncates; limit=0 returns everything."""
    monkeypatch.setattr(wm, "_CACHE_ROOT", tmp_path)
    entries = [
        {"name": f"w{i}.txt", "alias": f"w{i}", "url": "u", "count": 0, "filesize": ""}
        for i in range(10)
    ]
    monkeypatch.setattr(wm, "_load_catalogue", lambda refresh=False: [dict(e) for e in entries])

    assert len(wm.list_wordlists(limit=3)) == 3
    assert len(wm.list_wordlists(limit=0)) == 10


# ---------------------------------------------------------------------------
# resolve_wordlist — head syntax, download, and failure
# ---------------------------------------------------------------------------


def test_resolve_wordlist_cached_with_head(monkeypatch, tmp_path):
    """A ``:N`` head suffix on a cached wordlist returns a truncated head file."""
    monkeypatch.setattr(wm, "_CACHE_ROOT", tmp_path)
    monkeypatch.setattr(wm, "_load_catalogue", lambda refresh=False: [dict(e) for e in _ENTRIES])
    source = tmp_path / "httparchive_apiroutes_2021_03_28.txt"
    source.write_text("\n".join(f"line{i}" for i in range(50)) + "\n")

    result = wm.resolve_wordlist(f"{ASSETNOTE_PREFIX}apiroutes-210328:5")

    assert "head5" in result
    lines = [ln for ln in Path(result).read_text().splitlines() if ln]
    assert len(lines) == 5


def test_resolve_wordlist_invalid_head_suffix_ignored(monkeypatch, tmp_path):
    """A non-numeric ``:suffix`` is tolerated and resolution still succeeds."""
    monkeypatch.setattr(wm, "_CACHE_ROOT", tmp_path)
    monkeypatch.setattr(wm, "_load_catalogue", lambda refresh=False: [dict(e) for e in _ENTRIES])
    source = tmp_path / "httparchive_apiroutes_2021_03_28.txt"
    source.write_text("a\nb\n")

    result = wm.resolve_wordlist(f"{ASSETNOTE_PREFIX}apiroutes-210328:notanumber")

    # No head file is produced; the full cached file path is returned.
    assert result == str(source)


def _mock_streaming_client(chunks):
    """Build a patched httpx.Client whose stream yields ``chunks``."""
    resp = MagicMock()
    resp.iter_bytes.return_value = chunks
    stream_cm = MagicMock()
    stream_cm.__enter__.return_value = resp
    client = MagicMock()
    client.stream.return_value = stream_cm
    client_cm = MagicMock()
    client_cm.__enter__.return_value = client
    return client_cm


def test_resolve_wordlist_downloads_and_caches(monkeypatch, tmp_path):
    """A missing wordlist is streamed to disk and its path returned."""
    monkeypatch.setattr(wm, "_CACHE_ROOT", tmp_path)
    monkeypatch.setattr(wm, "_load_catalogue", lambda refresh=False: [dict(e) for e in _ENTRIES])
    client_cm = _mock_streaming_client([b"line1\n", b"line2\n"])

    with patch("httpx.Client", return_value=client_cm):
        result = wm.resolve_wordlist(f"{ASSETNOTE_PREFIX}apiroutes-210328", show_progress=True)

    assert Path(result).read_bytes() == b"line1\nline2\n"


def test_resolve_wordlist_downloads_then_heads(monkeypatch, tmp_path):
    """A download combined with a head suffix returns a truncated head file."""
    monkeypatch.setattr(wm, "_CACHE_ROOT", tmp_path)
    monkeypatch.setattr(wm, "_load_catalogue", lambda refresh=False: [dict(e) for e in _ENTRIES])
    client_cm = _mock_streaming_client([b"a\nb\nc\nd\n"])

    with patch("httpx.Client", return_value=client_cm):
        result = wm.resolve_wordlist(
            f"{ASSETNOTE_PREFIX}apiroutes-210328:2", show_progress=False
        )

    assert "head2" in result
    lines = [ln for ln in Path(result).read_text().splitlines() if ln]
    assert lines == ["a", "b"]


def test_resolve_wordlist_download_failure_exits(monkeypatch, tmp_path):
    """A download error triggers SystemExit."""
    monkeypatch.setattr(wm, "_CACHE_ROOT", tmp_path)
    monkeypatch.setattr(wm, "_load_catalogue", lambda refresh=False: [dict(e) for e in _ENTRIES])

    with patch("httpx.Client", side_effect=Exception("connection reset")):
        with pytest.raises(SystemExit):
            wm.resolve_wordlist(f"{ASSETNOTE_PREFIX}apiroutes-210328", show_progress=False)


# ---------------------------------------------------------------------------
# _make_head_file
# ---------------------------------------------------------------------------


def test_make_head_file_returns_existing_untouched(monkeypatch, tmp_path):
    """An already-generated head file is returned without regeneration."""
    monkeypatch.setattr(wm, "_CACHE_ROOT", tmp_path)
    source = tmp_path / "big.txt"
    source.write_text("a\nb\nc\n")
    existing_head = tmp_path / "big_head2.txt"
    existing_head.write_text("pre\nexisting\n")

    result = wm._make_head_file(source, 2)

    assert result == str(existing_head)
    # Content is left as-is, proving no re-truncation occurred.
    assert Path(result).read_text() == "pre\nexisting\n"


# ---------------------------------------------------------------------------
# fetch_wordlist
# ---------------------------------------------------------------------------


def test_fetch_wordlist_delegates_to_resolve(monkeypatch, tmp_path):
    """fetch_wordlist resolves the alias to its cached path."""
    monkeypatch.setattr(wm, "_CACHE_ROOT", tmp_path)
    monkeypatch.setattr(wm, "_load_catalogue", lambda refresh=False: [dict(e) for e in _ENTRIES])
    cached = tmp_path / "raft-large-words.txt"
    cached.write_text("word\n")

    result = wm.fetch_wordlist("raft-large-words")

    assert result == str(cached)
