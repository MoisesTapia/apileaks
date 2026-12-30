# SPDX-License-Identifier: Apache-2.0
# Copyright 2024-2026 Moises Tapia
#
# This file is part of APILeaks (https://github.com/MoisesTapia/apileaks),
# an API security testing tool. Licensed under the Apache License, Version
# 2.0; you may not use this file except in compliance with the License. See
# the LICENSE and NOTICE files in the project root for the full terms.

"""
Best-effort check for a newer APILeaks release.

Queries the GitHub "latest release" API for ``MoisesTapia/apileaks`` and compares
the published tag against the running :data:`core.__version__`, so the CLI can
tell the user when a newer version is available.

Design constraints:

* **Never fails loudly.** Any network error, timeout, rate-limit, or parse
  problem returns ``None`` (logged at debug) — the check must never crash or
  delay a scan in a meaningful way.
* **Cached.** The latest tag is cached under the user cache dir with a 24h TTL
  so normal runs do not hit the network every time.
* **Opt-out.** Setting ``APILEAKS_NO_UPDATE_CHECK`` (to any value) disables it
  entirely, for offline/air-gapped/CI use.
"""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path

from core import __version__
from core.logging import get_logger

logger = get_logger(__name__)

_RELEASES_API = "https://api.github.com/repos/MoisesTapia/apileaks/releases/latest"
_RELEASES_PAGE = "https://github.com/MoisesTapia/apileaks/releases/latest"
_CACHE_TTL_SECONDS = 24 * 60 * 60
_OPT_OUT_ENV = "APILEAKS_NO_UPDATE_CHECK"
_DEFAULT_TIMEOUT = 2.5


@dataclass(frozen=True)
class UpdateInfo:
    """Result of an update check."""

    current: str
    latest: str
    is_newer: bool
    url: str


def update_check_disabled() -> bool:
    """Return ``True`` when the update check is opted out via the environment."""
    return bool(os.environ.get(_OPT_OUT_ENV))


def _version_tuple(value: str) -> tuple[int, ...]:
    """Parse ``"v2.0.0"`` / ``"2.0.0-rc1"`` into a comparable integer tuple.

    Strips a leading ``v``/``V`` and any pre-release/build suffix, then maps the
    dotted numeric parts to ints (non-numeric parts become 0). Good enough for
    the project's ``X.Y.Z`` scheme; pre-release ordering is intentionally not
    modelled (a pre-release compares equal to its release core here).
    """
    core = value.strip().lstrip("vV").split("-")[0].split("+")[0]
    parts: list[int] = []
    for piece in core.split("."):
        try:
            parts.append(int(piece))
        except ValueError:
            parts.append(0)
    return tuple(parts) or (0,)


def _cache_file() -> Path:
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "apileaks" / "update_check.json"


def _read_cache(ttl: int) -> str | None:
    """Return the cached latest tag if the cache exists and is fresh, else None."""
    path = _cache_file()
    try:
        raw = json.loads(path.read_text())
        if time.time() - float(raw["checked_at"]) < ttl:
            tag = raw.get("tag")
            return str(tag) if tag else None
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return None


def _write_cache(tag: str) -> None:
    path = _cache_file()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"checked_at": time.time(), "tag": tag}))
    except OSError as exc:  # pragma: no cover - cache is best-effort
        logger.debug("update_check_cache_write_failed", error=str(exc))


def _fetch_latest_tag(timeout: float) -> str | None:
    """Fetch the latest release tag from GitHub, or None on any failure."""
    request = urllib.request.Request(
        _RELEASES_API,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": f"APILeaks/{__version__}",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
            payload = json.loads(response.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
        logger.debug("update_check_fetch_failed", error_type=type(exc).__name__, error=str(exc))
        return None
    tag = payload.get("tag_name")
    return str(tag) if tag else None


def check_for_update(
    *,
    current: str | None = None,
    timeout: float = _DEFAULT_TIMEOUT,
    use_cache: bool = True,
    force: bool = False,
) -> UpdateInfo | None:
    """Check whether a newer release is available.

    Args:
        current: Version to compare against (defaults to :data:`core.__version__`).
        timeout: Network timeout in seconds for the GitHub request.
        use_cache: Read/write the 24h on-disk cache (avoids repeat network hits).
        force: Ignore the cache and always query the network.

    Returns:
        An :class:`UpdateInfo`, or ``None`` when the check is disabled or the
        latest version could not be determined (offline, rate-limited, etc.).
    """
    if update_check_disabled():
        return None
    current = current or __version__

    tag: str | None = None
    if use_cache and not force:
        tag = _read_cache(_CACHE_TTL_SECONDS)
    if tag is None:
        tag = _fetch_latest_tag(timeout)
        if tag is not None and use_cache:
            _write_cache(tag)
    if tag is None:
        return None

    latest = tag.lstrip("vV")
    return UpdateInfo(
        current=current,
        latest=latest,
        is_newer=_version_tuple(tag) > _version_tuple(current),
        url=_RELEASES_PAGE,
    )


def update_notice(info: UpdateInfo | None) -> str | None:
    """Return a one-line upgrade notice when *info* reports a newer version."""
    if info is None or not info.is_newer:
        return None
    return (
        f"⬆️  A new APILeaks release is available: v{info.latest} "
        f"(you have v{info.current}). See {info.url}"
    )
