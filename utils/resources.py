# SPDX-License-Identifier: Apache-2.0
# Copyright 2024-2026 Moises Tapia
#
# This file is part of APILeaks (https://github.com/MoisesTapia/apileaks),
# an API security testing tool. Licensed under the Apache License, Version
# 2.0; you may not use this file except in compliance with the License. See
# the LICENSE and NOTICE files in the project root for the full terms.

"""
utils.resources — locate packaged data files (wordlists, templates, config).

The default wordlists, report templates and example configs ship **inside the
installed wheel** as package data. At runtime we must be able to find them
whether APILeaks is:

  * run from a cloned repo / editable install (``pip install -e .``), where the
    data dirs sit at the project root next to the current working directory, or
  * installed as a wheel (``pip install apileaks``), where the data lives under
    ``site-packages/<dir>/`` and the current working directory is arbitrary.

Resolution order for every lookup:
  1. ``<cwd>/<category>/<name>`` — preserves the documented ``--wordlist
     wordlists/endpoints.txt`` UX and editable/repo runs.
  2. the packaged copy via :func:`importlib.resources.files` — makes the
     installed wheel work from any directory.

Both return a real filesystem path string (APILeaks installs unzipped, so the
packaged resources are regular files on disk).
"""

from __future__ import annotations

from importlib.resources import files as _ir_files
from pathlib import Path

# Data categories shipped as top-level package data (see pyproject package-data).
_CATEGORIES = ("wordlists", "templates", "config")


def packaged_dir(category: str) -> Path | None:
    """Return the installed-package directory for *category*, or None."""
    try:
        path = Path(str(_ir_files(category)))
    except (ModuleNotFoundError, TypeError, ValueError):
        return None
    return path if path.is_dir() else None


def data_file(category: str, name: str) -> str:
    """Resolve a data file path, preferring the cwd/repo copy then the wheel.

    *category* is one of ``"wordlists"``, ``"templates"`` or ``"config"``;
    *name* is the file name (e.g. ``"endpoints.txt"``). Returns a path string.
    When neither location has the file, the cwd-relative path is returned so the
    caller raises a natural, readable ``FileNotFoundError``.
    """
    local = Path(category) / name
    if local.is_file():
        return str(local)
    pkg = packaged_dir(category)
    if pkg is not None:
        candidate = pkg / name
        if candidate.is_file():
            return str(candidate)
    return str(local)


def wordlist(name: str) -> str:
    """Resolve a default wordlist file name to a usable path."""
    return data_file("wordlists", name)


def resolve_wordlist_path(path: str) -> str:
    """Resolve a wordlist path at open time.

    If *path* exists on disk it is returned unchanged (user-supplied or repo-run
    paths win). Otherwise, if a packaged wordlist with the same basename ships
    inside the wheel, its path is returned — so the built-in defaults
    (``wordlists/endpoints.txt`` etc.) work from an installed wheel run anywhere.
    Falls back to the original path so the caller raises a readable error.
    """
    if not path:
        return path
    p = Path(path)
    if p.exists():
        return path
    pkg = packaged_dir("wordlists")
    if pkg is not None:
        candidate = pkg / p.name
        if candidate.is_file():
            return str(candidate)
    return path


def templates_dir() -> str:
    """Return the templates directory path (packaged copy preferred for wheels)."""
    pkg = packaged_dir("templates")
    if pkg is not None and (pkg / "report.html").is_file():
        return str(pkg)
    # Fallback: repo layout (utils/ is a sibling of templates/).
    return str(Path(__file__).resolve().parent.parent / "templates")
