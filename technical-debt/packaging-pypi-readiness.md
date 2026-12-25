# Packaging / PyPI readiness

Status: **not publishable to PyPI yet.** Running from source works; installing
the built wheel does not make the tool functional. This note records what was
fixed and what remains before `pip install apileaks` could work.

## Fixed (2026-12-16)
- **Entry-point module was never packaged.** `apileaks.py` is a top-level
  single-file module, but `[tool.setuptools.packages.find]` only discovers
  packages (dirs with `__init__.py`), so the wheel/sdist omitted it. The
  `apileaks = "apileaks:cli"` console script and `import apileaks` failed on
  every install, including editable (`pip install -e .`, used by
  `make setup-dev`). Fixed with `[tool.setuptools] py-modules = ["apileaks"]`.
  Verified: editable install now yields a working `apileaks` command.
- **`[project.urls]`** pointed at a non-existent repo
  (`apileak/owasp-enhancement`); corrected to `MoisesTapia/apileaks` and added
  the docs URL.
- **Docs** no longer claim `pip install apileaks` (PyPI); they use the
  from-source editable install and Docker, which actually work.

## Remaining before a functional PyPI release
1. **Data files are not bundled.** `wordlists/`, `config/`, and `templates/`
   live outside any package, so `package-data` does not apply and they are
   absent from the wheel. They must be shipped (e.g. moved under a package, or
   force-included) for an installed copy to have them.
2. **Runtime data resolution is source-tree-relative.** ~34 references across
   8 files resolve data by CWD-relative paths (e.g. `"wordlists/endpoints.txt"`
   in `cli/config_builders.py`) or via `_PROJECT_ROOT` (source tree) in
   `cli/commands/discovery_cmds.py`. None use `importlib.resources`. An
   installed (non-editable) copy would not find its data regardless of
   bundling. Files: `cli/config_builders.py`, `cli/commands/discovery_cmds.py`,
   `cli/commands/wordlist_cmds.py`, `cli/commands/jwt_cmds.py`,
   `core/config.py`, `modules/fuzzing/orchestrator.py`,
   `utils/wordlist_manager.py`, `utils/payload_generator.py`.
3. **No `MANIFEST.in`** — the sdist omits data files and `apileaks.py` was only
   picked up after the `py-modules` fix; add a manifest for completeness.
4. **PyPI infra** — the project name `apileaks` is free on PyPI. Enable Trusted
   Publishing (uncomment the `publish-pypi` job in `.github/workflows/publish.yml`,
   create the PyPI project + a `pypi` GitHub environment) when 1–3 are done.
5. **Deprecated license classifier** — `License :: OSI Approved :: MIT License`
   triggers a setuptools deprecation warning; migrate to an SPDX
   `license = "MIT"` expression.

Until 1–3 are done, keep the install docs on source/Docker only.
