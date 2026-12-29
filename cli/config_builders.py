"""
Config-builder compatibility shim.

The config-dict builders moved to :mod:`core.config_builders` (audit C02) to
fix a layering inversion: ``mcp_server`` was importing config construction from
``cli``. Config assembly is shared scan infrastructure, so it belongs in the
``core`` layer where both ``cli`` and ``mcp_server`` can depend on it without
``mcp_server`` reaching up into ``cli``.

This module is retained as a thin re-export so existing
``from cli.config_builders import ...`` call sites (the ``apileaks`` public
surface re-export, the ``scan``/``dir``/``par`` commands, and the tests that
import these helpers directly) keep working. New code should import from
``core.config_builders``.
"""

from core.config_builders import (
    _collect_module_configs,
    _load_spec_schema,
    create_default_config,
    create_enhanced_config,
    resolve_max_depth,
)

__all__ = [
    "_collect_module_configs",
    "_load_spec_schema",
    "create_default_config",
    "create_enhanced_config",
    "resolve_max_depth",
]
