# SPDX-License-Identifier: Apache-2.0
# Copyright 2024-2026 Moises Tapia
#
# This file is part of APILeaks (https://github.com/MoisesTapia/apileaks),
# an API security testing tool. Licensed under the Apache License, Version
# 2.0; you may not use this file except in compliance with the License. See
# the LICENSE and NOTICE files in the project root for the full terms.

"""
APILeaks Structured Logging System
Provides structured logging with DEBUG, INFO, WARNING, ERROR levels
"""

import logging
import os
import sys
from typing import Any

import structlog
from structlog.stdlib import LoggerFactory


def _console_colors_enabled() -> bool:
    """Whether colored console logs should be emitted.

    Honors the ``NO_COLOR`` convention (any non-empty value disables color) and
    only colors a real TTY, so piped/captured output (and CI) stays clean ANSI
    while an interactive ``--debug`` run is fully colored. ``APILEAKS_FORCE_COLOR``
    forces color on (useful for demos / colored pipelines).
    """
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("APILEAKS_FORCE_COLOR"):
        return True
    return bool(getattr(sys.stderr, "isatty", lambda: False)())


def setup_logging(
    level: str = "INFO", json_logs: bool = False, log_file: str | None = None
) -> structlog.stdlib.BoundLogger:
    """
    Configure structured logging for APILeaks.

    Human-readable logs are rendered with structlog's console renderer
    (level-colored: debug=cyan, info=green, warning=yellow, error/critical=red)
    and written to **stderr**, keeping stdout clean for machine-readable data and
    shell pipelines. Color is auto-detected (TTY + ``NO_COLOR``). Re-invocation is
    safe: ``force=True`` resets prior handlers so ``--debug`` can raise verbosity
    without stacking duplicate output.

    Args:
        level: Logging level (DEBUG, INFO, WARNING, ERROR)
        json_logs: Emit newline-delimited JSON logs instead of the pretty console
            format (for ingestion / ``--json-logs``)
        log_file: Optional log file path (plain, uncolored)

    Returns:
        Configured structlog logger
    """
    numeric_level = getattr(logging, level.upper(), logging.INFO)

    # Standard library logging → stderr (not stdout). force=True clears any
    # handlers from a prior call so repeated setup (e.g. a global --debug then a
    # per-command call) does not duplicate lines or leak the old stream.
    logging.basicConfig(
        format="%(message)s", stream=sys.stderr, level=numeric_level, force=True
    )

    # Configure processors. The explicit annotation keeps mypy from inferring
    # list[object] from the heterogeneous processor callables, which is
    # incompatible with structlog.configure(processors=...).
    processors: list[structlog.typing.Processor] = [
        structlog.stdlib.filter_by_level,
        structlog.stdlib.add_logger_name,
        structlog.stdlib.add_log_level,
        structlog.stdlib.PositionalArgumentsFormatter(),
        structlog.processors.TimeStamper(fmt="%H:%M:%S"),
        structlog.processors.StackInfoRenderer(),
        structlog.processors.format_exc_info,
    ]

    if json_logs:
        processors.append(structlog.processors.JSONRenderer())
    else:
        processors.append(structlog.dev.ConsoleRenderer(colors=_console_colors_enabled()))

    # Configure structlog
    structlog.configure(
        processors=processors,
        wrapper_class=structlog.stdlib.BoundLogger,
        logger_factory=LoggerFactory(),
        cache_logger_on_first_use=True,
    )

    # Add file handler if specified (plain text, no ANSI — files should not
    # carry color escapes).
    if log_file:
        file_handler = logging.FileHandler(log_file)
        file_handler.setLevel(numeric_level)
        logging.getLogger().addHandler(file_handler)

    return structlog.get_logger("apileak")


class APILeakLogger:
    """
    APILeaks logging wrapper with context management
    """

    def __init__(self, logger: structlog.stdlib.BoundLogger):
        self.logger = logger
        self._context: dict[str, Any] = {}

    def bind(self, **kwargs) -> "APILeakLogger":
        """Bind context to logger"""
        new_logger = APILeakLogger(self.logger.bind(**kwargs))
        new_logger._context = {**self._context, **kwargs}
        return new_logger

    def debug(self, message: str, **kwargs) -> None:
        """Log debug message"""
        self.logger.debug(message, **kwargs)

    def info(self, message: str, **kwargs) -> None:
        """Log info message"""
        self.logger.info(message, **kwargs)

    def warning(self, message: str, **kwargs) -> None:
        """Log warning message"""
        self.logger.warning(message, **kwargs)

    def error(self, message: str, **kwargs) -> None:
        """Log error message"""
        self.logger.error(message, **kwargs)

    def exception(self, message: str, **kwargs) -> None:
        """Log exception with traceback"""
        self.logger.exception(message, **kwargs)


def get_logger(name: str = "apileak") -> APILeakLogger:
    """Get a configured APILeaks logger"""
    return APILeakLogger(structlog.get_logger(name))
