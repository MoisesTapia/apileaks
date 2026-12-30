# SPDX-License-Identifier: Apache-2.0
# Copyright 2024-2026 Moises Tapia
#
# This file is part of APILeaks (https://github.com/MoisesTapia/apileaks),
# an API security testing tool. Licensed under the Apache License, Version
# 2.0; you may not use this file except in compliance with the License. See
# the LICENSE and NOTICE files in the project root for the full terms.

"""
OWASP Module Registry
Registry for OWASP API Security testing modules
"""

import json
from abc import ABC, abstractmethod
from typing import Any
from uuid import uuid4

from core.logging import get_logger
from utils.findings import Finding

_registry_logger = get_logger(__name__)


class OWASPModule(ABC):
    """Base class for OWASP testing modules"""

    def __init__(self, config: Any):
        self.config = config
        self.logger = get_logger(self.__class__.__name__)

    @abstractmethod
    async def execute_tests(self, endpoints: list[Any]) -> list[Any]:
        """Execute OWASP tests on endpoints"""
        pass

    @abstractmethod
    def get_module_name(self) -> str:
        """Get module name"""
        pass

    # ------------------------------------------------------------------
    # Shared Finding construction + body parsing (audit B07).
    # ------------------------------------------------------------------

    def _new_finding(self, **kwargs: Any) -> Finding:
        """Construct a :class:`Finding`, defaulting the repeated boilerplate.

        ``id`` defaults to a fresh ``uuid4`` and ``scan_id`` to ``""`` (the
        findings collector assigns the real scan id downstream) unless the
        caller overrides them — so this is behaviour-preserving for every
        existing construction site, whether it passed ``id=str(uuid4())`` or
        ``id=""``.
        """
        kwargs.setdefault("id", str(uuid4()))
        kwargs.setdefault("scan_id", "")
        return Finding(**kwargs)

    @staticmethod
    def _parse_json_body(response: Any) -> dict[str, Any] | None:
        """Safely parse a response body as JSON. Returns ``None`` on failure.

        Shared so modules stop re-inlining ``json.loads(response.text)`` with
        their own try/except (audit B07).
        """
        try:
            text = (
                response.text
                if response.text
                else (response.content.decode("utf-8", errors="ignore") if response.content else "")
            )
            if not text:
                return None
            return json.loads(text)
        except (ValueError, TypeError, AttributeError, UnicodeDecodeError) as exc:
            # Narrow (was a bare ``except Exception``): a non-JSON or malformed
            # body is expected and returns None; log at debug so it is visible
            # under --debug rather than silently swallowed.
            _registry_logger.debug("response_body_not_json", error=str(exc))
            return None


class OWASPModuleRegistry:
    """
    Registry for OWASP testing modules

    Manages registration and execution of OWASP API Security testing modules
    """

    def __init__(self):
        self.modules: dict[str, OWASPModule] = {}
        self.logger = get_logger(__name__)

        self.logger.info("OWASP Module Registry initialized")

    def register_module(self, module: OWASPModule) -> None:
        """
        Register an OWASP testing module

        Args:
            module: OWASP module instance
        """
        module_name = module.get_module_name()
        self.modules[module_name] = module

        self.logger.info("OWASP module registered", module=module_name)

    def get_module(self, module_name: str) -> OWASPModule | None:
        """
        Get registered OWASP module

        Args:
            module_name: Name of the module

        Returns:
            OWASP module instance or None if not found
        """
        return self.modules.get(module_name)

    def get_registered_modules(self) -> list[str]:
        """
        Get list of registered module names

        Returns:
            List of registered module names
        """
        return list(self.modules.keys())

    async def execute_module(self, module_name: str, endpoints: list[Any]) -> list[Any]:
        """
        Execute specific OWASP module

        Args:
            module_name: Name of the module to execute
            endpoints: List of endpoints to test

        Returns:
            List of findings from the module

        Raises:
            ValueError: If module is not registered
        """
        module = self.get_module(module_name)
        if not module:
            raise ValueError(f"OWASP module not registered: {module_name}")

        self.logger.info("Executing OWASP module", module=module_name)

        try:
            findings = await module.execute_tests(endpoints)

            self.logger.info(
                "OWASP module execution completed", module=module_name, findings_count=len(findings)
            )

            return findings

        except Exception as e:
            self.logger.error(
                "OWASP module execution failed",
                module=module_name,
                error=str(e),
                error_type=type(e).__name__,
                exc_info=True,
            )
            raise

    async def execute_all_modules(
        self, enabled_modules: list[str], endpoints: list[Any]
    ) -> dict[str, list[Any]]:
        """
        Execute all enabled OWASP modules

        Args:
            enabled_modules: List of enabled module names
            endpoints: List of endpoints to test

        Returns:
            Dictionary mapping module names to their findings
        """
        results = {}

        for module_name in enabled_modules:
            if module_name in self.modules:
                try:
                    findings = await self.execute_module(module_name, endpoints)
                    results[module_name] = findings
                except Exception as e:
                    self.logger.error(
                        "Failed to execute OWASP module", module=module_name, error=str(e)
                    )
                    results[module_name] = []
            else:
                self.logger.warning("OWASP module not registered", module=module_name)
                results[module_name] = []

        return results
