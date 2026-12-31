# SPDX-License-Identifier: Apache-2.0
# Copyright 2024-2026 Moises Tapia
#
# This file is part of APILeaks (https://github.com/MoisesTapia/apileaks),
# an API security testing tool. Licensed under the Apache License, Version
# 2.0; you may not use this file except in compliance with the License. See
# the LICENSE and NOTICE files in the project root for the full terms.

"""
mcp_server.confirmation_gate — DestructiveConfirmationGate.

Implements the two-tier human-confirmation check that guards every MCP tool
marked as destructive (Requirements 4.1, 4.2 / Property 1).

**Tier 1 — Process-level opt-in (``allow_destructive`` flag)**

The server must have been started explicitly with ``--allow-destructive-mcp``
(i.e. ``MCPServerConfig.allow_destructive=True``).  When the server is running
in safe mode (``allow_destructive=False``), *every* destructive tool is
unconditionally rejected regardless of any ``ConfirmationToken`` the caller
provides.  This prevents a misconfigured client from accidentally enabling
destructive operations just by supplying a token.

**Tier 2 — Per-invocation ConfirmationToken**

Even when the server is running in destructive mode (Tier 1 passes), each
individual tool invocation *still* requires a valid :class:`ConfirmationToken`
whose ``tool_name`` matches the tool being invoked.  This ensures that a human
operator explicitly acknowledges each destructive action individually —
bulk/automated confirmation is not possible (Requirement 4.1, 4.2).

Design note
-----------
The :attr:`allow_destructive` flag is independent of the per-invocation
confirmation: setting ``allow_destructive=True`` only unblocks the *category*
of destructive tools; it does *not* provide the per-invocation confirmation.
Callers must supply both the process-level flag at server startup AND a
``ConfirmationToken`` on every destructive invocation.
"""

from __future__ import annotations

from datetime import datetime, timedelta

from mcp_server.schemas import (
    ConfirmationRequiredError,
    ConfirmationToken,
    MCPToolError,
    MCPToolSpec,
)

# Default lifetime of a ConfirmationToken. A token older than this is rejected
# so a captured token cannot be replayed long after it was granted.
_DEFAULT_TOKEN_TTL_SECONDS = 300.0


class DestructiveConfirmationGate:
    """Two-tier guard that enforces human confirmation for destructive tools.

    Usage::

        gate = DestructiveConfirmationGate(allow_destructive=True)
        gate.check(spec, confirmation_token)   # raises on failure

    Args:
        allow_destructive: Process-level flag.  When ``False`` (default),
            *all* destructive tools are blocked unconditionally regardless of
            any ``ConfirmationToken``.  When ``True``, destructive tools are
            permitted but still require a valid per-invocation token.
    """

    def __init__(
        self,
        allow_destructive: bool = False,
        token_ttl_seconds: float = _DEFAULT_TOKEN_TTL_SECONDS,
    ) -> None:
        self.allow_destructive = allow_destructive
        self.token_ttl_seconds = token_ttl_seconds
        # Single-use tracking: once a token authorises an invocation it cannot
        # be replayed. Keyed by the token's unique nonce (with a backward-compat
        # fallback to (tool_name, confirmed_by, timestamp) for tokens that
        # predate the nonce field).
        self._consumed: set[str] = set()

    def check(
        self,
        tool_spec: MCPToolSpec,
        confirmation: ConfirmationToken | None,
        caller_identity: str | None = None,
    ) -> None:
        """Enforce the two-tier destructive guard for *tool_spec*.

        If *tool_spec* is not destructive this method returns immediately
        without side effects.

        For destructive tools the following checks are applied **in order**:

        1. **Tier 1 — process-level opt-in**: raises :class:`MCPToolError`
           with ``error_code="DESTRUCTIVE_NOT_ENABLED"`` when
           ``allow_destructive=False``.  No ``ConfirmationToken`` can bypass
           this check — the operator must restart the server with
           ``--allow-destructive-mcp``.

        2. **Tier 2 — per-invocation token**: raises
           :class:`ConfirmationRequiredError` when *confirmation* is ``None``
           or its ``tool_name`` does not match the tool being invoked.  This
           check applies even when ``allow_destructive=True`` — the
           process-level flag does *not* supply the per-invocation confirmation
           (Requirements 4.1, 4.2 / Property 1).

        After the token matches, three replay/misuse protections are applied:

        * **Freshness (TTL)**: a token older than ``token_ttl_seconds`` is
          rejected (``CONFIRMATION_EXPIRED``).
        * **Caller binding**: when the token carries a ``caller_identity`` it
          must equal the ``caller_identity`` presenting it, otherwise the token
          is rejected (``CONFIRMATION_IDENTITY_MISMATCH``).  This stops a token
          granted for one operator from being replayed by another.
        * **Single-use (nonce)**: each token authorises exactly one invocation;
          a reused nonce is rejected (``CONFIRMATION_ALREADY_USED``).

        Args:
            tool_spec: The spec of the tool about to be executed.
            confirmation: Per-invocation token provided by the caller,
                or ``None`` if absent.
            caller_identity: Identity of the caller presenting the token, used
                to enforce the token's ``caller_identity`` binding.  ``None``
                (default) skips the binding check for unbound tokens but still
                fails a bound token presented without an identity.

        Raises:
            MCPToolError: (``DESTRUCTIVE_NOT_ENABLED``) When the server was
                not started in destructive mode (Tier 1 failure);
                (``CONFIRMATION_EXPIRED``) when the token is older than the
                TTL; (``CONFIRMATION_IDENTITY_MISMATCH``) when a bound token is
                presented by a different caller; (``CONFIRMATION_ALREADY_USED``)
                when the token's nonce has already authorised an invocation.
            ConfirmationRequiredError: When the tool is destructive and the
                per-invocation token is missing or mismatched (Tier 2 failure).
        """
        if not tool_spec.is_destructive:
            return

        # Tier 1: process-level opt-in.
        if not self.allow_destructive:
            raise MCPToolError(
                f"Tool '{tool_spec.name}' is a destructive operation.  "
                "The server was started in safe mode (no destructive operations "
                "are permitted).  Restart the server with '--allow-destructive-mcp' "
                "to enable destructive tools, then provide an explicit "
                "ConfirmationToken on each invocation.",
                error_code="DESTRUCTIVE_NOT_ENABLED",
            )

        # Tier 2: per-invocation ConfirmationToken — required even in destructive
        # mode.  The process-level flag does not substitute for per-invocation
        # human confirmation (Requirements 4.1, 4.2).
        if confirmation is None or confirmation.tool_name != tool_spec.name:
            raise ConfirmationRequiredError(tool_spec.name)

        # Freshness: reject a token granted longer ago than the TTL so a
        # captured token cannot be replayed indefinitely (audit A02).
        age = datetime.utcnow() - confirmation.timestamp
        if age > timedelta(seconds=self.token_ttl_seconds):
            raise MCPToolError(
                f"ConfirmationToken for '{tool_spec.name}' has expired "
                f"(age {age.total_seconds():.0f}s > {self.token_ttl_seconds:.0f}s). "
                "Obtain a fresh confirmation for this invocation.",
                error_code="CONFIRMATION_EXPIRED",
            )

        # Caller binding: when the token was issued for a specific caller it may
        # only be redeemed by that same caller. This prevents a token granted to
        # one operator from being replayed by a different one (audit A02).
        bound_identity = getattr(confirmation, "caller_identity", None)
        if bound_identity is not None and bound_identity != caller_identity:
            raise MCPToolError(
                f"ConfirmationToken for '{tool_spec.name}' was issued for a "
                "different caller than the one presenting it. Each destructive "
                "invocation must be confirmed by the caller that performs it.",
                error_code="CONFIRMATION_IDENTITY_MISMATCH",
            )

        # Single-use: a token may authorise exactly one invocation. Reusing it
        # (replay) is rejected (audit A02). Keyed by the unique nonce; fall back
        # to the legacy (tool_name, confirmed_by, timestamp) tuple for tokens
        # that predate the nonce field.
        nonce = getattr(confirmation, "nonce", None)
        token_id = nonce or ":".join(
            (
                confirmation.tool_name,
                confirmation.confirmed_by,
                confirmation.timestamp.isoformat(),
            )
        )
        if token_id in self._consumed:
            raise MCPToolError(
                f"ConfirmationToken for '{tool_spec.name}' has already been used. "
                "Each destructive invocation requires its own fresh confirmation.",
                error_code="CONFIRMATION_ALREADY_USED",
            )
        self._consumed.add(token_id)
