# SPDX-License-Identifier: Apache-2.0
# Copyright 2024-2026 Moises Tapia
#
# This file is part of APILeaks (https://github.com/MoisesTapia/apileaks),
# an API security testing tool. Licensed under the Apache License, Version
# 2.0; you may not use this file except in compliance with the License. See
# the LICENSE and NOTICE files in the project root for the full terms.

"""
utils.oast.client — Interactsh OAST client.

Implements the client half of the Interactsh protocol
(https://github.com/projectdiscovery/interactsh):

1. **register** — generate an RSA-2048 keypair, a 20-character correlation ID
   and a secret, then POST the public key to ``/register``.
2. **mint payloads** — build unique 33-character subdomains (the 20-char
   correlation ID plus a 13-char per-payload marker) under the collaborator
   domain. Each subdomain is remembered together with an opaque caller tag.
3. **poll** — GET ``/poll``; the server returns interactions AES-encrypted with
   a key that is itself RSA-encrypted to our public key. We RSA-decrypt the AES
   key (OAEP/SHA-256) and AES-256-CTR-decrypt each interaction, then correlate
   it to the payload whose subdomain it matches.
4. **deregister** — POST ``/deregister`` to release the session.

The client owns a private :class:`httpx.AsyncClient` for collaborator traffic
(kept separate from the target HTTP engine). Tests inject a client backed by
``httpx.MockTransport`` to exercise the crypto and correlation without network.
"""

from __future__ import annotations

import base64
import json
import secrets
import uuid
from dataclasses import dataclass, field
from typing import Any

import httpx
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from core.logging import get_logger

logger = get_logger(__name__).bind(module="oast")

# ProjectDiscovery public collaborators. interact.sh (the original) is omitted
# because it is frequently offline; these two are the current recommended
# defaults. A self-hosted server can always be supplied explicitly.
DEFAULT_OAST_SERVERS: tuple[str, ...] = ("oast.pro", "oast.site")

_CORRELATION_ID_LEN = 20
_MARKER_LEN = 13
# Interactsh IDs are lowercase base-36 (a-z0-9); DNS is case-insensitive and the
# server lowercases everything, so we generate lowercase only.
_ID_ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789"
_AES_IV_LEN = 16


class OASTError(Exception):
    """Raised when an OAST collaborator operation fails unrecoverably."""


def _random_id(length: int) -> str:
    """Return a cryptographically-random lowercase base-36 string."""
    return "".join(secrets.choice(_ID_ALPHABET) for _ in range(length))


@dataclass
class OASTInteraction:
    """A single out-of-band interaction recorded by the collaborator.

    Attributes:
        protocol: Interaction protocol, e.g. ``"dns"``, ``"http"``, ``"smtp"``.
        unique_id: The 33-character subdomain label the interaction hit.
        marker: The 13-character per-payload marker (``unique_id`` minus the
            correlation-ID prefix) used to correlate back to a payload.
        remote_address: Source IP that triggered the interaction (the victim
            server performing the SSRF), when reported.
        timestamp: Collaborator-reported ISO-8601 timestamp, when present.
        q_type: DNS query type for ``dns`` interactions (e.g. ``"A"``).
        raw_request: Raw request captured by the collaborator, when present.
        tag: The caller-supplied payload tag correlated to this interaction,
            or ``None`` when the interaction could not be correlated.
        raw: The full decrypted interaction dict as returned by the server.
    """

    protocol: str
    unique_id: str
    marker: str
    remote_address: str | None = None
    timestamp: str | None = None
    q_type: str | None = None
    raw_request: str | None = None
    tag: dict[str, Any] | None = None
    raw: dict[str, Any] = field(default_factory=dict)


class OASTClient:
    """Interactsh collaborator client for out-of-band vulnerability detection.

    Args:
        server: Collaborator hostname (e.g. ``"oast.pro"``). No scheme.
        token: Optional ``Authorization`` token for self-hosted servers that
            require authentication.
        scheme: URL scheme for the collaborator API. Defaults to ``"https"``.
        http_client: Optional pre-built :class:`httpx.AsyncClient`. When
            omitted one is created lazily. Tests inject a mock-transport client.
    """

    def __init__(
        self,
        server: str,
        *,
        token: str | None = None,
        scheme: str = "https",
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self.server = server.strip().strip("/")
        self.token = token
        self.scheme = scheme
        self._http = http_client
        self._owns_http = http_client is None

        self._private_key: rsa.RSAPrivateKey | None = None
        self.correlation_id: str = _random_id(_CORRELATION_ID_LEN)
        self.secret: str = str(uuid.uuid4())
        self.registered: bool = False

        # unique 33-char subdomain label -> caller payload tag.
        self._payloads: dict[str, dict[str, Any]] = {}

    # ------------------------------------------------------------------ helpers
    def _client(self) -> httpx.AsyncClient:
        if self._http is None:
            self._http = httpx.AsyncClient(timeout=httpx.Timeout(15.0))
            self._owns_http = True
        return self._http

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self.token:
            headers["Authorization"] = self.token
        return headers

    def _url(self, path: str) -> str:
        return f"{self.scheme}://{self.server}{path}"

    def _public_key_b64(self) -> str:
        assert self._private_key is not None
        pem = self._private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return base64.b64encode(pem).decode("ascii")

    # --------------------------------------------------------------- lifecycle
    async def register(self) -> None:
        """Generate a keypair and register the session with the collaborator.

        Raises:
            OASTError: When key generation or the ``/register`` call fails.
        """
        if self.registered:
            return
        try:
            self._private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            payload = {
                "public-key": self._public_key_b64(),
                "secret-key": self.secret,
                "correlation-id": self.correlation_id,
            }
            resp = await self._client().post(
                self._url("/register"), headers=self._headers(), json=payload
            )
            if resp.status_code != 200:
                raise OASTError(
                    f"OAST register failed on '{self.server}' "
                    f"(HTTP {resp.status_code}): {resp.text[:200]}"
                )
        except OASTError:
            raise
        except Exception as exc:  # noqa: BLE001 - surface any transport/crypto failure uniformly
            raise OASTError(f"OAST register error on '{self.server}': {exc}") from exc

        self.registered = True
        logger.info("oast_registered", server=self.server, correlation_id=self.correlation_id)

    def new_payload(self, tag: dict[str, Any]) -> str:
        """Mint a unique collaborator hostname and associate it with *tag*.

        Args:
            tag: Opaque metadata describing the injection point (endpoint,
                injection type, parameter name, ...). Returned on the matching
                :class:`OASTInteraction` during correlation.

        Returns:
            A fully-qualified hostname, e.g.
            ``"<corr><marker>.oast.pro"`` (33 label chars + collaborator).

        Raises:
            OASTError: When the session has not been registered yet.
        """
        if not self.registered:
            raise OASTError("new_payload() called before register()")
        marker = _random_id(_MARKER_LEN)
        unique_id = f"{self.correlation_id}{marker}"
        self._payloads[unique_id] = tag
        return f"{unique_id}.{self.server}"

    async def poll(self) -> list[OASTInteraction]:
        """Poll the collaborator once and return decrypted interactions.

        Each returned interaction has its ``tag`` populated when its subdomain
        matches a payload minted via :meth:`new_payload`.

        Raises:
            OASTError: When the session is not registered or the poll fails.
        """
        if not self.registered or self._private_key is None:
            raise OASTError("poll() called before register()")

        params = {"id": self.correlation_id, "secret": self.secret}
        try:
            resp = await self._client().get(
                self._url("/poll"), headers=self._headers(), params=params
            )
        except Exception as exc:  # noqa: BLE001
            raise OASTError(f"OAST poll error on '{self.server}': {exc}") from exc

        if resp.status_code != 200:
            raise OASTError(
                f"OAST poll failed on '{self.server}' (HTTP {resp.status_code}): {resp.text[:200]}"
            )

        body = resp.json()
        data = body.get("data") or []
        aes_key_b64 = body.get("aes_key")
        if not data:
            return []
        if not aes_key_b64:
            raise OASTError("OAST poll response contained data but no aes_key")

        aes_key = self._decrypt_aes_key(aes_key_b64)
        interactions: list[OASTInteraction] = []
        for item in data:
            try:
                plaintext = self._decrypt_interaction(item, aes_key)
                record = json.loads(plaintext)
            except Exception as exc:  # noqa: BLE001 - skip undecodable entries, keep polling
                logger.debug("oast_decrypt_skip", error=str(exc))
                continue
            interactions.append(self._to_interaction(record))

        if interactions:
            logger.info("oast_interactions", server=self.server, count=len(interactions))
        return interactions

    async def deregister(self) -> None:
        """Release the session on the collaborator (best-effort)."""
        if not self.registered:
            return
        payload = {"correlation-id": self.correlation_id, "secret-key": self.secret}
        try:
            await self._client().post(
                self._url("/deregister"), headers=self._headers(), json=payload
            )
        except Exception as exc:  # noqa: BLE001 - deregistration is best-effort
            logger.debug("oast_deregister_failed", error=str(exc))
        finally:
            self.registered = False

    async def close(self) -> None:
        """Close the owned HTTP client, if any."""
        if self._owns_http and self._http is not None:
            await self._http.aclose()
            self._http = None

    # ------------------------------------------------------------------ crypto
    def _decrypt_aes_key(self, aes_key_b64: str) -> bytes:
        assert self._private_key is not None
        encrypted = base64.b64decode(aes_key_b64)
        return self._private_key.decrypt(
            encrypted,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )

    @staticmethod
    def _decrypt_interaction(data_b64: str, aes_key: bytes) -> bytes:
        """AES-256-CTR-decrypt one interaction; the nonce is the leading 16 bytes.

        Current ProjectDiscovery Interactsh servers (oast.pro / oast.site)
        encrypt each interaction with AES-256-CTR, prepending the 16-byte
        counter/nonce to the ciphertext.
        """
        blob = base64.b64decode(data_b64)
        nonce = blob[:_AES_IV_LEN]
        ciphertext = blob[_AES_IV_LEN:]
        decryptor = Cipher(algorithms.AES(aes_key), modes.CTR(nonce)).decryptor()
        return decryptor.update(ciphertext) + decryptor.finalize()

    def _to_interaction(self, record: dict[str, Any]) -> OASTInteraction:
        unique_id = str(record.get("unique-id") or record.get("full-id") or "").lower()
        # The correlation-ID prefix is shared by all our payloads; the trailing
        # marker is what disambiguates the injection point.
        marker = ""
        if unique_id.startswith(self.correlation_id):
            marker = unique_id[len(self.correlation_id) :][:_MARKER_LEN]
        tag = self._payloads.get(unique_id)
        if tag is None and marker:
            # Fall back to marker match in case the server returned a full-id
            # with extra leading labels (wildcard DNS).
            for known_id, known_tag in self._payloads.items():
                if known_id.endswith(marker):
                    tag = known_tag
                    break
        return OASTInteraction(
            protocol=str(record.get("protocol", "")).lower(),
            unique_id=unique_id,
            marker=marker,
            remote_address=record.get("remote-address"),
            timestamp=record.get("timestamp"),
            q_type=record.get("q-type"),
            raw_request=record.get("raw-request"),
            tag=tag,
            raw=record,
        )


def create_oast_client(
    server: str | None,
    *,
    token: str | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> OASTClient:
    """Build an :class:`OASTClient`, defaulting to a public collaborator.

    Args:
        server: Collaborator hostname, or ``None`` to use the first default
            public server (``oast.pro``).
        token: Optional authorization token for self-hosted servers.
        http_client: Optional injected HTTP client (used by tests).

    Returns:
        A ready-to-register :class:`OASTClient`.
    """
    resolved = (server or DEFAULT_OAST_SERVERS[0]).strip()
    # Accept a full URL and reduce it to a bare host.
    for prefix in ("https://", "http://"):
        if resolved.startswith(prefix):
            resolved = resolved[len(prefix) :]
            break
    resolved = resolved.strip("/")
    return OASTClient(resolved, token=token, http_client=http_client)
