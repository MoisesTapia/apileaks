# SPDX-License-Identifier: Apache-2.0
# Copyright 2024-2026 Moises Tapia
#
# This file is part of APILeaks (https://github.com/MoisesTapia/apileaks),
# an API security testing tool. Licensed under the Apache License, Version
# 2.0; you may not use this file except in compliance with the License. See
# the LICENSE and NOTICE files in the project root for the full terms.

"""
Tests for utils.oast.client — Interactsh OAST client.

The Interactsh *server* side is simulated locally (AES-CFB encrypt each
interaction, RSA-OAEP/SHA-256 encrypt the AES key to the client's public key)
and fed back through an ``httpx.MockTransport`` so the full
register → mint → poll → decrypt → correlate path runs with no network.
"""

import base64
import json
import os

import httpx
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from utils.oast import (
    DEFAULT_OAST_SERVERS,
    OASTClient,
    OASTError,
    create_oast_client,
)


# ---------------------------------------------------------------------------
# Interactsh server-side simulation
# ---------------------------------------------------------------------------
def _server_encrypt_poll(public_key, interactions: list[dict]) -> dict:
    """Mimic the Interactsh server's poll response for *interactions*."""
    aes_key = os.urandom(32)  # AES-256
    data = []
    for interaction in interactions:
        plaintext = json.dumps(interaction).encode("utf-8")
        nonce = os.urandom(16)
        encryptor = Cipher(algorithms.AES(aes_key), modes.CTR(nonce)).encryptor()
        ciphertext = encryptor.update(plaintext) + encryptor.finalize()
        data.append(base64.b64encode(nonce + ciphertext).decode("ascii"))
    encrypted_key = public_key.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    return {"data": data, "aes_key": base64.b64encode(encrypted_key).decode("ascii")}


class _FakeServer:
    """Routes MockTransport requests and records what the client sent."""

    def __init__(self):
        self.poll_response: dict = {"data": [], "aes_key": None}
        self.register_status = 200
        self.registered_payload: dict | None = None
        self.deregistered = False

    def handler(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/register":
            self.registered_payload = json.loads(request.content.decode())
            return httpx.Response(self.register_status, json={"message": "ok"})
        if path == "/poll":
            return httpx.Response(200, json=self.poll_response)
        if path == "/deregister":
            self.deregistered = True
            return httpx.Response(200, json={})
        return httpx.Response(404, json={})


def _make_client(server: _FakeServer, host: str = "oast.pro") -> OASTClient:
    transport = httpx.MockTransport(server.handler)
    return OASTClient(host, http_client=httpx.AsyncClient(transport=transport))


# ---------------------------------------------------------------------------
# Factory
# ---------------------------------------------------------------------------
class TestCreateOASTClient:
    def test_defaults_to_public_server(self):
        client = create_oast_client(None)
        assert client.server == DEFAULT_OAST_SERVERS[0] == "oast.pro"

    def test_strips_scheme_and_slashes(self):
        assert create_oast_client("https://oast.mycorp.internal/").server == (
            "oast.mycorp.internal"
        )
        assert create_oast_client("http://host/").server == "host"

    def test_passes_token(self):
        client = create_oast_client("oast.site", token="secret-token")
        assert client.token == "secret-token"
        assert client.server == "oast.site"


# ---------------------------------------------------------------------------
# Identity / payload minting
# ---------------------------------------------------------------------------
class TestPayloadMinting:
    @pytest.mark.asyncio
    async def test_register_posts_public_key_and_ids(self):
        server = _FakeServer()
        client = _make_client(server)
        await client.register()
        assert client.registered is True
        payload = server.registered_payload
        assert payload is not None
        assert payload["correlation-id"] == client.correlation_id
        assert payload["secret-key"] == client.secret
        assert len(client.correlation_id) == 20
        # public key is base64-encoded PEM
        pem = base64.b64decode(payload["public-key"])
        assert pem.startswith(b"-----BEGIN PUBLIC KEY-----")
        await client.close()

    @pytest.mark.asyncio
    async def test_new_payload_requires_registration(self):
        server = _FakeServer()
        client = _make_client(server)
        with pytest.raises(OASTError):
            client.new_payload({"x": 1})
        await client.close()

    @pytest.mark.asyncio
    async def test_new_payload_is_unique_and_scoped(self):
        server = _FakeServer()
        client = _make_client(server)
        await client.register()
        host_a = client.new_payload({"param": "a"})
        host_b = client.new_payload({"param": "b"})
        assert host_a != host_b
        # each host = <20-char corr><13-char marker>.<server>
        label_a = host_a.split(".")[0]
        assert host_a.endswith(".oast.pro")
        assert label_a.startswith(client.correlation_id)
        assert len(label_a) == 33
        await client.close()

    @pytest.mark.asyncio
    async def test_register_failure_raises(self):
        server = _FakeServer()
        server.register_status = 401
        client = _make_client(server)
        with pytest.raises(OASTError):
            await client.register()
        assert client.registered is False
        await client.close()


# ---------------------------------------------------------------------------
# Poll: decryption + correlation
# ---------------------------------------------------------------------------
class TestPollCorrelation:
    @pytest.mark.asyncio
    async def test_poll_empty_returns_no_interactions(self):
        server = _FakeServer()
        client = _make_client(server)
        await client.register()
        assert await client.poll() == []
        await client.close()

    @pytest.mark.asyncio
    async def test_poll_decrypts_and_correlates_by_tag(self):
        server = _FakeServer()
        client = _make_client(server)
        await client.register()

        host = client.new_payload({"endpoint": "/fetch", "param": "url"})
        unique_id = host.split(".")[0]
        interaction = {
            "protocol": "dns",
            "unique-id": unique_id,
            "q-type": "A",
            "remote-address": "10.1.2.3",
            "timestamp": "2026-01-01T00:00:00Z",
        }
        pub = client._private_key.public_key()
        server.poll_response = _server_encrypt_poll(pub, [interaction])

        results = await client.poll()
        assert len(results) == 1
        hit = results[0]
        assert hit.protocol == "dns"
        assert hit.unique_id == unique_id
        assert hit.remote_address == "10.1.2.3"
        assert hit.tag == {"endpoint": "/fetch", "param": "url"}
        assert hit.marker == unique_id[20:]
        await client.close()

    @pytest.mark.asyncio
    async def test_poll_uncorrelated_interaction_has_no_tag(self):
        server = _FakeServer()
        client = _make_client(server)
        await client.register()
        # An interaction for an id we never minted.
        foreign = client.correlation_id + "zzzzzzzzzzzzz"
        interaction = {"protocol": "http", "unique-id": foreign}
        pub = client._private_key.public_key()
        server.poll_response = _server_encrypt_poll(pub, [interaction])

        results = await client.poll()
        assert len(results) == 1
        assert results[0].tag is None
        await client.close()

    @pytest.mark.asyncio
    async def test_poll_before_register_raises(self):
        server = _FakeServer()
        client = _make_client(server)
        with pytest.raises(OASTError):
            await client.poll()
        await client.close()

    @pytest.mark.asyncio
    async def test_deregister_posts_and_clears(self):
        server = _FakeServer()
        client = _make_client(server)
        await client.register()
        await client.deregister()
        assert server.deregistered is True
        assert client.registered is False
        await client.close()
