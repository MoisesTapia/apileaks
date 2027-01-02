# SPDX-License-Identifier: Apache-2.0
# Copyright 2024-2026 Moises Tapia
#
# This file is part of APILeaks (https://github.com/MoisesTapia/apileaks),
# an API security testing tool. Licensed under the Apache License, Version
# 2.0; you may not use this file except in compliance with the License. See
# the LICENSE and NOTICE files in the project root for the full terms.

"""
Tests for OAST (out-of-band) blind-SSRF confirmation in the SSRF module.

A fake OAST client records the unique subdomains the module mints/injects and
replays a chosen set of correlated interactions, so the setup → inject →
poll → correlate → SSRF_BLIND_CONFIRMED path runs with no network and no real
collaborator.
"""

import base64 as _b64
import json as _json
import os as _os
from dataclasses import dataclass
from unittest.mock import AsyncMock, Mock

import httpx as _httpx
import pytest
from cryptography.hazmat.primitives import hashes as _hashes
from cryptography.hazmat.primitives.asymmetric import padding as _padding
from cryptography.hazmat.primitives.ciphers import Cipher as _Cipher
from cryptography.hazmat.primitives.ciphers import algorithms as _algorithms
from cryptography.hazmat.primitives.ciphers import modes as _modes

from core.config import AuthContext, AuthType, Severity, SSRFConfig
from modules.owasp.ssrf_testing import SSRFTestingModule
from utils.http_client import HTTPRequestEngine, Response
from utils.oast import OASTClient, OASTInteraction


@dataclass
class EP:
    url: str
    method: str = "GET"


def _make_response():
    return Response(
        status_code=404,
        headers={},
        content=b"",
        text="",
        url="https://api.example.com/fetch",
        elapsed=0.01,
        request_method="GET",
    )


class FakeOAST:
    """Minimal stand-in for utils.oast.OASTClient used by the SSRF module."""

    def __init__(self, server="oast.pro"):
        self.server = server
        self.correlation_id = "c" * 20
        self.minted: list[dict] = []
        self._counter = 0
        self.registered = True
        self.deregistered = False
        self.closed = False
        # Interactions the fake collaborator will return on poll().
        self._queued: list[OASTInteraction] = []

    def new_payload(self, tag: dict) -> str:
        self._counter += 1
        marker = f"{self._counter:013d}"
        unique_id = f"{self.correlation_id}{marker}"
        self.minted.append({"unique_id": unique_id, "tag": dict(tag)})
        return f"{unique_id}.{self.server}"

    def queue_hit(self, mint_index: int, protocol: str = "dns", remote="10.0.0.9"):
        """Queue an interaction correlated to the mint at *mint_index*."""
        entry = self.minted[mint_index]
        self._queued.append(
            OASTInteraction(
                protocol=protocol,
                unique_id=entry["unique_id"],
                marker=entry["unique_id"][20:],
                remote_address=remote,
                tag=entry["tag"],
            )
        )

    async def poll(self):
        queued, self._queued = self._queued, []
        return queued

    async def deregister(self):
        self.deregistered = True

    async def close(self):
        self.closed = True


def _make_module(config=None):
    if config is None:
        config = SSRFConfig(oast_enabled=True)
    client = Mock(spec=HTTPRequestEngine)
    client.set_auth_context = Mock()
    client.request = AsyncMock(return_value=_make_response())
    auth = AuthContext(name="tester", type=AuthType.BEARER, token="tok", privilege_level=1)
    module = SSRFTestingModule(config, client, [auth])
    # Make correlation deterministic and instant.
    module._oast_poll_attempts = 1
    module._oast_poll_interval = 0
    return module, client


# ---------------------------------------------------------------------------
# Injection
# ---------------------------------------------------------------------------
class TestOASTInjection:
    @pytest.mark.asyncio
    async def test_inject_mints_payload_per_injection_point(self):
        module, client = _make_module()
        module._oast = FakeOAST()
        await module._inject_oast_payloads("https://api.example.com/fetch", "GET")
        # GET → query params + headers injected (no body), each got a subdomain.
        assert len(module._oast.minted) > 0
        injection_types = {m["tag"]["injection_type"] for m in module._oast.minted}
        assert injection_types == {"query", "header"}
        # Every mint was actually sent through the HTTP client as an http:// URL.
        sent_urls = []
        for call in client.request.await_args_list:
            kwargs = call.kwargs
            if "params" in kwargs:
                sent_urls += list(kwargs["params"].values())
            if kwargs.get("headers"):
                sent_urls += list(kwargs["headers"].values())
        assert any(u.startswith("http://") and ".oast.pro" in u for u in sent_urls)

    @pytest.mark.asyncio
    async def test_inject_includes_body_for_post(self):
        module, _ = _make_module(SSRFConfig(oast_enabled=True, safe_mode=False))
        module._oast = FakeOAST()
        await module._inject_oast_payloads("https://api.example.com/fetch", "POST")
        injection_types = {m["tag"]["injection_type"] for m in module._oast.minted}
        assert "body" in injection_types

    @pytest.mark.asyncio
    async def test_inject_noop_when_oast_disabled(self):
        module, client = _make_module()
        module._oast = None
        await module._inject_oast_payloads("https://api.example.com/fetch", "GET")
        client.request.assert_not_awaited()


# ---------------------------------------------------------------------------
# Correlation
# ---------------------------------------------------------------------------
class TestOASTCorrelation:
    @pytest.mark.asyncio
    async def test_confirmed_finding_emitted_on_hit(self):
        module, _ = _make_module()
        fake = FakeOAST()
        module._oast = fake
        fake.new_payload({"endpoint": "/fetch", "method": "GET", "injection_type": "query", "param": "url"})
        fake.queue_hit(0, protocol="dns")

        findings = await module._correlate_oast()
        assert len(findings) == 1
        f = findings[0]
        assert f.category == "SSRF_BLIND_CONFIRMED"
        assert f.severity == Severity.CRITICAL
        assert f.owasp_category == "API7"
        assert "out-of-band" in f.evidence.lower()
        assert "url" in f.evidence

    @pytest.mark.asyncio
    async def test_multiple_protocols_same_payload_aggregate(self):
        module, _ = _make_module()
        fake = FakeOAST()
        module._oast = fake
        fake.new_payload({"endpoint": "/fetch", "method": "GET", "injection_type": "query", "param": "u"})
        fake.queue_hit(0, protocol="dns")
        fake.queue_hit(0, protocol="http")

        findings = await module._correlate_oast()
        assert len(findings) == 1
        assert "dns" in findings[0].evidence and "http" in findings[0].evidence

    @pytest.mark.asyncio
    async def test_no_findings_without_interactions(self):
        module, _ = _make_module()
        fake = FakeOAST()
        module._oast = fake
        fake.new_payload({"endpoint": "/fetch", "method": "GET", "injection_type": "query", "param": "u"})
        # no queued hits
        assert await module._correlate_oast() == []

    @pytest.mark.asyncio
    async def test_correlate_noop_when_oast_none(self):
        module, _ = _make_module()
        module._oast = None
        assert await module._correlate_oast() == []


# ---------------------------------------------------------------------------
# End-to-end lifecycle through execute_tests
# ---------------------------------------------------------------------------
class TestExecuteTestsOAST:
    @pytest.mark.asyncio
    async def test_execute_tests_confirms_blind_ssrf(self, monkeypatch):
        module, _ = _make_module()
        fake = FakeOAST()

        def _fake_factory(server, *, token=None, http_client=None):
            return fake

        async def _fake_register():
            fake.registered = True

        monkeypatch.setattr(
            "modules.owasp.ssrf_testing.create_oast_client", _fake_factory
        )
        fake.register = _fake_register  # type: ignore[attr-defined]

        # Arrange a hit: after injection, correlate the first minted subdomain.
        orig_inject = module._inject_oast_payloads

        async def _inject_then_hit(endpoint_url, method):
            await orig_inject(endpoint_url, method)
            if fake.minted:
                fake.queue_hit(0, protocol="http")

        monkeypatch.setattr(module, "_inject_oast_payloads", _inject_then_hit)

        findings = await module.execute_tests([EP("https://api.example.com/fetch", "GET")])
        confirmed = [f for f in findings if f.category == "SSRF_BLIND_CONFIRMED"]
        assert len(confirmed) == 1
        # Collaborator was torn down.
        assert fake.deregistered is True
        assert fake.closed is True

    @pytest.mark.asyncio
    async def test_execute_tests_survives_register_failure(self, monkeypatch):
        from utils.oast import OASTError

        module, _ = _make_module()

        def _boom_factory(server, *, token=None, http_client=None):
            client = FakeOAST()

            async def _fail():
                raise OASTError("collaborator down")

            client.register = _fail  # type: ignore[attr-defined]
            return client

        monkeypatch.setattr(
            "modules.owasp.ssrf_testing.create_oast_client", _boom_factory
        )
        # Scan must complete without raising and with OAST disabled.
        findings = await module.execute_tests([EP("https://api.example.com/fetch", "GET")])
        assert module._oast is None
        assert all(f.category != "SSRF_BLIND_CONFIRMED" for f in findings)


# ---------------------------------------------------------------------------
# OAST out-of-band vectors: XXE + command injection
# ---------------------------------------------------------------------------
class TestOASTXXEVector:
    @pytest.mark.asyncio
    async def test_xxe_injection_sends_xml_external_entity(self):
        module, client = _make_module(SSRFConfig(oast_enabled=True, oast_xxe=True))
        module._oast = FakeOAST()
        await module._inject_oast_xxe("https://api.example.com/xml-import", "POST")
        # Every minted subdomain is tagged as the xxe vector.
        assert {m["tag"]["vector"] for m in module._oast.minted} == {"xxe"}
        # A raw XML body with an external entity pointing at the collaborator was sent.
        bodies = [c.kwargs.get("data", "") for c in client.request.await_args_list]
        assert any(
            "DOCTYPE" in b and "ENTITY" in b and ".oast.pro" in b for b in bodies
        )

    @pytest.mark.asyncio
    async def test_xxe_skipped_in_safe_mode(self):
        module, client = _make_module(
            SSRFConfig(oast_enabled=True, oast_xxe=True, safe_mode=True)
        )
        module._oast = FakeOAST()
        await module._inject_oast_xxe("https://api.example.com/xml-import", "POST")
        assert module._oast.minted == []
        client.request.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_xxe_finding_category(self):
        module, _ = _make_module()
        fake = FakeOAST()
        module._oast = fake
        fake.new_payload(
            {
                "endpoint": "/xml-import",
                "method": "POST",
                "vector": "xxe",
                "injection_type": "xml-body",
                "param": "variant0",
            }
        )
        fake.queue_hit(0, protocol="http")
        findings = await module._correlate_oast()
        assert len(findings) == 1
        assert findings[0].category == "XXE_OOB_CONFIRMED"
        assert findings[0].owasp_category == "API8"
        assert "XXE" in findings[0].evidence


class TestOASTCmdiVector:
    @pytest.mark.asyncio
    async def test_cmdi_injection_sends_shell_payloads(self):
        module, client = _make_module(SSRFConfig(oast_enabled=True, oast_cmdi=True))
        module._oast = FakeOAST()
        await module._inject_oast_cmdi("https://api.example.com/ping", "GET")
        assert {m["tag"]["vector"] for m in module._oast.minted} == {"cmdi"}
        sent: list[str] = []
        for c in client.request.await_args_list:
            if "params" in c.kwargs:
                sent += list(c.kwargs["params"].values())
            if c.kwargs.get("headers"):
                sent += list(c.kwargs["headers"].values())
        assert any(("curl" in s or "nslookup" in s) and ".oast.pro" in s for s in sent)

    @pytest.mark.asyncio
    async def test_cmdi_finding_category(self):
        module, _ = _make_module()
        fake = FakeOAST()
        module._oast = fake
        fake.new_payload(
            {
                "endpoint": "/ping",
                "method": "GET",
                "vector": "cmdi",
                "injection_type": "query",
                "param": "cmd#0",
            }
        )
        fake.queue_hit(0, protocol="dns")
        findings = await module._correlate_oast()
        assert len(findings) == 1
        assert findings[0].category == "CMDI_OOB_CONFIRMED"
        assert findings[0].owasp_category == "API8"


class TestOASTVectorDispatch:
    @pytest.mark.asyncio
    async def test_only_enabled_vectors_run(self):
        # Default: SSRF only (no xxe/cmdi).
        module, _ = _make_module(SSRFConfig(oast_enabled=True))
        module._oast = FakeOAST()
        await module._inject_oast_payloads("https://api.example.com/x", "POST")
        assert {m["tag"]["vector"] for m in module._oast.minted} == {"ssrf"}

    @pytest.mark.asyncio
    async def test_all_vectors_run_when_enabled(self):
        module, _ = _make_module(
            SSRFConfig(oast_enabled=True, oast_xxe=True, oast_cmdi=True)
        )
        module._oast = FakeOAST()
        await module._inject_oast_payloads("https://api.example.com/x", "POST")
        assert {m["tag"]["vector"] for m in module._oast.minted} == {"ssrf", "xxe", "cmdi"}


# ---------------------------------------------------------------------------
# OAST out-of-band vector: SSTI / RCE
# ---------------------------------------------------------------------------
class TestOASTSSTIVector:
    @pytest.mark.asyncio
    async def test_ssti_injection_sends_template_payloads(self):
        module, client = _make_module(SSRFConfig(oast_enabled=True, oast_ssti=True))
        module._oast = FakeOAST()
        await module._inject_oast_ssti("https://api.example.com/preview", "POST")
        assert {m["tag"]["vector"] for m in module._oast.minted} == {"ssti"}
        sent: list[str] = []
        for c in client.request.await_args_list:
            if "params" in c.kwargs:
                sent += list(c.kwargs["params"].values())
            if c.kwargs.get("json"):
                sent += list(c.kwargs["json"].values())
        # A template-engine payload referencing the collaborator was injected.
        assert any(
            (".oast.pro" in s) and ("{{" in s or "<%=" in s or "${" in s or "system(" in s)
            for s in sent
        )
        # The host sentinel must have been substituted away.
        assert all("OAST_HOST" not in s for s in sent)

    @pytest.mark.asyncio
    async def test_ssti_finding_category(self):
        module, _ = _make_module()
        fake = FakeOAST()
        module._oast = fake
        fake.new_payload(
            {
                "endpoint": "/preview",
                "method": "POST",
                "vector": "ssti",
                "injection_type": "body",
                "param": "template#0",
            }
        )
        fake.queue_hit(0, protocol="http")
        findings = await module._correlate_oast()
        assert len(findings) == 1
        assert findings[0].category == "SSTI_OOB_CONFIRMED"
        assert findings[0].owasp_category == "API8"

    @pytest.mark.asyncio
    async def test_ssti_not_run_when_disabled(self):
        module, _ = _make_module(SSRFConfig(oast_enabled=True, oast_cmdi=True))
        module._oast = FakeOAST()
        await module._inject_oast_payloads("https://api.example.com/x", "POST")
        assert "ssti" not in {m["tag"]["vector"] for m in module._oast.minted}


# ---------------------------------------------------------------------------
# OAST over replayed Burp/HAR requests (Full_Replay_Mode + OAST)
# ---------------------------------------------------------------------------
class _ImportedReq:
    def __init__(self, method, path, body, headers):
        self.method = method
        self.path = path
        self.body = body
        self.headers = headers


class TestOASTImportedReplay:
    @pytest.mark.asyncio
    async def test_replay_injects_oast_and_preserves_auth(self):
        module, client = _make_module(SSRFConfig(oast_enabled=True))
        module._oast = FakeOAST()
        imported = _ImportedReq(
            "POST",
            "/payments/notify",
            {"callback_url": "https://orig.example", "event": "paid"},
            {"Authorization": "Bearer real-session", "Cookie": "s=abc"},
        )
        base_headers = {"Authorization": "Bearer real-session", "Cookie": "s=abc"}
        await module._inject_oast_imported(
            "http://t/payments/notify", "POST", imported, ["callback_url"], base_headers
        )
        # Minted as a replay-sourced SSRF payload for the targeted field.
        assert len(module._oast.minted) == 1
        tag = module._oast.minted[0]["tag"]
        assert tag["vector"] == "ssrf" and tag["source"] == "replay"
        assert tag["param"] == "callback_url"
        # The replay request carried the OAST URL in the field AND the original auth.
        call = client.request.await_args_list[-1]
        body = call.kwargs["json"]
        assert body["callback_url"].startswith("http://") and ".oast.pro" in body["callback_url"]
        assert body["event"] == "paid"  # non-target fields untouched
        assert call.kwargs["headers"]["Authorization"] == "Bearer real-session"
        assert call.kwargs["headers"]["Cookie"] == "s=abc"

    @pytest.mark.asyncio
    async def test_replay_noop_when_oast_disabled(self):
        module, client = _make_module(SSRFConfig(oast_enabled=True))
        module._oast = None
        imported = _ImportedReq("POST", "/x", {"url": "y"}, {})
        await module._inject_oast_imported("http://t/x", "POST", imported, ["url"], {})
        client.request.assert_not_awaited()

    def test_replay_finding_notes_source_and_raw_request(self):
        module, _ = _make_module()
        tag = {
            "endpoint": "http://t/payments/notify",
            "method": "POST",
            "vector": "ssrf",
            "injection_type": "body",
            "param": "callback_url",
            "source": "replay",
        }
        interaction = OASTInteraction(
            protocol="dns",
            unique_id="c" * 33,
            marker="c" * 13,
            remote_address="203.0.113.5",
            timestamp="2026-01-01T00:00:00Z",
            raw_request="GET /s HTTP/1.1\r\nHost: c.oast.pro\r\n",
            tag=tag,
        )
        finding = module._make_oast_finding(tag, {"dns"}, interaction)
        assert finding.category == "SSRF_BLIND_CONFIRMED"
        assert "replayed Burp/HAR request" in finding.evidence
        assert "2026-01-01T00:00:00Z" in finding.evidence
        assert "Captured request" in finding.evidence


# ---------------------------------------------------------------------------
# End-to-end loop over the REAL OASTClient (real register/poll/decrypt/correlate)
# against a simulated Interactsh collaborator — deterministic, no network.
# ---------------------------------------------------------------------------
def _encrypt_interaction_for(public_key, interaction: dict) -> dict:
    """Mimic the Interactsh server poll response (AES-256-CTR + RSA-OAEP key)."""
    aes_key = _os.urandom(32)
    plaintext = _json.dumps(interaction).encode()
    nonce = _os.urandom(16)
    enc = _Cipher(_algorithms.AES(aes_key), _modes.CTR(nonce)).encryptor()
    ct = nonce + enc.update(plaintext) + enc.finalize()
    wrapped = public_key.encrypt(
        aes_key,
        _padding.OAEP(
            mgf=_padding.MGF1(algorithm=_hashes.SHA256()),
            algorithm=_hashes.SHA256(),
            label=None,
        ),
    )
    return {"data": [_b64.b64encode(ct).decode()], "aes_key": _b64.b64encode(wrapped).decode()}


class TestReplayEndToEndRealClient:
    @pytest.mark.asyncio
    async def test_replay_confirmed_through_real_oast_client(self):
        """Full loop: real OASTClient registers + mints a replay payload, the
        simulated collaborator returns an encrypted interaction for that exact
        subdomain, and the module decrypts/correlates it into a replay-sourced
        SSRF_BLIND_CONFIRMED finding — exercising the real crypto, not a stub."""
        state: dict = {"poll": {"data": [], "aes_key": None}}

        def handler(request: _httpx.Request) -> _httpx.Response:
            if request.url.path == "/register":
                return _httpx.Response(200, json={"message": "ok"})
            if request.url.path == "/poll":
                return _httpx.Response(200, json=state["poll"])
            return _httpx.Response(200, json={})

        client = OASTClient(
            "oast.pro",
            http_client=_httpx.AsyncClient(transport=_httpx.MockTransport(handler)),
        )
        await client.register()

        module, _ = _make_module()
        module._oast = client
        module._oast_poll_attempts = 1
        module._oast_poll_interval = 0

        imported = _ImportedReq(
            "POST",
            "/payments/notify",
            {"callback_url": "https://orig", "event": "paid"},
            {"Authorization": "Bearer real"},
        )
        await module._inject_oast_imported(
            "http://t/payments/notify", "POST", imported, ["callback_url"], imported.headers
        )
        minted_host = next(iter(client._payloads))  # the 33-char subdomain label

        # The collaborator records an out-of-band hit on that exact subdomain.
        state["poll"] = _encrypt_interaction_for(
            client._private_key.public_key(),
            {
                "protocol": "http",
                "unique-id": minted_host,
                "remote-address": "203.0.113.9",
                "timestamp": "2026-01-01T00:00:00Z",
                "raw-request": "GET /c HTTP/1.1\r\nHost: target\r\n",
            },
        )

        findings = await module._correlate_oast()
        await client.close()

        confirmed = [f for f in findings if f.category == "SSRF_BLIND_CONFIRMED"]
        assert len(confirmed) == 1
        ev = confirmed[0].evidence
        assert "replayed Burp/HAR request" in ev
        assert "callback_url" in ev
        assert "2026-01-01T00:00:00Z" in ev  # collaborator timestamp surfaced
