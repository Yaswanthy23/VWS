"""Tests for per-request Bearer authentication and HTTP/stdio isolation."""

from __future__ import annotations

import httpx
import pytest
from starlette.testclient import TestClient

from vws_mcp.auth import (
    MCPAuthenticationError,
    current_bearer_token,
    current_transport_mode,
    resolve_bearer_token,
)
from vws_mcp.client import VWSBackendClient, VWSClientError
from vws_mcp.config import settings
from vws_mcp.server import create_http_app


def test_http_endpoint_rejects_missing_or_malformed_bearer_token():
    app = create_http_app(
        client_factory=lambda: VWSBackendClient(
            transport=httpx.MockTransport(lambda req: httpx.Response(200, json=[]))
        )
    )
    client = TestClient(app)

    r_missing = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert r_missing.status_code == 401
    assert r_missing.headers.get("www-authenticate", "").startswith("Bearer")

    r_basic = client.post(
        "/mcp",
        headers={"Authorization": "Basic dXNlcjpwYXNz"},
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
    )
    assert r_basic.status_code == 401


def test_http_endpoint_validates_session_and_returns_resource_metadata_challenge():
    async def validator(tok: str) -> None:
        if tok != "active-valid-jwt":
            raise MCPAuthenticationError("Session expired or revoked.")

    app = create_http_app(
        client_factory=lambda: VWSBackendClient(
            transport=httpx.MockTransport(lambda req: httpx.Response(200, json=[]))
        ),
        token_validator=validator,
        resource_metadata_url="https://vws.example.com/.well-known/oauth-protected-resource",
    )
    with TestClient(app) as client:
        r_revoked = client.post(
            "/mcp",
            headers={"Authorization": "Bearer revoked-jwt"},
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        )
        assert r_revoked.status_code == 401
        assert (
            r_revoked.headers.get("www-authenticate")
            == 'Bearer resource_metadata="https://vws.example.com/.well-known/oauth-protected-resource", scope="vws:mcp"'
        )

        r_valid = client.post(
            "/mcp",
            headers={
                "Authorization": "Bearer active-valid-jwt",
                "Accept": "application/json, text/event-stream",
                "Content-Type": "application/json",
            },
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "test", "version": "1.0"},
                },
            },
        )
        assert r_valid.status_code == 200


def test_http_mode_never_falls_back_to_stdio_env_token(monkeypatch):
    monkeypatch.setattr(settings, "VWS_MCP_TOKEN", "stdio-only-token")
    mode_reset = current_transport_mode.set("streamable-http")
    tok_reset = current_bearer_token.set(None)
    try:
        with pytest.raises(MCPAuthenticationError):
            resolve_bearer_token()
    finally:
        current_transport_mode.reset(mode_reset)
        current_bearer_token.reset(tok_reset)


def test_stdio_mode_uses_env_token_when_configured(monkeypatch):
    monkeypatch.setattr(settings, "VWS_MCP_TOKEN", "user-stdio-jwt")
    mode_reset = current_transport_mode.set("stdio")
    tok_reset = current_bearer_token.set(None)
    try:
        assert resolve_bearer_token() == "user-stdio-jwt"
    finally:
        current_transport_mode.reset(mode_reset)
        current_bearer_token.reset(tok_reset)


def test_http_streamable_endpoint_accepts_bearer_and_forwards_to_backend():
    seen_auth = []

    def backend_handler(request: httpx.Request) -> httpx.Response:
        seen_auth.append(request.headers.get("authorization"))
        return httpx.Response(200, json=[{"id": 1, "name": "ubuntu-vm", "status": "stopped"}])

    app = create_http_app(
        client_factory=lambda: VWSBackendClient(transport=httpx.MockTransport(backend_handler))
    )
    with TestClient(app) as client:
        headers = {
            "Authorization": "Bearer caller-specific-jwt",
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
        }
        init_resp = client.post(
            "/mcp",
            headers=headers,
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "pytest", "version": "1.0"},
                },
            },
        )
        assert init_resp.status_code == 200

        call_resp = client.post(
            "/mcp",
            headers=headers,
            json={
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "vws_list_vms", "arguments": {"sync": True}},
            },
        )
        assert call_resp.status_code == 200
        assert seen_auth == ["Bearer caller-specific-jwt"]


@pytest.mark.asyncio
async def test_expired_token_401_and_forbidden_403_propagate():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/vms":
            return httpx.Response(401, json={"detail": "Session revoked or expired."})
        return httpx.Response(403, json={"detail": "Forbidden: User 'viewer' lacks required permission 'system:read'."})

    client = VWSBackendClient(transport=httpx.MockTransport(handler))

    with pytest.raises(VWSClientError) as exc_401:
        await client.list_vms("expired-jwt")
    assert exc_401.value.status_code == 401

    with pytest.raises(VWSClientError) as exc_403:
        await client.get_readiness("viewer-jwt")
    assert exc_403.value.status_code == 403
    assert "system:read" in exc_403.value.message
