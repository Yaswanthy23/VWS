"""Tests for MCP resources and diagnostic prompts."""

from __future__ import annotations

import json

import httpx
import pytest

from vws_mcp.auth import MCPAuthenticationError, current_bearer_token, current_transport_mode
from vws_mcp.client import VWSBackendClient, VWSClientError
from vws_mcp.server import create_mcp_server


@pytest.mark.asyncio
async def test_resources_and_prompts_registered_and_authorized():
    def handler(request: httpx.Request) -> httpx.Response:
        auth = request.headers.get("authorization")
        if auth != "Bearer admin-jwt":
            if request.url.path == "/api/v1/system/readiness":
                return httpx.Response(403, json={"detail": "Forbidden: lacks system:read"})
            return httpx.Response(401, json={"detail": "Unauthorized"})
        if request.url.path == "/api/v1/vms":
            return httpx.Response(200, json=[{"id": 1, "name": "vm-1"}])
        if request.url.path == "/api/v1/vms/1":
            return httpx.Response(200, json={"id": 1, "name": "vm-1"})
        if request.url.path == "/api/v1/images":
            return httpx.Response(200, json={"total": 1, "images": [{"id": 1}]})
        if request.url.path == "/api/v1/system/readiness":
            return httpx.Response(200, json={"overall_status": "PASS"})
        if request.url.path == "/api/v1/audit/logs":
            return httpx.Response(200, json=[{"id": 1, "action": "REGISTER"}])
        return httpx.Response(404, json={"detail": "Not found"})

    mcp = create_mcp_server(
        client_factory=lambda: VWSBackendClient(transport=httpx.MockTransport(handler))
    )

    prompts = await mcp.list_prompts()
    assert {p.name for p in prompts} == {"diagnose-vm-health", "summarize-vm-inventory"}

    # Unauthenticated HTTP resource read fails closed
    mode_reset = current_transport_mode.set("streamable-http")
    tok_reset = current_bearer_token.set(None)
    try:
        with pytest.raises(Exception) as unauth_exc:
            await mcp.read_resource("vws://vms")
        assert isinstance(unauth_exc.value.__cause__ or unauth_exc.value, MCPAuthenticationError) or "Authentication required" in str(unauth_exc.value)
    finally:
        current_transport_mode.reset(mode_reset)
        current_bearer_token.reset(tok_reset)

    # Non-admin denied on vws://system/readiness (403)
    mode_reset = current_transport_mode.set("streamable-http")
    tok_reset = current_bearer_token.set("viewer-jwt")
    try:
        with pytest.raises(Exception) as forb_exc:
            await mcp.read_resource("vws://system/readiness")
        assert "403" in str(forb_exc.value)
    finally:
        current_transport_mode.reset(mode_reset)
        current_bearer_token.reset(tok_reset)

    # Admin reads all 5 resources successfully
    mode_reset = current_transport_mode.set("streamable-http")
    tok_reset = current_bearer_token.set("admin-jwt")
    try:
        res_vms = await mcp.read_resource("vws://vms")
        assert json.loads(res_vms[0].content)[0]["name"] == "vm-1"

        res_vm = await mcp.read_resource("vws://vms/1")
        assert json.loads(res_vm[0].content)["id"] == 1

        res_imgs = await mcp.read_resource("vws://images")
        assert json.loads(res_imgs[0].content)["total"] == 1

        res_ready = await mcp.read_resource("vws://system/readiness")
        assert json.loads(res_ready[0].content)["overall_status"] == "PASS"

        res_audit = await mcp.read_resource("vws://audit/recent")
        assert json.loads(res_audit[0].content)[0]["action"] == "REGISTER"
    finally:
        current_transport_mode.reset(mode_reset)
        current_bearer_token.reset(tok_reset)
