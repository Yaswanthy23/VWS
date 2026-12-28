"""Tests for Phase 1 MCP lifecycle, hardware, and registration tools."""

from __future__ import annotations

import json

import httpx
import pytest
from mcp.server.fastmcp.exceptions import ToolError

from vws_mcp.auth import current_bearer_token, current_transport_mode
from vws_mcp.server import create_mcp_server
from vws_mcp.client import VWSBackendClient


@pytest.mark.asyncio
async def test_lifecycle_tools_annotations_and_no_destructive_delete_tools():
    mcp = create_mcp_server(
        client_factory=lambda: VWSBackendClient(
            transport=httpx.MockTransport(lambda req: httpx.Response(200, json={}))
        )
    )
    tools = {t.name: t for t in await mcp.list_tools()}

    # Ensure deletion and ownership reclassification are NOT exposed
    assert "vws_unregister_vm" not in tools
    assert "vws_delete_vm" not in tools
    assert "vws_reclassify_ownership" not in tools

    for name in ("vws_stop_vm", "vws_restart_vm", "vws_reset_vm", "vws_suspend_vm", "vws_update_vm_hardware"):
        assert tools[name].annotations is not None
        assert tools[name].annotations.readOnlyHint is False
        assert tools[name].annotations.destructiveHint is True

    for name in ("vws_start_vm", "vws_register_vm"):
        assert tools[name].annotations is not None
        assert tools[name].annotations.readOnlyHint is False
        assert tools[name].annotations.destructiveHint is False


@pytest.mark.asyncio
async def test_lifecycle_tools_forward_requests_and_bearer_token():
    recorded = []

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers.get("authorization") == "Bearer ai-op-jwt"
        assert request.headers.get("x-vws-channel") == "mcp"
        body = json.loads(request.content.decode("utf-8")) if request.content else {}
        recorded.append((request.method, request.url.path, body))
        return httpx.Response(200, json={"id": 5, "status": "ok"})

    mcp = create_mcp_server(
        client_factory=lambda: VWSBackendClient(transport=httpx.MockTransport(handler))
    )
    mode_reset = current_transport_mode.set("streamable-http")
    tok_reset = current_bearer_token.set("ai-op-jwt")
    try:
        await mcp.call_tool("vws_start_vm", {"vm_id": 5, "gui": True})
        await mcp.call_tool("vws_stop_vm", {"vm_id": 5, "mode": "soft"})
        await mcp.call_tool("vws_stop_vm", {"vm_id": 5, "mode": "hard", "confirm": True})
        await mcp.call_tool("vws_restart_vm", {"vm_id": 5, "confirm": True})
        await mcp.call_tool("vws_reset_vm", {"vm_id": 5, "confirm": True})
        await mcp.call_tool("vws_suspend_vm", {"vm_id": 5, "mode": "soft"})
        await mcp.call_tool("vws_update_vm_hardware", {"vm_id": 5, "cpus": 4, "memory_mb": 4096, "confirm": True})
        await mcp.call_tool("vws_register_vm", {"vmx_path": "C:/vms/app.vmx", "name": "app-vm"})
    finally:
        current_transport_mode.reset(mode_reset)
        current_bearer_token.reset(tok_reset)

    assert recorded == [
        ("POST", "/api/v1/vms/5/start", {"gui": True}),
        ("POST", "/api/v1/vms/5/stop", {"mode": "soft", "confirm": False}),
        ("POST", "/api/v1/vms/5/stop", {"mode": "hard", "confirm": True}),
        ("POST", "/api/v1/vms/5/restart", {}),
        ("POST", "/api/v1/vms/5/reset", {"confirm": True}),
        ("POST", "/api/v1/vms/5/suspend", {"mode": "soft"}),
        ("PATCH", "/api/v1/vms/5/hardware", {"cpus": 4, "memory_mb": 4096}),
        ("POST", "/api/v1/vms/register", {"vmx_path": "C:/vms/app.vmx", "name": "app-vm"}),
    ]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "tool_name,args",
    [
        ("vws_stop_vm", {"vm_id": 1, "mode": "hard", "confirm": False}),
        ("vws_restart_vm", {"vm_id": 1, "confirm": False}),
        ("vws_reset_vm", {"vm_id": 1, "confirm": False}),
        ("vws_suspend_vm", {"vm_id": 1, "mode": "hard", "confirm": False}),
        ("vws_update_vm_hardware", {"vm_id": 1, "cpus": 2, "confirm": False}),
    ],
)
async def test_disruptive_actions_require_confirmation(tool_name, args):
    called = False

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal called
        called = True
        return httpx.Response(200, json={})

    mcp = create_mcp_server(
        client_factory=lambda: VWSBackendClient(transport=httpx.MockTransport(handler))
    )
    mode_reset = current_transport_mode.set("streamable-http")
    tok_reset = current_bearer_token.set("ai-op-jwt")
    try:
        with pytest.raises(ToolError, match="ConfirmationRequired"):
            await mcp.call_tool(tool_name, args)
        assert not called
    finally:
        current_transport_mode.reset(mode_reset)
        current_bearer_token.reset(tok_reset)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "tool_name,args",
    [
        ("vws_start_vm", {"vm_id": 0}),
        ("vws_update_vm_hardware", {"vm_id": 1, "confirm": True}),
        ("vws_update_vm_hardware", {"vm_id": 1, "cpus": 0, "confirm": True}),
        ("vws_update_vm_hardware", {"vm_id": 1, "memory_mb": 130, "confirm": True}),
        ("vws_update_vm_hardware", {"vm_id": 1, "disk_gb": 0, "confirm": True}),
        ("vws_register_vm", {"vmx_path": "   "}),
    ],
)
async def test_invalid_inputs_rejected_before_backend_call(tool_name, args):
    called = False

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal called
        called = True
        return httpx.Response(200, json={})

    mcp = create_mcp_server(
        client_factory=lambda: VWSBackendClient(transport=httpx.MockTransport(handler))
    )
    mode_reset = current_transport_mode.set("streamable-http")
    tok_reset = current_bearer_token.set("ai-op-jwt")
    try:
        with pytest.raises(ToolError, match="ValidationError"):
            await mcp.call_tool(tool_name, args)
        assert not called
    finally:
        current_transport_mode.reset(mode_reset)
        current_bearer_token.reset(tok_reset)


@pytest.mark.asyncio
async def test_backend_error_redacts_jwt_and_propagates_status():
    secret_jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.signature123"

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            403,
            json={"detail": f"Forbidden for Bearer {secret_jwt}"},
        )

    mcp = create_mcp_server(
        client_factory=lambda: VWSBackendClient(transport=httpx.MockTransport(handler))
    )
    mode_reset = current_transport_mode.set("streamable-http")
    tok_reset = current_bearer_token.set(secret_jwt)
    try:
        with pytest.raises(ToolError) as exc_info:
            await mcp.call_tool("vws_start_vm", {"vm_id": 1})
        msg = str(exc_info.value)
        assert "403 Forbidden" in msg
        assert secret_jwt not in msg
        assert "[REDACTED]" in msg
    finally:
        current_transport_mode.reset(mode_reset)
        current_bearer_token.reset(tok_reset)
