"""Tests for Phase 3 MCP guest command execution tool."""

from __future__ import annotations

import json

import httpx
import pytest
from mcp.server.fastmcp.exceptions import ToolError

from vws_mcp.auth import current_bearer_token, current_transport_mode
from vws_mcp.client import VWSBackendClient
from vws_mcp.server import create_mcp_server


@pytest.mark.asyncio
async def test_exec_guest_command_annotations_and_forwarding():
    recorded = []

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers.get("authorization") == "Bearer ai-op-jwt"
        assert request.headers.get("x-vws-channel") == "mcp"
        body = json.loads(request.content.decode("utf-8"))
        recorded.append((request.method, request.url.path, body))
        return httpx.Response(
            200,
            json={
                "vm_id": 2,
                "host": "192.168.10.50",
                "port": 22,
                "username": "yash",
                "exit_code": 0,
                "stdout": "Linux\n",
                "stderr": "",
                "stdout_truncated": False,
                "stderr_truncated": False,
                "timed_out": False,
                "duration_ms": 12.5,
            },
        )

    mcp = create_mcp_server(
        client_factory=lambda: VWSBackendClient(transport=httpx.MockTransport(handler))
    )
    tools = {t.name: t for t in await mcp.list_tools()}
    tool = tools["vws_exec_guest_command"]
    assert tool.annotations is not None
    assert tool.annotations.readOnlyHint is False
    assert tool.annotations.destructiveHint is True

    mode_reset = current_transport_mode.set("streamable-http")
    tok_reset = current_bearer_token.set("ai-op-jwt")
    try:
        _, meta = await mcp.call_tool(
            "vws_exec_guest_command",
            {
                "vm_id": 2,
                "command": "uname -a",
                "working_dir": "/home/yash",
                "timeout_seconds": 15,
            },
        )
        assert meta["result"]["exit_code"] == 0
        assert meta["result"]["stdout"] == "Linux\n"
    finally:
        current_transport_mode.reset(mode_reset)
        current_bearer_token.reset(tok_reset)

    assert recorded == [
        (
            "POST",
            "/api/v1/vms/2/ssh/exec",
            {
                "command": "uname -a",
                "timeout_seconds": 15,
                "max_output_bytes": 65536,
                "sudo": False,
                "confirm": False,
                "working_dir": "/home/yash",
            },
        )
    ]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "args,expected_err",
    [
        ({"vm_id": 2, "command": "apt update", "sudo": True, "confirm": False}, "ConfirmationRequired"),
        ({"vm_id": 2, "command": "rm -rf /tmp/foo", "confirm": False}, "ConfirmationRequired"),
        ({"vm_id": 0, "command": "whoami"}, "ValidationError"),
        ({"vm_id": 2, "command": "   "}, "ValidationError"),
        ({"vm_id": 2, "command": "pwd", "working_dir": "relative/path"}, "ValidationError"),
        ({"vm_id": 2, "command": "whoami", "timeout_seconds": 0}, "ValidationError"),
    ],
)
async def test_exec_guest_command_gates_and_validation(args, expected_err):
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
        with pytest.raises(ToolError, match=expected_err):
            await mcp.call_tool("vws_exec_guest_command", args)
        assert not called
    finally:
        current_transport_mode.reset(mode_reset)
        current_bearer_token.reset(tok_reset)


@pytest.mark.asyncio
async def test_exec_guest_command_error_redacts_secrets():
    secret_jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIyIn0.secret"

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(403, json={"detail": f"Denied for Bearer {secret_jwt}"})

    mcp = create_mcp_server(
        client_factory=lambda: VWSBackendClient(transport=httpx.MockTransport(handler))
    )
    mode_reset = current_transport_mode.set("streamable-http")
    tok_reset = current_bearer_token.set(secret_jwt)
    try:
        with pytest.raises(ToolError) as exc_info:
            await mcp.call_tool("vws_exec_guest_command", {"vm_id": 2, "command": "whoami"})
        msg = str(exc_info.value)
        assert "403 Forbidden" in msg
        assert secret_jwt not in msg
        assert "[REDACTED]" in msg
    finally:
        current_transport_mode.reset(mode_reset)
        current_bearer_token.reset(tok_reset)
