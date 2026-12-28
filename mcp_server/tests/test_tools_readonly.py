"""Tests verifying strictly read-only MCP tool catalogue and static safety boundaries."""

from __future__ import annotations

import pathlib

import httpx
import pytest

from vws_mcp.auth import current_bearer_token, current_transport_mode
from vws_mcp.client import VWSBackendClient
from vws_mcp.server import create_mcp_server


@pytest.mark.asyncio
async def test_expected_tools_and_read_only_annotations():
    mcp = create_mcp_server(
        client_factory=lambda: VWSBackendClient(
            transport=httpx.MockTransport(lambda req: httpx.Response(200, json={}))
        )
    )
    tools = await mcp.list_tools()
    tools_by_name = {t.name: t for t in tools}

    read_only_expected = {
        "vws_list_vms",
        "vws_get_vm",
        "vws_get_vm_status",
        "vws_scan_discovery",
        "vws_get_installation_status",
        "vws_list_images",
        "vws_get_image",
        "vws_list_audit_logs",
        "vws_get_host_inventory",
        "vws_get_readiness",
    }
    phase1_expected = {
        "vws_start_vm",
        "vws_stop_vm",
        "vws_restart_vm",
        "vws_reset_vm",
        "vws_suspend_vm",
        "vws_update_vm_hardware",
        "vws_register_vm",
    }
    phase3_expected = {
        "vws_exec_guest_command",
    }
    assert set(tools_by_name.keys()) == (read_only_expected | phase1_expected | phase3_expected)

    for name in read_only_expected:
        t = tools_by_name[name]
        assert t.annotations is not None
        assert t.annotations.readOnlyHint is True
        assert t.annotations.destructiveHint is False


@pytest.mark.asyncio
async def test_tools_execute_read_only_backend_calls_with_forwarded_token():
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.method == "GET"
        assert request.headers.get("authorization") == "Bearer test-op-token"
        if request.url.path == "/api/v1/images/1":
            return httpx.Response(200, json={"id": 1, "name": "ubuntu-24.04-minimal"})
        if request.url.path == "/api/v1/audit/logs":
            return httpx.Response(200, json=[{"id": 10, "action": "START"}])
        return httpx.Response(200, json={"ok": True})

    mcp = create_mcp_server(
        client_factory=lambda: VWSBackendClient(transport=httpx.MockTransport(handler))
    )
    mode_reset = current_transport_mode.set("streamable-http")
    tok_reset = current_bearer_token.set("test-op-token")
    try:
        _, img_meta = await mcp.call_tool("vws_get_image", {"image_id": 1})
        assert img_meta["result"]["name"] == "ubuntu-24.04-minimal"

        _, audit_meta = await mcp.call_tool("vws_list_audit_logs", {"limit": 10})
        assert audit_meta["result"][0]["action"] == "START"
    finally:
        current_transport_mode.reset(mode_reset)
        current_bearer_token.reset(tok_reset)


def test_no_direct_sqlite_or_vmware_execution_in_mcp_package():
    src_root = pathlib.Path(__file__).resolve().parent.parent / "src" / "vws_mcp"
    forbidden_tokens = ("sqlite3", "sqlalchemy", "vmrun", "vdiskmanager", "subprocess", "os.system")
    for py_file in src_root.rglob("*.py"):
        content = py_file.read_text(encoding="utf-8")
        for token in forbidden_tokens:
            assert token not in content, f"Forbidden token '{token}' found in {py_file}"
