"""Read-only VM, audit, and system readiness MCP resources."""

from __future__ import annotations

import json
from typing import Callable

from mcp.server.fastmcp import FastMCP

from vws_mcp.auth import resolve_bearer_token
from vws_mcp.client import VWSBackendClient, VWSClientError


def register_vm_resources(mcp: FastMCP, get_client: Callable[[], VWSBackendClient]) -> None:
    """Register read-only VM, audit, and readiness resources."""

    @mcp.resource("vws://vms", mime_type="application/json")
    async def resource_vms() -> str:
        token = resolve_bearer_token()
        data = await get_client().list_vms(token, sync=True)
        return json.dumps(data, indent=2)

    @mcp.resource("vws://vms/{vm_id}", mime_type="application/json")
    async def resource_vm_detail(vm_id: str) -> str:
        token = resolve_bearer_token()
        try:
            parsed_id = int(vm_id)
        except ValueError:
            raise VWSClientError(422, "ValidationError", "vm_id must be a positive integer.")
        data = await get_client().get_vm(token, vm_id=parsed_id, sync=True)
        return json.dumps(data, indent=2)

    @mcp.resource("vws://system/readiness", mime_type="application/json")
    async def resource_system_readiness() -> str:
        token = resolve_bearer_token()
        data = await get_client().get_readiness(token)
        return json.dumps(data, indent=2)

    @mcp.resource("vws://audit/recent", mime_type="application/json")
    async def resource_audit_recent() -> str:
        token = resolve_bearer_token()
        data = await get_client().list_audit_logs(token, limit=50)
        return json.dumps(data, indent=2)
