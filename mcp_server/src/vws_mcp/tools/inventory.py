"""Read-only VM inventory, discovery, and installation status MCP tools."""

from typing import Any, Callable, Dict, List

from mcp.server.fastmcp import Context, FastMCP
from mcp.types import ToolAnnotations

from vws_mcp.auth import resolve_bearer_token
from vws_mcp.client import VWSBackendClient

_READ_ONLY = ToolAnnotations(
    readOnlyHint=True,
    destructiveHint=False,
    idempotentHint=True,
    openWorldHint=False,
)


def register_inventory_tools(mcp: FastMCP, get_client: Callable[[], VWSBackendClient]) -> None:
    """Register read-only VM inventory and discovery tools."""

    @mcp.tool(
        name="vws_list_vms",
        description="List all registered VMs in VWS (requires vm:read). Read-only.",
        annotations=_READ_ONLY,
    )
    async def vws_list_vms(ctx: Context, sync: bool = True) -> List[Dict[str, Any]]:
        token = resolve_bearer_token(ctx)
        return await get_client().list_vms(token, sync=sync)

    @mcp.tool(
        name="vws_get_vm",
        description="Get metadata, ownership, disk info, and inventory status for a VM (requires vm:read). Read-only.",
        annotations=_READ_ONLY,
    )
    async def vws_get_vm(ctx: Context, vm_id: int, sync: bool = True) -> Dict[str, Any]:
        token = resolve_bearer_token(ctx)
        return await get_client().get_vm(token, vm_id=vm_id, sync=sync)

    @mcp.tool(
        name="vws_get_vm_status",
        description="Re-query the hypervisor for fresh runtime status of a VM (requires vm:read). Read-only.",
        annotations=_READ_ONLY,
    )
    async def vws_get_vm_status(ctx: Context, vm_id: int) -> Dict[str, Any]:
        token = resolve_bearer_token(ctx)
        return await get_client().get_vm_status(token, vm_id=vm_id)

    @mcp.tool(
        name="vws_scan_discovery",
        description="Scan configured VM storage directories for .vmx files without registering them (requires vm:read). Read-only.",
        annotations=_READ_ONLY,
    )
    async def vws_scan_discovery(ctx: Context, max_depth: int = 5) -> Dict[str, Any]:
        token = resolve_bearer_token(ctx)
        return await get_client().scan_discovery(token, max_depth=max_depth)

    @mcp.tool(
        name="vws_get_installation_status",
        description="Get safe Ubuntu Autoinstall/Cloud-Init progress for a VM (requires vm:read). Never exposes secrets. Read-only.",
        annotations=_READ_ONLY,
    )
    async def vws_get_installation_status(ctx: Context, vm_id: int) -> Dict[str, Any]:
        token = resolve_bearer_token(ctx)
        return await get_client().get_installation_status(token, vm_id=vm_id)
