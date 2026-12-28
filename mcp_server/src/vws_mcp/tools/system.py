"""Read-only host inventory and deployment readiness MCP tools (Admin-only)."""

from typing import Any, Callable, Dict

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


def register_system_tools(mcp: FastMCP, get_client: Callable[[], VWSBackendClient]) -> None:
    """Register read-only host discovery and readiness tools (Admin-only via system:read)."""

    @mcp.tool(
        name="vws_get_host_inventory",
        description="Get read-only Windows host CPU, RAM, storage, VMware, and network adapter inventory (Admin-only, system:read).",
        annotations=_READ_ONLY,
    )
    async def vws_get_host_inventory(ctx: Context) -> Dict[str, Any]:
        token = resolve_bearer_token(ctx)
        return await get_client().get_host_inventory(token)

    @mcp.tool(
        name="vws_get_readiness",
        description="Get VWS deployment readiness checks (PASS/WARN/FAIL) without secrets (Admin-only, system:read).",
        annotations=_READ_ONLY,
    )
    async def vws_get_readiness(ctx: Context) -> Dict[str, Any]:
        token = resolve_bearer_token(ctx)
        return await get_client().get_readiness(token)
