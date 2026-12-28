"""Read-only audit log MCP tools."""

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


def register_audit_tools(mcp: FastMCP, get_client: Callable[[], VWSBackendClient]) -> None:
    """Register read-only audit log tools."""

    @mcp.tool(
        name="vws_list_audit_logs",
        description="List recent immutable VWS audit log entries (requires audit:read; limit 1..500). Read-only.",
        annotations=_READ_ONLY,
    )
    async def vws_list_audit_logs(ctx: Context, limit: int = 50) -> List[Dict[str, Any]]:
        token = resolve_bearer_token(ctx)
        return await get_client().list_audit_logs(token, limit=limit)
