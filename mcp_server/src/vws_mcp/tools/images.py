"""Read-only Golden Machine Image MCP tools."""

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


def register_image_tools(mcp: FastMCP, get_client: Callable[[], VWSBackendClient]) -> None:
    """Register read-only Golden Image tools."""

    @mcp.tool(
        name="vws_list_images",
        description="List Golden Machine Images registered in VWS (requires image:read). Read-only.",
        annotations=_READ_ONLY,
    )
    async def vws_list_images(ctx: Context) -> Dict[str, Any]:
        token = resolve_bearer_token(ctx)
        return await get_client().list_images(token)

    @mcp.tool(
        name="vws_get_image",
        description="Get details for a single Golden Machine Image (requires image:read). Read-only.",
        annotations=_READ_ONLY,
    )
    async def vws_get_image(ctx: Context, image_id: int) -> Dict[str, Any]:
        token = resolve_bearer_token(ctx)
        return await get_client().get_image(token, image_id=image_id)
