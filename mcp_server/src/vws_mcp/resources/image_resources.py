"""Read-only Golden Machine Image MCP resources."""

from __future__ import annotations

import json
from typing import Callable

from mcp.server.fastmcp import FastMCP

from vws_mcp.auth import resolve_bearer_token
from vws_mcp.client import VWSBackendClient


def register_image_resources(mcp: FastMCP, get_client: Callable[[], VWSBackendClient]) -> None:
    """Register read-only Golden Image resources."""

    @mcp.resource("vws://images", mime_type="application/json")
    async def resource_images() -> str:
        token = resolve_bearer_token()
        data = await get_client().list_images(token)
        return json.dumps(data, indent=2)
