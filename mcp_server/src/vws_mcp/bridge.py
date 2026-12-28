"""Local stdio MCP authentication bridge for connecting Antigravity to remote VWS MCP."""

from __future__ import annotations

import asyncio
import json
import logging
import os
from typing import Any, Dict, List, Optional

from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server
from mcp.types import (
    GetPromptResult,
    Prompt,
    Resource,
    TextContent,
    Tool,
    ToolAnnotations,
)

from vws_mcp.auth import redact_secrets
from vws_mcp.auth_manager import BridgeAuthError, BridgeAuthManager, validate_http_url
from vws_mcp.remote_client import RemoteMCPClient
from vws_mcp.token_store import InMemoryTokenStore

logger = logging.getLogger("vws_mcp.bridge")

_LOCAL_AUTH_TOOLS: List[Tool] = [
    Tool(
        name="vws_login_browser",
        description=(
            "Open the VWS Web Console in your browser to sign in and authorize this MCP bridge "
            "using OAuth 2.1 Authorization Code + PKCE (S256). Never accepts passwords in chat."
        ),
        inputSchema={"type": "object", "properties": {}, "additionalProperties": False},
        annotations=ToolAnnotations(
            readOnlyHint=False,
            destructiveHint=False,
            idempotentHint=False,
            openWorldHint=True,
        ),
    ),
    Tool(
        name="vws_auth_status",
        description="Check whether this local VWS MCP bridge currently holds an active in-memory session.",
        inputSchema={"type": "object", "properties": {}, "additionalProperties": False},
        annotations=ToolAnnotations(
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=False,
        ),
    ),
    Tool(
        name="vws_logout",
        description="Revoke the active VWS session on the remote server and clear the in-memory token.",
        inputSchema={"type": "object", "properties": {}, "additionalProperties": False},
        annotations=ToolAnnotations(
            readOnlyHint=False,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=False,
        ),
    ),
]

_LOCAL_TOOL_NAMES = {t.name for t in _LOCAL_AUTH_TOOLS}


def _json_tool_result(payload: Dict[str, Any]):
    return ([TextContent(type="text", text=json.dumps(payload, indent=2))], payload)


def create_bridge_server(
    auth_manager: BridgeAuthManager,
    remote_client: RemoteMCPClient,
) -> Server:
    """Create the local stdio MCP server combining auth tools and dynamic remote forwarding."""
    server = Server(
        name="vws-mcp-bridge",
        instructions=(
            "Local stdio authentication bridge to the remote VWS Streamable HTTP MCP server. "
            "Run vws_login_browser to authenticate via your browser before calling remote VWS tools."
        ),
    )

    @server.list_tools()
    async def handle_list_tools() -> List[Tool]:
        tools = list(_LOCAL_AUTH_TOOLS)
        if await auth_manager.token_store.get_token():
            try:
                remote_tools = await remote_client.list_tools()
                for rt in remote_tools:
                    if rt.name not in _LOCAL_TOOL_NAMES:
                        tools.append(rt)
            except BridgeAuthError:
                pass
        return tools

    @server.call_tool()
    async def handle_call_tool(name: str, arguments: Optional[Dict[str, Any]]):
        if name == "vws_login_browser":
            res = await auth_manager.login_browser()
            return _json_tool_result(res)
        if name == "vws_auth_status":
            res = await auth_manager.status()
            return _json_tool_result(res)
        if name == "vws_logout":
            res = await auth_manager.logout()
            return _json_tool_result(res)

        result = await remote_client.call_tool(name=name, arguments=arguments or {})
        if result.isError:
            err_texts = [
                redact_secrets(getattr(c, "text", ""))
                for c in (result.content or [])
                if getattr(c, "text", None)
            ]
            combined = " ".join(err_texts) or f"Remote tool '{name}' failed."
            if "401" in combined and ("Unauthorized" in combined or "unauthorized" in combined):
                await auth_manager.token_store.clear()
            raise BridgeAuthError(combined)
        if result.structuredContent is not None:
            return (list(result.content), dict(result.structuredContent))
        return list(result.content)

    @server.list_resources()
    async def handle_list_resources() -> List[Resource]:
        if not await auth_manager.token_store.get_token():
            return []
        try:
            return await remote_client.list_resources()
        except BridgeAuthError:
            return []

    @server.read_resource()
    async def handle_read_resource(uri: Any):
        res = await remote_client.read_resource(str(uri))
        if res.contents:
            first = res.contents[0]
            return getattr(first, "text", None) or getattr(first, "blob", b"")
        return ""

    @server.list_prompts()
    async def handle_list_prompts() -> List[Prompt]:
        if not await auth_manager.token_store.get_token():
            return []
        try:
            return await remote_client.list_prompts()
        except BridgeAuthError:
            return []

    @server.get_prompt()
    async def handle_get_prompt(name: str, arguments: Optional[Dict[str, str]]) -> GetPromptResult:
        return await remote_client.get_prompt(name=name, arguments=arguments)

    return server


def load_bridge_config(environ: Optional[Dict[str, str]] = None) -> tuple[str, str, str]:
    """Load and validate VWS_SERVER_URL, VWS_API_BASE_URL, and VWS_MCP_URL."""
    env = environ if environ is not None else os.environ
    server_url = validate_http_url(
        env.get("VWS_SERVER_URL", "http://127.0.0.1:8000"),
        "VWS_SERVER_URL",
    )
    raw_api_url = env.get("VWS_API_BASE_URL")
    api_base_url = validate_http_url(
        raw_api_url if raw_api_url is not None else server_url,
        "VWS_API_BASE_URL",
    )
    mcp_url = validate_http_url(
        env.get("VWS_MCP_URL", "http://127.0.0.1:8001/mcp"),
        "VWS_MCP_URL",
    )
    return server_url, api_base_url, mcp_url


async def _run_stdio_bridge() -> None:
    server_url, api_base_url, mcp_url = load_bridge_config()

    token_store = InMemoryTokenStore()
    auth_manager = BridgeAuthManager(
        server_url=server_url,
        api_base_url=api_base_url,
        token_store=token_store,
    )
    remote_client = RemoteMCPClient(mcp_url=mcp_url, token_store=token_store)
    server = create_bridge_server(auth_manager=auth_manager, remote_client=remote_client)

    async with stdio_server() as (read_stream, write_stream):
        await server.run(
            read_stream,
            write_stream,
            server.create_initialization_options(),
        )


def main() -> None:
    logging.basicConfig(
        level=getattr(logging, os.environ.get("VWS_MCP_LOG_LEVEL", "INFO"), logging.INFO),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    asyncio.run(_run_stdio_bridge())


if __name__ == "__main__":
    main()
