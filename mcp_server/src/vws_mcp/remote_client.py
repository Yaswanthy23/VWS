"""Authenticated Streamable HTTP client forwarding MCP calls to the remote VWS MCP server."""

from __future__ import annotations

from datetime import timedelta
import logging
from typing import Any, Dict, List, Optional

import httpx
from mcp.client.session import ClientSession
from mcp.client.streamable_http import create_mcp_http_client, streamablehttp_client
from mcp.shared._httpx_utils import McpHttpClientFactory
from mcp.types import (
    CallToolResult,
    GetPromptResult,
    Prompt,
    ReadResourceResult,
    Resource,
    Tool,
)

from vws_mcp.auth import redact_secrets
from vws_mcp.auth_manager import BridgeAuthError, validate_http_url
from vws_mcp.token_store import InMemoryTokenStore

logger = logging.getLogger("vws_mcp.bridge.remote")


def _is_unauthorized_error(exc: BaseException) -> bool:
    if isinstance(exc, httpx.HTTPStatusError) and exc.response is not None:
        if exc.response.status_code == 401:
            return True
    if isinstance(exc, BaseExceptionGroup):
        return any(_is_unauthorized_error(sub) for sub in exc.exceptions)
    msg = str(exc)
    return "401" in msg and ("Unauthorized" in msg or "unauthorized" in msg or "Bearer" in msg)


def _format_exception_detail(exc: BaseException) -> str:
    if isinstance(exc, BaseExceptionGroup):
        parts = [_format_exception_detail(sub) for sub in exc.exceptions]
        return "; ".join(p for p in parts if p)
    if isinstance(exc, httpx.HTTPStatusError) and exc.response is not None:
        return f"HTTP {exc.response.status_code}: {redact_secrets(exc.response.text[:300])}"
    return redact_secrets(str(exc)) or type(exc).__name__


class RemoteMCPClient:
    """Forwards MCP discovery and execution over HTTPS Streamable HTTP with dynamic Bearer auth."""

    def __init__(
        self,
        mcp_url: str,
        token_store: InMemoryTokenStore,
        timeout_seconds: float = 60.0,
        httpx_client_factory: Optional[McpHttpClientFactory] = None,
    ) -> None:
        self.mcp_url = validate_http_url(mcp_url, "VWS_MCP_URL")
        self.token_store = token_store
        self.timeout = timedelta(seconds=timeout_seconds)
        self._httpx_client_factory = httpx_client_factory or create_mcp_http_client

    async def _require_token(self) -> str:
        token = await self.token_store.get_token()
        if not token:
            raise BridgeAuthError(
                "Not authenticated with VWS. Call vws_login_browser first to sign in."
            )
        return token

    async def _with_session(self, fn):
        token = await self._require_token()
        headers = {"Authorization": f"Bearer {token}"}
        try:
            async with streamablehttp_client(
                url=self.mcp_url,
                headers=headers,
                timeout=self.timeout,
                httpx_client_factory=self._httpx_client_factory,
            ) as (read_stream, write_stream, _):
                async with ClientSession(read_stream, write_stream) as session:
                    await session.initialize()
                    return await fn(session)
        except BridgeAuthError:
            raise
        except Exception as exc:
            if _is_unauthorized_error(exc):
                await self.token_store.clear()
                raise BridgeAuthError(
                    "Remote VWS MCP session expired or returned 401 Unauthorized. "
                    "Call vws_login_browser to re-authenticate."
                ) from exc
            raise BridgeAuthError(
                f"Remote VWS MCP request failed: {_format_exception_detail(exc)}"
            ) from exc

    async def list_tools(self) -> List[Tool]:
        async def _op(session: ClientSession) -> List[Tool]:
            res = await session.list_tools()
            return list(res.tools)

        return await self._with_session(_op)

    async def call_tool(self, name: str, arguments: Optional[Dict[str, Any]] = None) -> CallToolResult:
        async def _op(session: ClientSession) -> CallToolResult:
            return await session.call_tool(name=name, arguments=arguments or {})

        return await self._with_session(_op)

    async def list_resources(self) -> List[Resource]:
        async def _op(session: ClientSession) -> List[Resource]:
            res = await session.list_resources()
            return list(res.resources)

        return await self._with_session(_op)

    async def read_resource(self, uri: str) -> ReadResourceResult:
        async def _op(session: ClientSession) -> ReadResourceResult:
            return await session.read_resource(uri=uri)

        return await self._with_session(_op)

    async def list_prompts(self) -> List[Prompt]:
        async def _op(session: ClientSession) -> List[Prompt]:
            res = await session.list_prompts()
            return list(res.prompts)

        return await self._with_session(_op)

    async def get_prompt(self, name: str, arguments: Optional[Dict[str, str]] = None) -> GetPromptResult:
        async def _op(session: ClientSession) -> GetPromptResult:
            return await session.get_prompt(name=name, arguments=arguments or {})

        return await self._with_session(_op)
