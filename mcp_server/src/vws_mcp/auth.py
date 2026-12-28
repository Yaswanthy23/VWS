"""Per-request Bearer authentication and secret redaction for VWS MCP."""

from __future__ import annotations

import re
from contextvars import ContextVar
from typing import Any, Optional

from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from vws_mcp.config import settings

current_bearer_token: ContextVar[Optional[str]] = ContextVar("vws_mcp_bearer_token", default=None)
current_transport_mode: ContextVar[str] = ContextVar("vws_mcp_transport_mode", default="stdio")

_BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]+=*")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b")


class MCPAuthenticationError(Exception):
    """Raised when a caller fails to provide a valid Bearer token."""


def redact_secrets(text: str) -> str:
    """Remove Bearer tokens and JWT-like strings from error or log messages."""
    if not text:
        return text
    cleaned = _BEARER_RE.sub("Bearer [REDACTED]", text)
    cleaned = _JWT_RE.sub("[REDACTED_JWT]", cleaned)
    return cleaned


def extract_bearer_token(authorization_header: Optional[str]) -> str:
    """Extract and validate a Bearer token from an Authorization header."""
    if not authorization_header:
        raise MCPAuthenticationError("Authentication required. Provide an 'Authorization: Bearer <token>' header.")
    parts = authorization_header.strip().split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        raise MCPAuthenticationError("Invalid Authorization header. Expected 'Bearer <token>'.")
    return parts[1].strip()


def resolve_bearer_token(ctx: Optional[Any] = None) -> str:
    """
    Resolve the caller's Bearer token for the active MCP request.

    - In HTTP mode: strictly requires a per-request Bearer token from the HTTP request
      context or ASGI ContextVar. Never falls back to VWS_MCP_TOKEN.
    - In stdio mode: uses an explicit ContextVar token if set, otherwise VWS_MCP_TOKEN.
    """
    if ctx is not None:
        try:
            req_ctx = getattr(ctx, "request_context", None)
            request = getattr(req_ctx, "request", None) if req_ctx is not None else None
            headers = getattr(request, "headers", None) if request is not None else None
            if headers is not None:
                auth_val = headers.get("authorization") or headers.get("Authorization")
                if auth_val:
                    return extract_bearer_token(auth_val)
        except Exception:
            pass

    ctx_token = current_bearer_token.get()
    if ctx_token:
        return ctx_token

    if current_transport_mode.get() == "stdio":
        env_token = (settings.VWS_MCP_TOKEN or "").strip()
        if env_token:
            return env_token

    raise MCPAuthenticationError(
        "Authentication required: no Bearer token available for this VWS MCP request."
    )


class BearerAuthMiddleware:
    """
    ASGI middleware enforcing per-request Bearer authentication on Streamable HTTP.
    Rejects unauthenticated, expired, or revoked requests with HTTP 401 and
    RFC 9728 OAuth protected-resource challenge metadata before MCP dispatch.
    """

    def __init__(
        self,
        app: ASGIApp,
        token_validator: Optional[Any] = None,
        resource_metadata_url: Optional[str] = None,
    ) -> None:
        self.app = app
        self._token_validator = token_validator
        self._resource_metadata_url = resource_metadata_url

    def _build_www_authenticate(self, headers: dict[str, str]) -> str:
        meta_url = (self._resource_metadata_url or settings.VWS_OAUTH_RESOURCE_METADATA_URL or "").strip()
        if not meta_url:
            host = headers.get("x-forwarded-host") or headers.get("host")
            proto = (headers.get("x-forwarded-proto") or "").split(",")[0].strip().lower()
            if host and host != "testserver":
                scheme = proto if proto in ("http", "https") else "https"
                meta_url = f"{scheme}://{host}/.well-known/oauth-protected-resource"
        if meta_url:
            return f'Bearer resource_metadata="{meta_url}", scope="vws:mcp"'
        return "Bearer"

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
        www_auth = self._build_www_authenticate(headers)
        try:
            token = extract_bearer_token(headers.get("authorization"))
        except MCPAuthenticationError as exc:
            resp = JSONResponse(
                status_code=401,
                content={"error": "unauthorized", "message": str(exc)},
                headers={"WWW-Authenticate": www_auth},
            )
            await resp(scope, receive, send)
            return

        if self._token_validator is not None:
            try:
                await self._token_validator(token)
            except Exception as exc:
                resp = JSONResponse(
                    status_code=401,
                    content={
                        "error": "unauthorized",
                        "message": redact_secrets(str(exc)) or "Token is invalid, expired, or revoked.",
                    },
                    headers={"WWW-Authenticate": www_auth},
                )
                await resp(scope, receive, send)
                return

        token_reset = current_bearer_token.set(token)
        mode_reset = current_transport_mode.set("streamable-http")
        try:
            await self.app(scope, receive, send)
        finally:
            current_bearer_token.reset(token_reset)
            current_transport_mode.reset(mode_reset)
