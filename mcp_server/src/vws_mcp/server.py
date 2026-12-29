"""VWS Read-Only MCP Server entrypoint supporting stdio and Streamable HTTP."""

from __future__ import annotations

import argparse
import logging
from typing import Any, Callable, List, Optional
from urllib.parse import urlsplit

import uvicorn
from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from starlette.types import ASGIApp

from vws_mcp.auth import BearerAuthMiddleware, current_transport_mode
from vws_mcp.client import VWSBackendClient
from vws_mcp.config import settings
from vws_mcp.prompts.diagnostics import register_diagnostic_prompts
from vws_mcp.resources.image_resources import register_image_resources
from vws_mcp.resources.vm_resources import register_vm_resources
from vws_mcp.tools.audit import register_audit_tools
from vws_mcp.tools.guest import register_guest_tools
from vws_mcp.tools.images import register_image_tools
from vws_mcp.tools.inventory import register_inventory_tools
from vws_mcp.tools.lifecycle import register_lifecycle_tools
from vws_mcp.tools.system import register_system_tools


def create_mcp_server(
    client_factory: Optional[Callable[[], VWSBackendClient]] = None,
    host: Optional[str] = None,
    port: Optional[int] = None,
) -> FastMCP:
    """Build and configure the read-only VWS FastMCP server."""
    factory = client_factory or (lambda: VWSBackendClient())
    allowed_hosts: List[str] = list(settings.VWS_MCP_ALLOWED_HOSTS)
    if settings.VWS_OAUTH_RESOURCE_METADATA_URL:
        parsed_meta = urlsplit(settings.VWS_OAUTH_RESOURCE_METADATA_URL.strip())
        if parsed_meta.hostname:
            for candidate in (parsed_meta.hostname, f"{parsed_meta.hostname}:*"):
                if candidate not in allowed_hosts:
                    allowed_hosts.append(candidate)

    mcp = FastMCP(
        name="vws-mcp",
        instructions=(
            "Read-only MCP server for VWS (VMware Workstation Virtualization System). "
            "All operations forward the caller's Bearer token to the VWS FastAPI backend "
            "and enforce existing RBAC and ownership protections."
        ),
        host=host or settings.VWS_MCP_HOST,
        port=port or settings.VWS_MCP_PORT,
        streamable_http_path="/mcp",
        stateless_http=True,
        json_response=True,
        log_level=settings.VWS_MCP_LOG_LEVEL,
        transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=allowed_hosts,
        ),
    )

    register_inventory_tools(mcp, factory)
    register_lifecycle_tools(mcp, factory)
    register_guest_tools(mcp, factory)
    register_image_tools(mcp, factory)
    register_audit_tools(mcp, factory)
    register_system_tools(mcp, factory)
    register_vm_resources(mcp, factory)
    register_image_resources(mcp, factory)
    register_diagnostic_prompts(mcp)

    return mcp


def create_http_app(
    client_factory: Optional[Callable[[], VWSBackendClient]] = None,
    host: Optional[str] = None,
    port: Optional[int] = None,
    token_validator: Optional[Callable[[str], Any]] = None,
    resource_metadata_url: Optional[str] = None,
) -> ASGIApp:
    """
    Create the Streamable HTTP ASGI application protected by per-request
    BearerAuthMiddleware (rejecting unauthenticated, expired, or revoked requests with HTTP 401).
    """
    factory = client_factory or (lambda: VWSBackendClient())
    mcp = create_mcp_server(client_factory=factory, host=host, port=port)
    starlette_app = mcp.streamable_http_app()

    validator = token_validator
    if validator is None and settings.VWS_MCP_VERIFY_SESSION:
        async def _verify_via_backend(tok: str) -> None:
            await factory().verify_session(tok)
        validator = _verify_via_backend

    return BearerAuthMiddleware(
        starlette_app,
        token_validator=validator,
        resource_metadata_url=resource_metadata_url,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="VWS Read-Only MCP Server")
    parser.add_argument(
        "--transport",
        choices=["stdio", "streamable-http"],
        default=settings.VWS_MCP_TRANSPORT,
        help="MCP transport mode (default from VWS_MCP_TRANSPORT)",
    )
    parser.add_argument("--host", default=settings.VWS_MCP_HOST, help="Bind host for HTTP transport (default 127.0.0.1)")
    parser.add_argument("--port", type=int, default=settings.VWS_MCP_PORT, help="Bind port for HTTP transport (default 8001)")
    args = parser.parse_args()

    logging.basicConfig(
        level=getattr(logging, settings.VWS_MCP_LOG_LEVEL, logging.INFO),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    if args.transport == "stdio":
        current_transport_mode.set("stdio")
        mcp = create_mcp_server(host=args.host, port=args.port)
        mcp.run(transport="stdio")
    else:
        current_transport_mode.set("streamable-http")
        app = create_http_app(host=args.host, port=args.port)
        uvicorn.run(app, host=args.host, port=args.port, log_level=settings.VWS_MCP_LOG_LEVEL.lower())


if __name__ == "__main__":
    main()
