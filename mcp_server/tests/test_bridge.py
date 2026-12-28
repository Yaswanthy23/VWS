"""Tests for Phase C local stdio VWS MCP authentication bridge."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
from typing import Any, Dict, List
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from mcp.types import TextContent

from vws_mcp.auth_manager import BridgeAuthError, BridgeAuthManager, generate_pkce_pair
from vws_mcp.bridge import create_bridge_server
from vws_mcp.callback_server import CallbackServerError, LoopbackCallbackServer
from vws_mcp.client import VWSBackendClient
from vws_mcp.remote_client import RemoteMCPClient
from vws_mcp.server import create_http_app
from vws_mcp.token_store import InMemoryTokenStore


def test_pkce_generation_s256():
    verifier, challenge = generate_pkce_pair()
    assert 43 <= len(verifier) <= 128
    expected = base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode("ascii")).digest()
    ).rstrip(b"=").decode("ascii")
    assert challenge == expected


@pytest.mark.asyncio
async def test_callback_server_success_wrong_path_and_cleanup():
    srv = LoopbackCallbackServer(expected_state="state-abc-1234")
    redirect_uri = await srv.start()
    assert redirect_uri.startswith("http://127.0.0.1:")
    assert redirect_uri.endswith("/callback")
    port = urlsplit(redirect_uri).port

    async def send_requests():
        await asyncio.sleep(0.05)
        async with httpx.AsyncClient() as client:
            r404 = await client.get(f"http://127.0.0.1:{port}/wrong-path?code=x&state=state-abc-1234")
            assert r404.status_code == 404
            r200 = await client.get(f"{redirect_uri}?code=auth-code-99&state=state-abc-1234")
            assert r200.status_code == 200

    task = asyncio.create_task(send_requests())
    res = await srv.wait_for_callback(timeout_seconds=5.0)
    await task
    assert res.code == "auth-code-99"
    assert res.state == "state-abc-1234"
    # Listener must be closed after completion
    assert srv._server is None


@pytest.mark.asyncio
async def test_callback_server_state_mismatch_access_denied_and_timeout():
    # 1. State mismatch
    srv1 = LoopbackCallbackServer(expected_state="expected-state-1")
    uri1 = await srv1.start()

    async def send_bad_state():
        await asyncio.sleep(0.05)
        async with httpx.AsyncClient() as client:
            r = await client.get(f"{uri1}?code=abc&state=tampered-state")
            assert r.status_code == 400

    t1 = asyncio.create_task(send_bad_state())
    with pytest.raises(CallbackServerError, match="state mismatch"):
        await srv1.wait_for_callback(timeout_seconds=5.0)
    await t1
    assert srv1._server is None

    # 2. User cancellation (access_denied)
    srv2 = LoopbackCallbackServer(expected_state="expected-state-2")
    uri2 = await srv2.start()

    async def send_denied():
        await asyncio.sleep(0.05)
        async with httpx.AsyncClient() as client:
            r = await client.get(f"{uri2}?error=access_denied&state=expected-state-2")
            assert r.status_code == 400

    t2 = asyncio.create_task(send_denied())
    with pytest.raises(CallbackServerError, match="access_denied"):
        await srv2.wait_for_callback(timeout_seconds=5.0)
    await t2
    assert srv2._server is None

    # 3. Timeout cleanup
    srv3 = LoopbackCallbackServer(expected_state="expected-state-3")
    await srv3.start()
    with pytest.raises(CallbackServerError, match="Timed out"):
        await srv3.wait_for_callback(timeout_seconds=0.05)
    assert srv3._server is None


@pytest.mark.asyncio
async def test_auth_manager_full_pkce_login_logout_and_concurrent_lock():
    opened_urls: List[str] = []
    exchange_bodies: List[Dict[str, Any]] = []
    logout_headers: List[str] = []

    def token_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/auth/mcp/token":
            body = json.loads(request.content.decode("utf-8"))
            exchange_bodies.append(body)
            return httpx.Response(
                200,
                json={
                    "access_token": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIyIn0.bridgejwt",
                    "token_type": "bearer",
                    "expires_in": 43200,
                    "user": {
                        "id": 2,
                        "username": "vws-ai-operator",
                        "role": "ai_operator",
                        "permissions": ["vm:read", "vm:control", "vm:exec"],
                    },
                },
            )
        if request.url.path == "/api/v1/auth/logout":
            logout_headers.append(request.headers.get("authorization", ""))
            return httpx.Response(200, json={"message": "Logged out successfully"})
        return httpx.Response(404)

    def browser_open(url: str) -> bool:
        opened_urls.append(url)
        qs = parse_qs(urlsplit(url).query)
        redirect_uri = qs["redirect_uri"][0]
        state = qs["state"][0]

        async def deliver_cb():
            await asyncio.sleep(0.05)
            async with httpx.AsyncClient() as client:
                await client.get(f"{redirect_uri}?code=issued-code-123&state={state}")

        asyncio.create_task(deliver_cb())
        return True

    store = InMemoryTokenStore()
    mgr = BridgeAuthManager(
        server_url="https://vws.example.com",
        token_store=store,
        browser_opener=browser_open,
        http_transport=httpx.MockTransport(token_handler),
        callback_timeout_seconds=5.0,
    )

    assert (await mgr.status())["authenticated"] is False

    login_res = await mgr.login_browser()
    assert login_res["authenticated"] is True
    assert login_res["username"] == "vws-ai-operator"
    assert login_res["role"] == "ai_operator"
    assert "access_token" not in login_res
    assert await store.get_token() == "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIyIn0.bridgejwt"

    # Verify PKCE challenge matches exchanged verifier
    qs = parse_qs(urlsplit(opened_urls[0]).query)
    assert qs["code_challenge_method"] == ["S256"]
    exchanged_verifier = exchange_bodies[0]["code_verifier"]
    computed = base64.urlsafe_b64encode(
        hashlib.sha256(exchanged_verifier.encode("ascii")).digest()
    ).rstrip(b"=").decode("ascii")
    assert computed == qs["code_challenge"][0]

    # Logout revokes on backend and clears in-memory store
    out = await mgr.logout()
    assert out["logged_out"] is True
    assert out["session_revoked"] is True
    assert logout_headers == ["Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIyIn0.bridgejwt"]
    assert await store.get_token() is None
    assert (await mgr.status())["authenticated"] is False


@pytest.mark.asyncio
async def test_auth_manager_token_exchange_failure_and_concurrent_login():
    # 1. Token exchange failure leaves store empty and redacts any JWT in error
    secret_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.leak"

    def fail_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"detail": f"Invalid grant for Bearer {secret_jwt}"})

    def fast_cb(url: str) -> bool:
        qs = parse_qs(urlsplit(url).query)
        redirect_uri = qs["redirect_uri"][0]
        state = qs["state"][0]

        async def deliver():
            await asyncio.sleep(0.03)
            async with httpx.AsyncClient() as client:
                await client.get(f"{redirect_uri}?code=bad-code&state={state}")

        asyncio.create_task(deliver())
        return True

    store = InMemoryTokenStore()
    mgr = BridgeAuthManager(
        server_url="https://vws.example.com",
        token_store=store,
        browser_opener=fast_cb,
        http_transport=httpx.MockTransport(fail_handler),
        callback_timeout_seconds=5.0,
    )
    with pytest.raises(BridgeAuthError) as exc_info:
        await mgr.login_browser()
    assert secret_jwt not in str(exc_info.value)
    assert "[REDACTED]" in str(exc_info.value)
    assert await store.get_token() is None

    # 2. Concurrent login attempt blocked while first is waiting
    slow_mgr = BridgeAuthManager(
        server_url="https://vws.example.com",
        token_store=InMemoryTokenStore(),
        browser_opener=lambda url: True,
        callback_timeout_seconds=0.3,
    )
    t1 = asyncio.create_task(slow_mgr.login_browser())
    await asyncio.sleep(0.05)
    with pytest.raises(BridgeAuthError, match="already in progress"):
        await slow_mgr.login_browser()
    with pytest.raises(BridgeAuthError, match="Timed out"):
        await t1


@pytest.mark.asyncio
async def test_bridge_dynamic_discovery_forwarding_and_401_clearing():
    # Build a real Streamable HTTP VWS MCP ASGI app backed by MockTransport
    backend_calls = []

    def backend_handler(request: httpx.Request) -> httpx.Response:
        auth = request.headers.get("authorization", "")
        backend_calls.append((request.method, request.url.path, auth))
        if auth == "Bearer expired-jwt":
            return httpx.Response(401, json={"detail": "Token expired"})
        if request.url.path == "/api/v1/vms":
            return httpx.Response(
                200,
                json=[{"id": 2, "name": "yash", "status": "running", "ownership_status": "VWS_MANAGED"}],
            )
        return httpx.Response(200, json={"id": 2, "name": "yash"})

    import socket
    import uvicorn
    from vws_mcp.server import create_http_app

    remote_asgi_app = create_http_app(
        client_factory=lambda: VWSBackendClient(transport=httpx.MockTransport(backend_handler))
    )
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()

    config = uvicorn.Config(remote_asgi_app, host="127.0.0.1", port=port, log_level="error")
    uv_server = uvicorn.Server(config)
    srv_task = asyncio.create_task(uv_server.serve())
    while not uv_server.started:
        await asyncio.sleep(0.02)

    try:
        store = InMemoryTokenStore()
        auth_mgr = BridgeAuthManager(server_url="https://vws.example.com", token_store=store)
        remote = RemoteMCPClient(
            mcp_url=f"http://127.0.0.1:{port}/mcp",
            token_store=store,
        )
        bridge = create_bridge_server(auth_manager=auth_mgr, remote_client=remote)

        # 1. Unauthenticated: only local auth tools discovered; remote call rejected
        from mcp.types import ListToolsRequest, CallToolRequest, CallToolRequestParams

        list_handler = bridge.request_handlers[ListToolsRequest]
        call_handler = bridge.request_handlers[CallToolRequest]

        unauth_tools = await list_handler(ListToolsRequest(method="tools/list"))
        assert {t.name for t in unauth_tools.root.tools} == {
            "vws_login_browser",
            "vws_auth_status",
            "vws_logout",
        }
        with pytest.raises(BridgeAuthError, match="Not authenticated"):
            await remote.call_tool("vws_list_vms", {"sync": True})
        assert backend_calls == []

        # 2. Authenticated: remote tools dynamically discovered & forwarded with structuredContent
        await store.set_session(
            access_token="valid-bridge-jwt",
            user={"username": "vws-ai-operator", "role": "ai_operator", "permissions": ["vm:read"]},
            expires_in=43200,
        )
        auth_tools = await list_handler(ListToolsRequest(method="tools/list"))
        auth_names = {t.name for t in auth_tools.root.tools}
        assert "vws_login_browser" in auth_names
        assert "vws_list_vms" in auth_names
        assert "vws_get_vm" in auth_names
        assert "vws_exec_guest_command" in auth_names

        call_res = await call_handler(
            CallToolRequest(
                method="tools/call",
                params=CallToolRequestParams(name="vws_list_vms", arguments={"sync": True}),
            )
        )
        assert not call_res.root.isError
        assert call_res.root.structuredContent["result"][0]["name"] == "yash"
        assert backend_calls[-1] == ("GET", "/api/v1/vms", "Bearer valid-bridge-jwt")

        # 3. Remote 401 from MCP middleware or backend clears in-memory token
        await store.set_session(
            access_token="expired-jwt",
            user={"username": "vws-ai-operator", "role": "ai_operator", "permissions": []},
            expires_in=43200,
        )
        err_res = await call_handler(
            CallToolRequest(
                method="tools/call",
                params=CallToolRequestParams(name="vws_list_vms", arguments={"sync": True}),
            )
        )
        assert err_res.root.isError is True
        assert await store.get_token() is None
        # Ensure a direct 401 from BearerAuthMiddleware also clears token_store:
        await store.set_session(
            access_token="invalid-token",
            user={"username": "vws-ai-operator", "role": "ai_operator", "permissions": []},
            expires_in=60,
        )
        async def unauthorized_transport(req: httpx.Request) -> httpx.Response:
            return httpx.Response(401, json={"error": "unauthorized", "message": "Invalid token"})

        remote_401 = RemoteMCPClient(
            mcp_url="https://vws.example.com/mcp",
            token_store=store,
            httpx_client_factory=lambda headers=None, timeout=None, auth=None: httpx.AsyncClient(
                transport=httpx.MockTransport(unauthorized_transport),
                headers=headers,
                timeout=timeout,
                auth=auth,
            ),
        )
        with pytest.raises(BridgeAuthError, match="401 Unauthorized"):
            await remote_401.list_tools()
        assert await store.get_token() is None
    finally:
        uv_server.should_exit = True
        await srv_task


@pytest.mark.asyncio
async def test_bridge_url_separation_and_validation():
    from vws_mcp.bridge import load_bridge_config

    s_url, a_url, m_url = load_bridge_config(
        {
            "VWS_SERVER_URL": "http://localhost:3000/",
            "VWS_API_BASE_URL": "http://127.0.0.1:8000/",
            "VWS_MCP_URL": "http://127.0.0.1:8001/mcp",
        }
    )
    assert s_url == "http://localhost:3000"
    assert a_url == "http://127.0.0.1:8000"
    assert m_url == "http://127.0.0.1:8001/mcp"

    for bad_env in (
        {"VWS_SERVER_URL": "ftp://localhost:3000"},
        {"VWS_SERVER_URL": "not-a-url"},
        {"VWS_SERVER_URL": "http://localhost:3000", "VWS_API_BASE_URL": ""},
        {"VWS_SERVER_URL": "http://localhost:3000", "VWS_MCP_URL": "ws://127.0.0.1:8001/mcp"},
    ):
        with pytest.raises(ValueError):
            load_bridge_config(bad_env)

    opened_urls: List[str] = []
    api_urls: List[str] = []

    def api_handler(request: httpx.Request) -> httpx.Response:
        api_urls.append(str(request.url))
        if request.url.path == "/api/v1/auth/mcp/token":
            return httpx.Response(
                200,
                json={
                    "access_token": "jwt-port-test",
                    "token_type": "bearer",
                    "expires_in": 43200,
                    "user": {"id": 2, "username": "vws-ai-operator", "role": "ai_operator", "permissions": []},
                },
            )
        if request.url.path == "/api/v1/auth/logout":
            return httpx.Response(200, json={"message": "ok"})
        return httpx.Response(404)

    def browser_open(url: str) -> bool:
        opened_urls.append(url)
        qs = parse_qs(urlsplit(url).query)
        redirect_uri = qs["redirect_uri"][0]
        state = qs["state"][0]

        async def cb():
            await asyncio.sleep(0.03)
            async with httpx.AsyncClient() as c:
                await c.get(f"{redirect_uri}?code=c1&state={state}")

        asyncio.create_task(cb())
        return True

    mgr = BridgeAuthManager(
        server_url=s_url,
        api_base_url=a_url,
        browser_opener=browser_open,
        http_transport=httpx.MockTransport(api_handler),
        callback_timeout_seconds=5.0,
    )
    await mgr.login_browser()
    await mgr.logout()

    assert opened_urls[0].startswith("http://localhost:3000/mcp-authorize?")
    assert api_urls == [
        "http://127.0.0.1:8000/api/v1/auth/mcp/token",
        "http://127.0.0.1:8000/api/v1/auth/logout",
    ]
    remote = RemoteMCPClient(mcp_url=m_url, token_store=mgr.token_store)
    assert remote.mcp_url == "http://127.0.0.1:8001/mcp"
