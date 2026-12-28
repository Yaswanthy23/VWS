"""OAuth 2.1 Authorization Code + PKCE (S256) manager for the VWS MCP bridge."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import logging
import secrets
from typing import Any, Callable, Dict, Optional
from urllib.parse import urlencode, urlsplit
import webbrowser

import httpx

from vws_mcp.auth import redact_secrets
from vws_mcp.callback_server import CallbackServerError, LoopbackCallbackServer
from vws_mcp.token_store import InMemoryTokenStore

logger = logging.getLogger("vws_mcp.bridge.auth")

MCP_OAUTH_CLIENT_ID = "vws-mcp-bridge"
MCP_OAUTH_SCOPE = "vws:mcp"


class BridgeAuthError(Exception):
    """Sanitized authentication error raised by the MCP bridge."""

    def __init__(self, message: str) -> None:
        super().__init__(redact_secrets(message))


def validate_http_url(raw_url: str, var_name: str) -> str:
    """Validate that a configured URL is a well-formed http:// or https:// URL."""
    clean = (raw_url or "").strip().rstrip("/")
    parsed = urlsplit(clean)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"{var_name} must be a valid http:// or https:// URL.")
    return clean


def generate_pkce_pair() -> tuple[str, str]:
    """Generate a RFC 7636 high-entropy verifier and S256 challenge."""
    verifier = secrets.token_urlsafe(48)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


class BridgeAuthManager:
    """Coordinates browser-based OAuth 2.1 PKCE login, token exchange, and logout."""

    def __init__(
        self,
        server_url: str,
        api_base_url: Optional[str] = None,
        token_store: Optional[InMemoryTokenStore] = None,
        browser_opener: Optional[Callable[[str], bool]] = None,
        http_transport: Optional[httpx.AsyncBaseTransport] = None,
        callback_timeout_seconds: float = 180.0,
    ) -> None:
        self.server_url = validate_http_url(server_url, "VWS_SERVER_URL")
        self.api_base_url = validate_http_url(api_base_url or server_url, "VWS_API_BASE_URL")
        self.token_store = token_store or InMemoryTokenStore()
        self._browser_opener = browser_opener or webbrowser.open
        self._http_transport = http_transport
        self._callback_timeout_seconds = callback_timeout_seconds
        self._login_lock = asyncio.Lock()

    async def login_browser(self) -> Dict[str, Any]:
        """Execute OAuth 2.1 Authorization Code + PKCE S256 flow via the user's browser."""
        if self._login_lock.locked():
            raise BridgeAuthError("A browser login flow is already in progress.")

        async with self._login_lock:
            verifier, challenge = generate_pkce_pair()
            state = secrets.token_urlsafe(24)
            callback_srv = LoopbackCallbackServer(expected_state=state)
            redirect_uri = await callback_srv.start()

            try:
                query = urlencode(
                    {
                        "client_id": MCP_OAUTH_CLIENT_ID,
                        "redirect_uri": redirect_uri,
                        "code_challenge": challenge,
                        "code_challenge_method": "S256",
                        "state": state,
                        "scope": MCP_OAUTH_SCOPE,
                    }
                )
                authorize_url = f"{self.server_url}/mcp-authorize?{query}"
                opened = self._browser_opener(authorize_url)
                if opened is False:
                    raise BridgeAuthError(
                        "Unable to open system browser automatically. "
                        f"Open this URL manually: {authorize_url}"
                    )

                cb_result = await callback_srv.wait_for_callback(
                    timeout_seconds=self._callback_timeout_seconds
                )

                token_payload = await self._exchange_code(
                    code=cb_result.code,
                    code_verifier=verifier,
                    redirect_uri=redirect_uri,
                )
                session = await self.token_store.set_session(
                    access_token=token_payload["access_token"],
                    user=token_payload.get("user") or {},
                    expires_in=int(token_payload.get("expires_in") or 43200),
                )
                return {
                    "authenticated": True,
                    "username": session.username,
                    "role": session.role,
                    "permissions": list(session.permissions),
                    "expires_in": session.expires_in,
                }
            except CallbackServerError as exc:
                raise BridgeAuthError(str(exc)) from exc
            finally:
                verifier = ""
                await callback_srv.close()

    async def _exchange_code(
        self,
        code: str,
        code_verifier: str,
        redirect_uri: str,
    ) -> Dict[str, Any]:
        url = f"{self.api_base_url}/api/v1/auth/mcp/token"
        body = {
            "grant_type": "authorization_code",
            "client_id": MCP_OAUTH_CLIENT_ID,
            "code": code,
            "code_verifier": code_verifier,
            "redirect_uri": redirect_uri,
        }
        try:
            async with httpx.AsyncClient(
                timeout=httpx.Timeout(15.0, connect=5.0),
                verify=True,
                transport=self._http_transport,
            ) as client:
                resp = await client.post(url, json=body)
        except httpx.RequestError as exc:
            raise BridgeAuthError(
                f"Failed to reach VWS token endpoint ({type(exc).__name__})."
            ) from exc

        if resp.status_code >= 400:
            detail = f"HTTP {resp.status_code}"
            try:
                payload = resp.json()
                if isinstance(payload, dict) and (payload.get("detail") or payload.get("message")):
                    detail = str(payload.get("detail") or payload.get("message"))
            except Exception:
                pass
            raise BridgeAuthError(f"Token exchange failed: {detail}")

        data = resp.json()
        if not isinstance(data, dict) or not data.get("access_token"):
            raise BridgeAuthError("Token endpoint returned an invalid response.")
        return data

    async def status(self) -> Dict[str, Any]:
        return await self.token_store.get_status()

    async def logout(self) -> Dict[str, Any]:
        token = await self.token_store.get_token()
        await self.token_store.clear()
        if not token:
            return {"logged_out": True, "session_revoked": False, "message": "No active session."}

        url = f"{self.api_base_url}/api/v1/auth/logout"
        try:
            async with httpx.AsyncClient(
                timeout=httpx.Timeout(10.0, connect=5.0),
                verify=True,
                transport=self._http_transport,
            ) as client:
                resp = await client.post(url, headers={"Authorization": f"Bearer {token}"})
            if resp.status_code < 400:
                return {"logged_out": True, "session_revoked": True, "message": "Logged out and session revoked."}
            return {
                "logged_out": True,
                "session_revoked": False,
                "message": f"Cleared local token; remote logout returned HTTP {resp.status_code}.",
            }
        except httpx.RequestError as exc:
            return {
                "logged_out": True,
                "session_revoked": False,
                "message": f"Cleared local token; remote logout unreachable ({type(exc).__name__}).",
            }
        finally:
            token = ""
