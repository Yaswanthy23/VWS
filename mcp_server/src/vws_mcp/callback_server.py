"""Ephemeral loopback OAuth callback HTTP server bound strictly to 127.0.0.1."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Optional
from urllib.parse import parse_qs, urlsplit


class CallbackServerError(Exception):
    """Raised when the OAuth callback fails validation, times out, or returns an error."""


@dataclass(frozen=True)
class CallbackResult:
    """Validated OAuth callback parameters."""

    code: str
    state: str


_HTML_OK = (
    "HTTP/1.1 200 OK\r\n"
    "Content-Type: text/html; charset=utf-8\r\n"
    "Connection: close\r\n\r\n"
    "<!doctype html><html><body><h2>VWS MCP Authorization Complete</h2>"
    "<p>You may close this browser tab and return to Antigravity.</p></body></html>"
).encode("utf-8")

_HTML_ERR = (
    "HTTP/1.1 400 Bad Request\r\n"
    "Content-Type: text/html; charset=utf-8\r\n"
    "Connection: close\r\n\r\n"
    "<!doctype html><html><body><h2>VWS MCP Authorization Failed</h2>"
    "<p>Authorization was denied or invalid. You may close this browser tab.</p></body></html>"
).encode("utf-8")

_HTTP_404 = (
    "HTTP/1.1 404 Not Found\r\n"
    "Content-Type: text/plain; charset=utf-8\r\n"
    "Connection: close\r\n\r\n"
    "Not Found"
).encode("utf-8")


class LoopbackCallbackServer:
    """One-shot 127.0.0.1:<ephemeral_port>/callback listener with guaranteed cleanup."""

    def __init__(self, expected_state: str) -> None:
        self._expected_state = expected_state
        self._server: Optional[asyncio.AbstractServer] = None
        self._port: Optional[int] = None
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._future: Optional[asyncio.Future[CallbackResult]] = None

    @property
    def redirect_uri(self) -> str:
        if self._port is None:
            raise RuntimeError("Callback server has not been started.")
        return f"http://127.0.0.1:{self._port}/callback"

    async def start(self) -> str:
        self._loop = asyncio.get_running_loop()
        self._future = self._loop.create_future()
        self._server = await asyncio.start_server(
            self._handle_connection,
            host="127.0.0.1",
            port=0,
        )
        sock = self._server.sockets[0]
        self._port = int(sock.getsockname()[1])
        return self.redirect_uri

    async def wait_for_callback(self, timeout_seconds: float = 180.0) -> CallbackResult:
        if self._future is None:
            raise RuntimeError("Callback server has not been started.")
        try:
            return await asyncio.wait_for(self._future, timeout=timeout_seconds)
        except asyncio.TimeoutError as exc:
            raise CallbackServerError(
                f"Timed out waiting for browser authorization after {int(timeout_seconds)} seconds."
            ) from exc
        finally:
            await self.close()

    async def close(self) -> None:
        if self._server is not None:
            self._server.close()
            try:
                await self._server.wait_closed()
            except Exception:
                pass
            self._server = None

    async def _handle_connection(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        try:
            raw_line = await asyncio.wait_for(reader.readline(), timeout=5.0)
            request_line = raw_line.decode("latin-1", errors="replace").strip()
            parts = request_line.split(" ")
            if len(parts) < 2 or parts[0].upper() != "GET":
                writer.write(_HTTP_404)
                await writer.drain()
                return

            parsed = urlsplit(parts[1])
            if parsed.path != "/callback":
                writer.write(_HTTP_404)
                await writer.drain()
                return

            params = parse_qs(parsed.query, keep_blank_values=False)
            state = (params.get("state") or [""])[0]
            oauth_error = (params.get("error") or [""])[0]
            code = (params.get("code") or [""])[0]

            if state != self._expected_state:
                writer.write(_HTML_ERR)
                await writer.drain()
                if self._future and not self._future.done():
                    self._future.set_exception(
                        CallbackServerError("OAuth state mismatch: callback rejected.")
                    )
                return

            if oauth_error:
                writer.write(_HTML_ERR)
                await writer.drain()
                if self._future and not self._future.done():
                    self._future.set_exception(
                        CallbackServerError(f"Authorization denied or failed: {oauth_error}.")
                    )
                return

            if not code:
                writer.write(_HTML_ERR)
                await writer.drain()
                if self._future and not self._future.done():
                    self._future.set_exception(
                        CallbackServerError("Missing authorization code in callback.")
                    )
                return

            writer.write(_HTML_OK)
            await writer.drain()
            if self._future and not self._future.done():
                self._future.set_result(CallbackResult(code=code, state=state))
        except Exception as exc:
            if self._future and not self._future.done():
                self._future.set_exception(
                    CallbackServerError(f"Callback handling error: {type(exc).__name__}")
                )
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
