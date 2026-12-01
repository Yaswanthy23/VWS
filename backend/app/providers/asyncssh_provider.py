import asyncio
import time
from typing import Optional
import asyncssh

from app.core.ssh_security import get_known_hosts_file_path
from app.models.domain import SSHAuthType, SSHTestConnectionResponse
from app.providers.base_ssh import BaseSSHProvider, BaseSSHSession


class AsyncSSHSession(BaseSSHSession):
    """Encapsulates an active AsyncSSH interactive PTY session."""

    def __init__(self, conn: asyncssh.SSHClientConnection, process: asyncssh.SSHClientProcess):
        self._conn = conn
        self._process = process
        self._closed = False

    async def read(self, n: int = 4096) -> bytes:
        if self._closed or self._process.is_closing():
            return b""
        try:
            data = await self._process.stdout.read(n)
            if not data:
                self._closed = True
                return b""
            if isinstance(data, str):
                return data.encode("utf-8", errors="replace")
            return data
        except (asyncssh.DisconnectError, asyncssh.ChannelOpenError, asyncio.CancelledError):
            self._closed = True
            return b""
        except Exception:
            self._closed = True
            return b""

    def write(self, data: bytes) -> None:
        if self._closed or self._process.is_closing():
            return
        try:
            if isinstance(data, str):
                data = data.encode("utf-8")
            self._process.stdin.write(data)
        except Exception:
            self._closed = True

    def resize(self, cols: int, rows: int) -> None:
        if self._closed or self._process.is_closing():
            return
        try:
            self._process.change_terminal_size(cols, rows)
        except Exception:
            pass

    async def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self._process.terminate()
            try:
                await asyncio.wait_for(self._process.wait(), timeout=1.0)
            except (asyncio.TimeoutError, Exception):
                self._process.kill()
        except Exception:
            pass

        try:
            self._conn.close()
            await asyncio.wait_for(self._conn.wait_closed(), timeout=1.0)
        except Exception:
            pass

    @property
    def is_closed(self) -> bool:
        return self._closed or self._process.is_closing() or self._conn.is_closed()


class AsyncSSHProvider(BaseSSHProvider):
    """Production SSH provider implemented using AsyncSSH."""

    def __init__(self, known_hosts_path: Optional[str] = None):
        self._known_hosts_path = known_hosts_path or str(get_known_hosts_file_path())

    def _prepare_client_keys(self, auth_type: SSHAuthType, secret: str, passphrase: Optional[str]):
        if auth_type == SSHAuthType.PRIVATE_KEY:
            try:
                return [asyncssh.import_private_key(secret, passphrase=passphrase)]
            except Exception as e:
                raise ValueError(f"Failed to parse private key: {str(e)}") from e
        return None

    async def test_connection(
        self,
        host: str,
        port: int,
        username: str,
        auth_type: SSHAuthType,
        secret: str,
        passphrase: Optional[str] = None,
        timeout: int = 10,
    ) -> SSHTestConnectionResponse:
        start_time = time.perf_counter()
        client_keys = None
        password = None

        if auth_type == SSHAuthType.PASSWORD:
            password = secret
        elif auth_type == SSHAuthType.PRIVATE_KEY:
            try:
                client_keys = self._prepare_client_keys(auth_type, secret, passphrase)
            except ValueError as e:
                return SSHTestConnectionResponse(
                    success=False,
                    message=str(e),
                    host=host,
                    port=port,
                )

        try:
            conn = await asyncio.wait_for(
                asyncssh.connect(
                    host=host,
                    port=port,
                    username=username,
                    password=password,
                    client_keys=client_keys,
                    known_hosts=self._known_hosts_path,
                    login_timeout=timeout,
                ),
                timeout=timeout + 2,
            )
            latency = (time.perf_counter() - start_time) * 1000
            server_banner = conn.get_extra_info("server_version", "SSH-2.0")
            conn.close()
            await conn.wait_closed()
            return SSHTestConnectionResponse(
                success=True,
                message="SSH authentication and connection successful",
                host=host,
                port=port,
                latency_ms=round(latency, 2),
                server_banner=str(server_banner),
            )
        except asyncssh.PermissionDenied:
            return SSHTestConnectionResponse(
                success=False,
                message="SSH authentication failed: invalid username, password, or private key",
                host=host,
                port=port,
            )
        except asyncssh.HostKeyNotVerifiable:
            return SSHTestConnectionResponse(
                success=False,
                message="SSH host key verification failed: untrusted or changed host key",
                host=host,
                port=port,
            )
        except asyncio.TimeoutError:
            return SSHTestConnectionResponse(
                success=False,
                message=f"SSH connection timed out after {timeout} seconds",
                host=host,
                port=port,
            )
        except (OSError, ConnectionRefusedError) as e:
            return SSHTestConnectionResponse(
                success=False,
                message=f"SSH network connection failed: {str(e)}",
                host=host,
                port=port,
            )
        except asyncssh.Error as e:
            return SSHTestConnectionResponse(
                success=False,
                message=f"SSH error: {str(e)}",
                host=host,
                port=port,
            )
        except Exception as e:
            return SSHTestConnectionResponse(
                success=False,
                message=f"Unexpected SSH error: {str(e)}",
                host=host,
                port=port,
            )

    async def open_session(
        self,
        host: str,
        port: int,
        username: str,
        auth_type: SSHAuthType,
        secret: str,
        passphrase: Optional[str] = None,
        cols: int = 80,
        rows: int = 24,
        timeout: int = 10,
    ) -> BaseSSHSession:
        client_keys = None
        password = None

        if auth_type == SSHAuthType.PASSWORD:
            password = secret
        elif auth_type == SSHAuthType.PRIVATE_KEY:
            client_keys = self._prepare_client_keys(auth_type, secret, passphrase)

        conn = await asyncio.wait_for(
            asyncssh.connect(
                host=host,
                port=port,
                username=username,
                password=password,
                client_keys=client_keys,
                known_hosts=self._known_hosts_path,
                login_timeout=timeout,
            ),
            timeout=timeout + 2,
        )

        process = await conn.create_process(
            term_type="xterm-256color",
            term_size=(cols, rows),
            encoding=None,
        )
        return AsyncSSHSession(conn, process)
