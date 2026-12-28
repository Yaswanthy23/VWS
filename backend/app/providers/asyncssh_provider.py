import asyncio
import shlex
import time
from typing import Optional, Tuple
import asyncssh

from app.core.ssh_security import get_known_hosts_file_path
from app.models.domain import SSHAuthType, SSHTestConnectionResponse
from app.providers.base_ssh import BaseSSHProvider, BaseSSHSession, SSHExecResult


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

    @staticmethod
    def _build_remote_command(
        command: str,
        working_dir: Optional[str] = None,
        sudo: bool = False,
    ) -> str:
        inner = command
        if working_dir:
            inner = f"cd {shlex.quote(working_dir)} && {command}"
        if sudo:
            return f"sudo -S -p '' -- sh -lc {shlex.quote(inner)}"
        return f"sh -lc {shlex.quote(inner)}"

    @staticmethod
    async def _read_bounded_stream(stream, max_bytes: int) -> Tuple[str, bool]:
        chunks = []
        total = 0
        truncated = False
        while True:
            chunk = await stream.read(4096)
            if not chunk:
                break
            if isinstance(chunk, str):
                chunk_bytes = chunk.encode("utf-8", errors="replace")
            else:
                chunk_bytes = chunk
            if total < max_bytes:
                remaining = max_bytes - total
                if len(chunk_bytes) > remaining:
                    chunks.append(chunk_bytes[:remaining])
                    total += remaining
                    truncated = True
                else:
                    chunks.append(chunk_bytes)
                    total += len(chunk_bytes)
            else:
                truncated = True
        return b"".join(chunks).decode("utf-8", errors="replace"), truncated

    async def exec_command(
        self,
        host: str,
        port: int,
        username: str,
        auth_type: SSHAuthType,
        secret: str,
        command: str,
        passphrase: Optional[str] = None,
        working_dir: Optional[str] = None,
        sudo: bool = False,
        connect_timeout: int = 10,
        command_timeout: int = 30,
        max_output_bytes: int = 65536,
    ) -> SSHExecResult:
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
                login_timeout=connect_timeout,
            ),
            timeout=connect_timeout + 2,
        )

        remote_cmd = self._build_remote_command(command=command, working_dir=working_dir, sudo=sudo)
        process = None
        try:
            process = await conn.create_process(remote_cmd, encoding=None)
            if sudo and auth_type == SSHAuthType.PASSWORD and secret:
                process.stdin.write((secret + "\n").encode("utf-8"))
            process.stdin.write_eof()

            async def _run_and_collect() -> Tuple[int, str, bool, str, bool]:
                (out_text, out_trunc), (err_text, err_trunc), _ = await asyncio.gather(
                    self._read_bounded_stream(process.stdout, max_output_bytes),
                    self._read_bounded_stream(process.stderr, max_output_bytes),
                    process.wait(),
                )
                code = process.exit_status if process.exit_status is not None else -1
                return code, out_text, out_trunc, err_text, err_trunc

            try:
                code, out_text, out_trunc, err_text, err_trunc = await asyncio.wait_for(
                    _run_and_collect(),
                    timeout=command_timeout,
                )
                return SSHExecResult(
                    exit_code=code,
                    stdout=out_text,
                    stderr=err_text,
                    stdout_truncated=out_trunc,
                    stderr_truncated=err_trunc,
                    timed_out=False,
                )
            except asyncio.TimeoutError:
                try:
                    process.terminate()
                    await asyncio.wait_for(process.wait(), timeout=1.0)
                except Exception:
                    try:
                        process.kill()
                    except Exception:
                        pass
                return SSHExecResult(
                    exit_code=-1,
                    stdout="",
                    stderr=f"Command execution timed out after {command_timeout} seconds.",
                    stdout_truncated=False,
                    stderr_truncated=False,
                    timed_out=True,
                )
        finally:
            try:
                conn.close()
                await asyncio.wait_for(conn.wait_closed(), timeout=1.0)
            except Exception:
                pass
