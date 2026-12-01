import asyncio
import pytest
from app.models.domain import SSHAuthType
from app.providers.asyncssh_provider import AsyncSSHProvider, AsyncSSHSession


@pytest.mark.asyncio
async def test_asyncssh_provider_invalid_private_key(tmp_path):
    known_hosts = tmp_path / "known_hosts"
    known_hosts.touch()
    provider = AsyncSSHProvider(known_hosts_path=str(known_hosts))

    resp = await provider.test_connection(
        host="127.0.0.1",
        port=22,
        username="test",
        auth_type=SSHAuthType.PRIVATE_KEY,
        secret="invalid_private_key_content",
    )
    assert resp.success is False
    assert "Failed to parse private key" in resp.message


@pytest.mark.asyncio
async def test_asyncssh_provider_connection_refused(tmp_path):
    known_hosts = tmp_path / "known_hosts"
    known_hosts.touch()
    provider = AsyncSSHProvider(known_hosts_path=str(known_hosts))

    # Port 59999 should be closed/refused on loopback
    resp = await provider.test_connection(
        host="127.0.0.1",
        port=59999,
        username="test",
        auth_type=SSHAuthType.PASSWORD,
        secret="testpass",
        timeout=1,
    )
    assert resp.success is False
    assert resp.port == 59999
    assert "failed" in resp.message.lower() or "refused" in resp.message.lower() or "error" in resp.message.lower()


@pytest.mark.asyncio
async def test_asyncssh_session_wrapper():
    # Test AsyncSSHSession handling of mocks
    class FakeProcess:
        def __init__(self):
            self.stdout = asyncio.StreamReader()
            self.stdin = bytearray()
            self.size = (80, 24)
            self._closed = False

        def is_closing(self):
            return self._closed

        def change_terminal_size(self, width, height, pw=0, ph=0):
            self.size = (width, height)

        def terminate(self):
            self._closed = True

        async def wait(self):
            pass

        def kill(self):
            self._closed = True

    class FakeConn:
        def __init__(self):
            self._closed = False

        def is_closed(self):
            return self._closed

        def close(self):
            self._closed = True

        async def wait_closed(self):
            pass

    proc = FakeProcess()
    conn = FakeConn()
    session = AsyncSSHSession(conn, proc)

    assert not session.is_closed
    session.resize(100, 30)
    assert proc.size == (100, 30)

    await session.close()
    assert session.is_closed
    assert await session.read() == b""
