import asyncio
import pytest
from app.api.deps import set_ssh_provider, get_ssh_provider
from app.models.domain import SSHAuthType, SSHTestConnectionResponse
from app.providers.base_ssh import BaseSSHProvider, BaseSSHSession, SSHExecResult


class MockSSHSession(BaseSSHSession):
    def __init__(self):
        self.written_data = bytearray()
        self.terminal_size = (80, 24)
        self._read_queue = None
        self._closed = False

    @property
    def read_queue(self):
        if self._read_queue is None:
            self._read_queue = asyncio.Queue()
        return self._read_queue

    async def read(self, n: int = 4096) -> bytes:
        if self._closed:
            return b""
        try:
            return await asyncio.wait_for(self.read_queue.get(), timeout=0.1)
        except (asyncio.TimeoutError, asyncio.CancelledError):
            return b""

    def write(self, data: bytes) -> None:
        self.written_data.extend(data)

    def resize(self, cols: int, rows: int) -> None:
        self.terminal_size = (cols, rows)

    async def close(self) -> None:
        self._closed = True

    @property
    def is_closed(self) -> bool:
        return self._closed


class MockSSHProvider(BaseSSHProvider):
    def __init__(self, mode: str = "success"):
        self.mode = mode
        self.last_session = None

    async def test_connection(
        self,
        host: str,
        port: int,
        username: str,
        auth_type: SSHAuthType,
        secret: str,
        passphrase=None,
        timeout=10,
    ) -> SSHTestConnectionResponse:
        if self.mode == "permission_denied":
            return SSHTestConnectionResponse(
                success=False,
                message="SSH authentication failed: invalid username, password, or private key",
                host=host,
                port=port,
            )
        elif self.mode == "host_key_error":
            return SSHTestConnectionResponse(
                success=False,
                message="SSH host key verification failed: untrusted or changed host key",
                host=host,
                port=port,
            )
        elif self.mode == "timeout":
            return SSHTestConnectionResponse(
                success=False,
                message=f"SSH connection timed out after {timeout} seconds",
                host=host,
                port=port,
            )
        return SSHTestConnectionResponse(
            success=True,
            message="SSH authentication and connection successful",
            host=host,
            port=port,
            latency_ms=15.4,
            server_banner="SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6",
        )

    async def open_session(
        self,
        host: str,
        port: int,
        username: str,
        auth_type: SSHAuthType,
        secret: str,
        passphrase=None,
        cols=80,
        rows=24,
        timeout=10,
    ) -> BaseSSHSession:
        if self.mode != "success":
            raise RuntimeError(f"Connection failed: {self.mode}")
        session = MockSSHSession()
        session.terminal_size = (cols, rows)
        self.last_session = session
        return session

    async def exec_command(
        self,
        host: str,
        port: int,
        username: str,
        auth_type: SSHAuthType,
        secret: str,
        command: str,
        passphrase=None,
        working_dir=None,
        sudo=False,
        connect_timeout=10,
        command_timeout=30,
        max_output_bytes=65536,
    ) -> SSHExecResult:
        if self.mode != "success":
            raise RuntimeError(f"Connection failed: {self.mode}")
        return SSHExecResult(exit_code=0, stdout="", stderr="")


@pytest.mark.asyncio
async def test_mock_ssh_session_io_and_lifecycle():
    session = MockSSHSession()
    assert not session.is_closed

    # Write
    session.write(b"ls -la\n")
    assert bytes(session.written_data) == b"ls -la\n"

    # Resize
    session.resize(120, 40)
    assert session.terminal_size == (120, 40)

    # Read queue
    await session.read_queue.put(b"total 0\n")
    data = await session.read()
    assert data == b"total 0\n"

    # Close
    await session.close()
    assert session.is_closed
    assert await session.read() == b""


def test_ssh_test_connection_api_success(client, sample_storage):
    vmx_path = sample_storage / "Ubuntu22" / "Ubuntu22.vmx"
    reg_resp = client.post(
        "/api/v1/vms/register",
        json={"vmx_path": str(vmx_path), "name": "SSH-Test-Success-VM"},
    )
    vm_id = reg_resp.json()["id"]

    client.post(
        f"/api/v1/vms/{vm_id}/ssh/credentials",
        json={"auth_type": "password", "username": "ubuntu", "port": 22, "host_override": "192.168.10.50", "secret": "pwd"},
    )

    mock_p = MockSSHProvider(mode="success")
    set_ssh_provider(mock_p)

    try:
        resp = client.post(f"/api/v1/vms/{vm_id}/ssh/test", json={"timeout_seconds": 5})
        assert resp.status_code == 200
        data = resp.json()
        assert data["success"] is True
        assert "successful" in data["message"]
        assert data["latency_ms"] is not None
        assert data["server_banner"] is not None
    finally:
        set_ssh_provider(None)


def test_ssh_test_connection_api_permission_denied(client, sample_storage):
    vmx_path = sample_storage / "Ubuntu22" / "Ubuntu22.vmx"
    reg_resp = client.post(
        "/api/v1/vms/register",
        json={"vmx_path": str(vmx_path), "name": "SSH-Test-Denied-VM"},
    )
    vm_id = reg_resp.json()["id"]

    client.post(
        f"/api/v1/vms/{vm_id}/ssh/credentials",
        json={"auth_type": "password", "username": "wrong_user", "port": 22, "host_override": "192.168.10.50", "secret": "wrong_pwd"},
    )

    mock_p = MockSSHProvider(mode="permission_denied")
    set_ssh_provider(mock_p)

    try:
        resp = client.post(f"/api/v1/vms/{vm_id}/ssh/test")
        assert resp.status_code == 200
        data = resp.json()
        assert data["success"] is False
        assert "authentication failed" in data["message"]
    finally:
        set_ssh_provider(None)


def test_ssh_test_connection_api_host_key_rejection(client, sample_storage):
    vmx_path = sample_storage / "Ubuntu22" / "Ubuntu22.vmx"
    reg_resp = client.post(
        "/api/v1/vms/register",
        json={"vmx_path": str(vmx_path), "name": "SSH-Test-HostKey-VM"},
    )
    vm_id = reg_resp.json()["id"]

    client.post(
        f"/api/v1/vms/{vm_id}/ssh/credentials",
        json={"auth_type": "password", "username": "user", "port": 22, "host_override": "192.168.10.50", "secret": "pwd"},
    )

    mock_p = MockSSHProvider(mode="host_key_error")
    set_ssh_provider(mock_p)

    try:
        resp = client.post(f"/api/v1/vms/{vm_id}/ssh/test")
        assert resp.status_code == 200
        data = resp.json()
        assert data["success"] is False
        assert "host key verification failed" in data["message"]
    finally:
        set_ssh_provider(None)


def test_ssh_test_connection_dynamic_guest_ip_resolution(client, sample_storage, mock_driver):
    from pathlib import Path
    vmx_path = sample_storage / "Ubuntu22" / "Ubuntu22.vmx"
    reg_resp = client.post(
        "/api/v1/vms/register",
        json={"vmx_path": str(vmx_path), "name": "Dynamic-IP-VM"},
    )
    vm_id = reg_resp.json()["id"]

    # Save credentials WITHOUT host_override
    client.post(
        f"/api/v1/vms/{vm_id}/ssh/credentials",
        json={"auth_type": "password", "username": "user", "port": 22, "secret": "pwd"},
    )

    # 1. Driver fails to discover guest IP (VMware Tools not running) -> actionable 400 error
    mock_p = MockSSHProvider(mode="success")
    set_ssh_provider(mock_p)

    try:
        fail_resp = client.post(f"/api/v1/vms/{vm_id}/ssh/test")
        assert fail_resp.status_code == 400
        assert "Could not determine VM guest IP address" in fail_resp.json()["message"]
        assert "VMware Tools" in fail_resp.json()["message"]

        # 2. Driver successfully discovers guest IP via VMware driver
        canonical_vmx = str(Path(vmx_path).resolve())
        mock_driver.guest_ips[canonical_vmx] = "192.168.10.75"

        success_resp = client.post(f"/api/v1/vms/{vm_id}/ssh/test")
        assert success_resp.status_code == 200
        assert success_resp.json()["success"] is True
        assert success_resp.json()["host"] == "192.168.10.75"
    finally:
        set_ssh_provider(None)


def test_trust_host_key_endpoint(client, sample_storage, tmp_path, monkeypatch):
    import asyncssh
    from unittest.mock import AsyncMock, patch

    vmx_path = sample_storage / "Ubuntu22" / "Ubuntu22.vmx"
    reg_resp = client.post(
        "/api/v1/vms/register",
        json={"vmx_path": str(vmx_path), "name": "SSH-Trust-Key-VM"},
    )
    vm_id = reg_resp.json()["id"]

    client.post(
        f"/api/v1/vms/{vm_id}/ssh/credentials",
        json={"auth_type": "password", "username": "user", "port": 22, "host_override": "192.168.10.60", "secret": "pwd"},
    )

    fake_known_hosts = tmp_path / "known_hosts"
    fake_known_hosts.write_text("")
    monkeypatch.setattr("app.services.terminal_service.get_known_hosts_file_path", lambda: fake_known_hosts)

    class FakeHostKey:
        def export_public_key(self, fmt):
            return b"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeKey"
        def get_fingerprint(self):
            return "SHA256:fakefingerprint"

    with patch("app.services.terminal_service.asyncssh.get_server_host_key", AsyncMock(return_value=FakeHostKey())):
        resp = client.post(f"/api/v1/vms/{vm_id}/ssh/trust-host-key")
        assert resp.status_code == 200
        data = resp.json()
        assert data["success"] is True
        assert data["host"] == "192.168.10.60"
        assert "fingerprint" in data
        assert "192.168.10.60 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeKey" in fake_known_hosts.read_text()


