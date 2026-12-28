"""Tests for Phase 3 guest command execution (provider, RBAC, ownership, limits, and audit)."""

from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from app.api.deps import set_ssh_provider
from app.core.password import hash_password
from app.core.token_service import create_access_token
from app.models.domain import SSHAuthType, UserRole, VMCredentialCreateRequest
from app.models.orm import AuditLogRecord, UserRecord, VMRecord
from app.providers.asyncssh_provider import AsyncSSHProvider
from app.providers.base_ssh import BaseSSHProvider, BaseSSHSession, SSHExecResult
from app.services.credential_service import CredentialService
from app.services.session_service import create_session
from app.services.terminal_service import reset_exec_limits


class _FakeStream:
    def __init__(self, chunks):
        self._chunks = list(chunks)

    async def read(self, n: int = 4096):
        if not self._chunks:
            return b""
        return self._chunks.pop(0)


class _ExecMockSSHProvider(BaseSSHProvider):
    def __init__(self, result: SSHExecResult | None = None, delay: float = 0.0):
        self.result = result or SSHExecResult(exit_code=0, stdout="ok\n", stderr="")
        self.delay = delay
        self.calls = []

    async def test_connection(self, host, port, username, auth_type, secret, passphrase=None, timeout=10):
        raise NotImplementedError

    async def open_session(self, host, port, username, auth_type, secret, passphrase=None, cols=80, rows=24, timeout=10) -> BaseSSHSession:
        raise NotImplementedError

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
        self.calls.append(
            {
                "host": host,
                "port": port,
                "username": username,
                "command": command,
                "working_dir": working_dir,
                "sudo": sudo,
                "command_timeout": command_timeout,
                "max_output_bytes": max_output_bytes,
            }
        )
        if self.delay:
            await asyncio.sleep(self.delay)
        return self.result


def _create_user_headers(test_db_session, username: str, role: str):
    user = UserRecord(
        username=username,
        password_hash=hash_password("StrongPass123!"),
        role=role,
        is_active=True,
    )
    test_db_session.add(user)
    test_db_session.commit()
    test_db_session.refresh(user)
    _, jti = create_session(test_db_session, user.id)
    token = create_access_token(user_id=user.id, jti=jti, role=user.role)
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture(autouse=True)
def _clean_exec_limits():
    reset_exec_limits()
    yield
    reset_exec_limits()


@pytest.fixture
def managed_vm_with_creds(test_db_session, sample_storage):
    vmx = str((sample_storage / "Ubuntu22" / "Ubuntu22.vmx").resolve())
    vm = VMRecord(name="Exec-Managed-VM", vmx_path=vmx, status="running", ownership_status="VWS_MANAGED")
    test_db_session.add(vm)
    test_db_session.commit()
    test_db_session.refresh(vm)

    CredentialService(test_db_session).save_credentials(
        vm_id=vm.id,
        req=VMCredentialCreateRequest(
            auth_type=SSHAuthType.PASSWORD,
            username="yash",
            port=22,
            secret="super-secret-guest-pw",
            host_override="192.168.10.50",
        ),
        user_id="1",
    )
    return vm


@pytest.mark.asyncio
async def test_asyncssh_provider_bounded_output_and_timeout():
    provider = AsyncSSHProvider(known_hosts_path="data/ssh/known_hosts")

    # 1. Command quoting
    cmd = provider._build_remote_command("ls -la", working_dir="/var/www/my app", sudo=True)
    assert "sudo -S -p '' -- sh -lc" in cmd
    assert "'/var/www/my app'" in cmd

    # 2. Bounded stream truncation
    text, truncated = await provider._read_bounded_stream(_FakeStream([b"a" * 60, b"b" * 60]), max_bytes=100)
    assert len(text) == 100
    assert truncated is True

    # 3. Timeout kills remote process and closes connection
    fake_proc = MagicMock()
    fake_proc.stdin = MagicMock()
    fake_proc.stdout = _FakeStream([b"partial"])
    fake_proc.stderr = _FakeStream([])

    async def slow_wait():
        await asyncio.sleep(5)

    fake_proc.wait = slow_wait
    fake_proc.terminate = MagicMock()
    fake_proc.kill = MagicMock()

    fake_conn = MagicMock()
    fake_conn.create_process = AsyncMock(return_value=fake_proc)
    fake_conn.close = MagicMock()
    fake_conn.wait_closed = AsyncMock()

    with patch("asyncssh.connect", AsyncMock(return_value=fake_conn)):
        res = await provider.exec_command(
            host="192.168.10.50",
            port=22,
            username="yash",
            auth_type=SSHAuthType.PASSWORD,
            secret="pw",
            command="sleep 10",
            command_timeout=0.05,
        )
    assert res.timed_out is True
    assert res.exit_code == -1
    fake_proc.terminate.assert_called_once()
    fake_conn.close.assert_called_once()


def test_exec_rbac_ai_operator_allowed_viewer_and_operator_denied(
    client, test_db_session, managed_vm_with_creds, viewer_auth, operator_auth
):
    mock_ssh = _ExecMockSSHProvider()
    set_ssh_provider(mock_ssh)
    try:
        ai_headers = _create_user_headers(test_db_session, "ai-exec-op", UserRole.AI_OPERATOR.value)

        # Anonymous -> 401
        assert client.post(
            f"/api/v1/vms/{managed_vm_with_creds.id}/ssh/exec",
            json={"command": "whoami"},
            headers={"Authorization": ""},
        ).status_code == 401

        # Viewer -> 403
        assert client.post(
            f"/api/v1/vms/{managed_vm_with_creds.id}/ssh/exec",
            json={"command": "whoami"},
            headers=viewer_auth["headers"],
        ).status_code == 403

        # Standard operator -> 403 (vm:exec is ai_operator only)
        assert client.post(
            f"/api/v1/vms/{managed_vm_with_creds.id}/ssh/exec",
            json={"command": "whoami"},
            headers=operator_auth["headers"],
        ).status_code == 403

        # ai_operator -> 200
        resp = client.post(
            f"/api/v1/vms/{managed_vm_with_creds.id}/ssh/exec",
            json={"command": "whoami", "working_dir": "/home/yash"},
            headers=ai_headers,
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["exit_code"] == 0
        assert data["stdout"] == "ok\n"
        assert mock_ssh.calls[0]["working_dir"] == "/home/yash"
    finally:
        set_ssh_provider(None)


def test_exec_blocks_non_vws_managed_vms(client, test_db_session, sample_storage):
    mock_ssh = _ExecMockSSHProvider()
    set_ssh_provider(mock_ssh)
    try:
        ai_headers = _create_user_headers(test_db_session, "ai-exec-own", UserRole.AI_OPERATOR.value)
        for idx, own in enumerate(("PROTECTED_EXTERNAL", "UNCLASSIFIED")):
            vm = VMRecord(
                name=f"Protected-{idx}",
                vmx_path=str((sample_storage / f"P{idx}" / f"P{idx}.vmx").resolve()),
                status="running",
                ownership_status=own,
            )
            test_db_session.add(vm)
            test_db_session.commit()
            test_db_session.refresh(vm)

            resp = client.post(
                f"/api/v1/vms/{vm.id}/ssh/exec",
                json={"command": "uname -a"},
                headers=ai_headers,
            )
            assert resp.status_code == 403
            assert len(mock_ssh.calls) == 0
    finally:
        set_ssh_provider(None)


def test_exec_confirmation_working_dir_audit_and_redaction(client, test_db_session, managed_vm_with_creds):
    secret_jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.sig123"
    mock_ssh = _ExecMockSSHProvider(
        result=SSHExecResult(
            exit_code=0,
            stdout=f"Bearer {secret_jwt} ok",
            stderr="",
            stdout_truncated=True,
        )
    )
    set_ssh_provider(mock_ssh)
    try:
        ai_headers = _create_user_headers(test_db_session, "ai-exec-sec", UserRole.AI_OPERATOR.value)

        # sudo=True without confirm -> 400
        assert client.post(
            f"/api/v1/vms/{managed_vm_with_creds.id}/ssh/exec",
            json={"command": "apt update", "sudo": True, "confirm": False},
            headers=ai_headers,
        ).status_code == 400

        # destructive command without confirm -> 400
        assert client.post(
            f"/api/v1/vms/{managed_vm_with_creds.id}/ssh/exec",
            json={"command": "rm -rf /tmp/test", "confirm": False},
            headers=ai_headers,
        ).status_code == 400

        # relative working_dir -> 400
        assert client.post(
            f"/api/v1/vms/{managed_vm_with_creds.id}/ssh/exec",
            json={"command": "pwd", "working_dir": "relative/dir"},
            headers=ai_headers,
        ).status_code == 400

        # confirmed sudo execution + secret redaction + audit log
        resp = client.post(
            f"/api/v1/vms/{managed_vm_with_creds.id}/ssh/exec",
            json={"command": "apt update", "sudo": True, "confirm": True},
            headers=ai_headers,
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["stdout_truncated"] is True
        assert secret_jwt not in body["stdout"]
        assert "Bearer [REDACTED]" in body["stdout"]

        audit = (
            test_db_session.query(AuditLogRecord)
            .filter(AuditLogRecord.vm_id == managed_vm_with_creds.id, AuditLogRecord.action == "SSH_EXEC")
            .order_by(AuditLogRecord.id.desc())
            .first()
        )
        assert audit is not None
        assert audit.status == "success"
        assert "super-secret-guest-pw" not in (audit.details or "")
    finally:
        set_ssh_provider(None)


def test_exec_rate_limit_and_timeout_audit(client, test_db_session, managed_vm_with_creds):
    mock_ssh = _ExecMockSSHProvider(
        result=SSHExecResult(exit_code=-1, stdout="", stderr="Timed out", timed_out=True)
    )
    set_ssh_provider(mock_ssh)
    try:
        ai_headers = _create_user_headers(test_db_session, "ai-exec-rate", UserRole.AI_OPERATOR.value)

        resp = client.post(
            f"/api/v1/vms/{managed_vm_with_creds.id}/ssh/exec",
            json={"command": "sleep 10", "timeout_seconds": 1},
            headers=ai_headers,
        )
        assert resp.status_code == 200
        assert resp.json()["timed_out"] is True

        audit = (
            test_db_session.query(AuditLogRecord)
            .filter(AuditLogRecord.vm_id == managed_vm_with_creds.id, AuditLogRecord.action == "SSH_EXEC")
            .order_by(AuditLogRecord.id.desc())
            .first()
        )
        assert audit is not None
        assert audit.status == "timeout"

        # Exhaust remaining 19 calls in rate limit window, 21st returns 429
        for _ in range(19):
            r = client.post(
                f"/api/v1/vms/{managed_vm_with_creds.id}/ssh/exec",
                json={"command": "echo hi"},
                headers=ai_headers,
            )
            assert r.status_code == 200

        r_limited = client.post(
            f"/api/v1/vms/{managed_vm_with_creds.id}/ssh/exec",
            json={"command": "echo hi"},
            headers=ai_headers,
        )
        assert r_limited.status_code == 429
    finally:
        set_ssh_provider(None)
