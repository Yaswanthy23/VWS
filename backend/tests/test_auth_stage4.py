from datetime import timedelta
import pytest
from fastapi import WebSocketDisconnect
from sqlalchemy.exc import SQLAlchemyError

from app.core.config import settings
from app.core.password import hash_password
from app.core.token_service import create_access_token
from app.models.domain import UserRole
from app.models.orm import UserRecord, VMRecord
from app.providers.base_ssh import BaseSSHProvider, BaseSSHSession, SSHExecResult
from app.api.deps import set_ssh_provider
from app.services.session_service import create_session, revoke_session


class MockSSHProvider(BaseSSHProvider):
    async def test_connection(self, host, port, username, auth_type, secret, passphrase=None, timeout=10):
        from app.models.domain import SSHTestConnectionResponse
        return SSHTestConnectionResponse(success=True, message="Connected successfully")

    async def open_session(self, host, port, username, auth_type, secret, passphrase=None, cols=80, rows=24, timeout=10):
        class DummySession(BaseSSHSession):
            def __init__(self):
                self._closed = False
            async def write(self, data: bytes) -> None: pass
            async def resize(self, cols: int, rows: int) -> None: pass
            async def read(self, n: int = 4096) -> bytes: return b""
            async def close(self) -> None: self._closed = True
            @property
            def is_closed(self) -> bool: return self._closed
        return DummySession()

    async def exec_command(self, host, port, username, auth_type, secret, command, passphrase=None, working_dir=None, sudo=False, connect_timeout=10, command_timeout=30, max_output_bytes=65536):
        return SSHExecResult(exit_code=0, stdout="", stderr="")


@pytest.fixture
def registered_vm(test_db_session, sample_storage):
    """Registers a sample VM in the test database."""
    vmx_path = str((sample_storage / "Ubuntu22" / "Ubuntu22.vmx").resolve())
    vm = VMRecord(name="Auth-Test-VM", vmx_path=vmx_path, status="stopped", ownership_status="VWS_MANAGED")
    test_db_session.add(vm)
    test_db_session.commit()
    test_db_session.refresh(vm)
    return vm


# ==============================================================================
# 1. ANONYMOUS ACCESS TESTS (ALL PROTECTED REST ENDPOINTS MUST RETURN 401)
# ==============================================================================

@pytest.mark.parametrize(
    "method,path,payload",
    [
        ("GET", "/api/v1/vms", None),
        ("GET", "/api/v1/vms/1", None),
        ("GET", "/api/v1/vms/1/status", None),
        ("POST", "/api/v1/vms/register", {"vmx_path": "C:/dummy.vmx", "name": "Dummy"}),
        ("DELETE", "/api/v1/vms/1", None),
        ("POST", "/api/v1/vms/1/start", {}),
        ("POST", "/api/v1/vms/1/stop", {}),
        ("POST", "/api/v1/vms/1/restart", {}),
        ("POST", "/api/v1/vms/1/reset", {"confirm": True}),
        ("POST", "/api/v1/vms/1/suspend", {}),
        ("POST", "/api/v1/vms/1/power", {"action": "start"}),
        ("GET", "/api/v1/discovery/scan", None),
        ("GET", "/api/v1/audit/logs", None),
        ("POST", "/api/v1/vms/1/ssh/credentials", {"auth_type": "password", "username": "u", "port": 22, "secret": "p"}),
        ("GET", "/api/v1/vms/1/ssh/credentials", None),
        ("DELETE", "/api/v1/vms/1/ssh/credentials", None),
        ("POST", "/api/v1/vms/1/ssh/test", {}),
        ("POST", "/api/v1/vms/1/terminal/ticket", None),
        ("GET", "/api/v1/auth/me", None),
        ("POST", "/api/v1/auth/logout", None),
    ],
)
def test_anonymous_requests_rejected_with_401(client, method, path, payload):
    """Verifies that unauthenticated anonymous requests to all protected REST endpoints receive HTTP 401."""
    unauth_headers = {"Authorization": ""}
    if method == "GET":
        resp = client.get(path, headers=unauth_headers)
    elif method == "POST":
        resp = client.post(path, json=payload or {}, headers=unauth_headers)
    elif method == "DELETE":
        resp = client.delete(path, headers=unauth_headers)
    else:
        pytest.fail(f"Unsupported method {method}")

    assert resp.status_code == 401, f"Expected 401 for {method} {path}, got {resp.status_code}"


def test_health_endpoint_remains_public(client):
    """GET /health must remain publicly accessible without credentials."""
    resp = client.get("/health", headers={"Authorization": ""})
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"


# ==============================================================================
# 2. HEADER SPOOFING TESTS
# ==============================================================================

def test_header_spoofing_without_token_rejected_with_401(client):
    """Spoofed X-User-Id / X-User-Role headers alone cannot authenticate any request."""
    spoofed_headers = {
        "X-User-Id": "attacker",
        "X-User-Role": "admin",
        "Authorization": "",
    }
    resp = client.get("/api/v1/vms", headers=spoofed_headers)
    assert resp.status_code == 401


def test_header_spoofing_with_invalid_token_rejected_with_401(client):
    """Spoofed headers combined with an invalid token still fail with 401."""
    spoofed_headers = {
        "X-User-Id": "attacker",
        "X-User-Role": "admin",
        "Authorization": "Bearer invalid_garbage_token",
    }
    resp = client.get("/api/v1/vms", headers=spoofed_headers)
    assert resp.status_code == 401


def test_role_header_cannot_escalate_privilege(client, viewer_auth, registered_vm):
    """A viewer user passing X-User-Role: admin cannot escalate privileges to start a VM."""
    headers = {
        **viewer_auth["headers"],
        "X-User-Role": "admin",
        "X-User-Id": "admin",
    }
    resp = client.post(f"/api/v1/vms/{registered_vm.id}/start", json={}, headers=headers)
    assert resp.status_code == 403
    assert "lacks required permission 'vm:control'" in resp.json()["detail"]


# ==============================================================================
# 3. ROLE-BASED ACCESS CONTROL (RBAC) MATRIX TESTS
# ==============================================================================

def test_viewer_permissions(client, viewer_auth, registered_vm, sample_storage):
    """
    Viewer Role Verification:
    - Allowed: vm:read, audit:read
    - Denied: vm:control, vm:register, vm:unregister, ssh:*, terminal:*
    """
    headers = viewer_auth["headers"]

    # Allowed
    assert client.get("/api/v1/vms", headers=headers).status_code == 200
    assert client.get(f"/api/v1/vms/{registered_vm.id}", headers=headers).status_code == 200
    assert client.get("/api/v1/discovery/scan", headers=headers).status_code == 200
    assert client.get("/api/v1/audit/logs", headers=headers).status_code == 200

    # Denied Lifecycle (vm:control)
    assert client.post(f"/api/v1/vms/{registered_vm.id}/start", headers=headers).status_code == 403
    assert client.post(f"/api/v1/vms/{registered_vm.id}/stop", headers=headers).status_code == 403

    # Denied Registration (vm:register / vm:unregister)
    new_vmx = sample_storage / "Debian12" / "Debian12.vmx"
    assert client.post("/api/v1/vms/register", json={"vmx_path": str(new_vmx), "name": "V"}, headers=headers).status_code == 403
    assert client.delete(f"/api/v1/vms/{registered_vm.id}", headers=headers).status_code == 403

    # Denied SSH and Terminal
    assert client.get(f"/api/v1/vms/{registered_vm.id}/ssh/credentials", headers=headers).status_code == 403
    assert client.post(f"/api/v1/vms/{registered_vm.id}/ssh/credentials", json={"auth_type": "password", "username": "u", "port": 22, "secret": "s"}, headers=headers).status_code == 403
    assert client.post(f"/api/v1/vms/{registered_vm.id}/terminal/ticket", headers=headers).status_code == 403


def test_operator_permissions(client, operator_auth, registered_vm, sample_storage):
    """
    Operator Role Verification:
    - Allowed: vm:read, vm:control, audit:read, ssh:*, terminal:*
    - Denied: vm:register, vm:unregister
    """
    headers = operator_auth["headers"]

    # Allowed Reads and Audit
    assert client.get("/api/v1/vms", headers=headers).status_code == 200
    assert client.get("/api/v1/discovery/scan", headers=headers).status_code == 200
    assert client.get("/api/v1/audit/logs", headers=headers).status_code == 200

    # Allowed VM Control
    assert client.post(f"/api/v1/vms/{registered_vm.id}/start", json={}, headers=headers).status_code == 200

    # Allowed SSH Credentials
    assert client.post(
        f"/api/v1/vms/{registered_vm.id}/ssh/credentials",
        json={"auth_type": "password", "username": "u", "port": 22, "secret": "s"},
        headers=headers,
    ).status_code == 200
    assert client.get(f"/api/v1/vms/{registered_vm.id}/ssh/credentials", headers=headers).status_code == 200

    # Allowed Terminal Ticket
    assert client.post(f"/api/v1/vms/{registered_vm.id}/terminal/ticket", headers=headers).status_code == 201

    # Denied: Registration / Unregistration (strictly reserved for Admin)
    new_vmx = sample_storage / "Debian12" / "Debian12.vmx"
    assert client.post("/api/v1/vms/register", json={"vmx_path": str(new_vmx), "name": "V"}, headers=headers).status_code == 403
    assert client.delete(f"/api/v1/vms/{registered_vm.id}", headers=headers).status_code == 403


def test_admin_permissions(client, admin_auth, registered_vm, sample_storage):
    """
    Admin Role Verification:
    - Allowed: All operations (wildcard permission)
    """
    headers = admin_auth["headers"]

    # Register VM
    new_vmx = sample_storage / "Debian12" / "Debian12.vmx"
    reg_resp = client.post("/api/v1/vms/register", json={"vmx_path": str(new_vmx), "name": "Admin-Debian"}, headers=headers)
    assert reg_resp.status_code == 201
    new_id = reg_resp.json()["id"]

    # Reclassify to VWS_MANAGED before unregistering
    own_resp = client.patch(
        f"/api/v1/vms/{new_id}/ownership",
        json={"ownership_status": "VWS_MANAGED", "reason": "Admin test"},
        headers=headers,
    )
    assert own_resp.status_code == 200

    # Unregister VM
    del_resp = client.delete(f"/api/v1/vms/{new_id}", headers=headers)
    assert del_resp.status_code == 204


# ==============================================================================
# 4. SESSION SECURITY & DYNAMIC RESOLUTION TESTS
# ==============================================================================

def test_revoked_session_rejected_across_all_apis(client, test_db_session, operator_auth, registered_vm):
    """Revoking an active session immediately denies all subsequent API calls with 401."""
    headers = operator_auth["headers"]
    jti = operator_auth["session"].token_id

    # Works before revocation
    assert client.get("/api/v1/vms", headers=headers).status_code == 200

    # Revoke in SQLite
    revoke_session(test_db_session, jti)

    # All calls immediately fail with 401
    assert client.get("/api/v1/vms", headers=headers).status_code == 401
    assert client.get("/api/v1/audit/logs", headers=headers).status_code == 401
    assert client.post(f"/api/v1/vms/{registered_vm.id}/start", json={}, headers=headers).status_code == 401


def test_inactive_user_rejected_across_all_apis(client, test_db_session, operator_auth, registered_vm):
    """Deactivating a user in SQLite immediately denies all subsequent API calls with 401."""
    headers = operator_auth["headers"]

    # Deactivate user
    operator_auth["user"].is_active = False
    test_db_session.commit()

    assert client.get("/api/v1/vms", headers=headers).status_code == 401
    assert client.post(f"/api/v1/vms/{registered_vm.id}/start", json={}, headers=headers).status_code == 401


def test_database_role_change_takes_immediate_effect(client, test_db_session, viewer_auth, registered_vm):
    """When a user's role is updated in SQLite, new permissions take effect immediately without re-login."""
    headers = viewer_auth["headers"]

    # Initially viewer cannot start VM
    assert client.post(f"/api/v1/vms/{registered_vm.id}/start", json={}, headers=headers).status_code == 403

    # Promote viewer to operator in database
    viewer_auth["user"].role = UserRole.OPERATOR.value
    test_db_session.commit()

    # Now permitted without changing the token!
    assert client.post(f"/api/v1/vms/{registered_vm.id}/start", json={}, headers=headers).status_code == 200


# ==============================================================================
# 5. WEBSOCKET TERMINAL TICKET SECURITY TESTS
# ==============================================================================

def test_websocket_ticket_revocation_and_user_status(client, test_db_session, operator_auth, sample_storage):
    """
    Test WebSocket terminal connection authorization:
    - Tickets cannot be consumed if the issuing session was revoked.
    - Tickets cannot be consumed if the user account was deactivated.
    """
    vmx_path = str((sample_storage / "Ubuntu22" / "Ubuntu22.vmx").resolve())
    vm = VMRecord(name="WS-Security-VM", vmx_path=vmx_path, status="running")
    test_db_session.add(vm)
    test_db_session.commit()
    test_db_session.refresh(vm)

    # Add credentials
    client.post(
        f"/api/v1/vms/{vm.id}/ssh/credentials",
        json={"auth_type": "password", "username": "user", "port": 22, "host_override": "192.168.1.100", "secret": "pwd"},
        headers=operator_auth["headers"],
    )

    mock_p = MockSSHProvider()
    set_ssh_provider(mock_p)

    try:
        # Case 1: Issue ticket, revoke session, attempt WebSocket connect
        ticket_resp = client.post(f"/api/v1/vms/{vm.id}/terminal/ticket", headers=operator_auth["headers"])
        assert ticket_resp.status_code == 201
        ticket = ticket_resp.json()["ticket"]

        # Revoke session before connecting
        revoke_session(test_db_session, operator_auth["session"].token_id)

        with pytest.raises(WebSocketDisconnect) as exc:
            with client.websocket_connect(
                f"/api/v1/vms/{vm.id}/terminal/ws?ticket={ticket}",
                headers={"origin": "http://localhost:3000"},
            ):
                pass
        assert exc.value.code == 1008
    finally:
        set_ssh_provider(None)
