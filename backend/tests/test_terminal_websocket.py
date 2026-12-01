import asyncio
import json
import time
import pytest
from starlette.websockets import WebSocketDisconnect
from app.api.deps import set_ssh_provider
from app.core.config import settings
from app.core.terminal_registry import terminal_registry
from app.core.exceptions import AuthorizationError
from tests.test_ssh_provider import MockSSHProvider, MockSSHSession


def test_terminal_ticket_generation(client, sample_storage):
    vmx_path = sample_storage / "Ubuntu22" / "Ubuntu22.vmx"
    reg_resp = client.post(
        "/api/v1/vms/register",
        json={"vmx_path": str(vmx_path), "name": "Terminal-Ticket-VM"},
    )
    vm_id = reg_resp.json()["id"]

    # Ticket without credentials fails
    fail_resp = client.post(f"/api/v1/vms/{vm_id}/terminal/ticket")
    assert fail_resp.status_code == 404

    # Save credentials
    client.post(
        f"/api/v1/vms/{vm_id}/ssh/credentials",
        json={"auth_type": "password", "username": "user", "port": 22, "host_override": "192.168.10.50", "secret": "pwd"},
    )

    # Now ticket succeeds
    ticket_resp = client.post(f"/api/v1/vms/{vm_id}/terminal/ticket")
    assert ticket_resp.status_code == 201
    ticket_data = ticket_resp.json()
    assert "ticket" in ticket_data
    assert ticket_data["expires_in_seconds"] > 0
    assert f"/api/v1/vms/{vm_id}/terminal/ws?ticket=" in ticket_data["websocket_url"]


def test_terminal_websocket_invalid_or_expired_ticket(client, sample_storage):
    vmx_path = sample_storage / "Ubuntu22" / "Ubuntu22.vmx"
    reg_resp = client.post(
        "/api/v1/vms/register",
        json={"vmx_path": str(vmx_path), "name": "Invalid-Ticket-VM"},
    )
    vm_id = reg_resp.json()["id"]

    # Connecting with non-existent ticket must be closed with 1008
    with pytest.raises(WebSocketDisconnect) as exc_info:
        with client.websocket_connect(f"/api/v1/vms/{vm_id}/terminal/ws?ticket=non_existent_ticket_12345"):
            pass
    assert exc_info.value.code == 1008


def test_terminal_ticket_ttl_expiration(client, sample_storage, monkeypatch):
    monkeypatch.setattr(settings, "TERMINAL_TICKET_TTL_SECONDS", 0.1)

    vmx_path = sample_storage / "Ubuntu22" / "Ubuntu22.vmx"
    reg_resp = client.post(
        "/api/v1/vms/register",
        json={"vmx_path": str(vmx_path), "name": "TTL-VM"},
    )
    vm_id = reg_resp.json()["id"]

    client.post(
        f"/api/v1/vms/{vm_id}/ssh/credentials",
        json={"auth_type": "password", "username": "user", "port": 22, "host_override": "192.168.10.50", "secret": "pwd"},
    )

    ticket_resp = client.post(f"/api/v1/vms/{vm_id}/terminal/ticket")
    ticket = ticket_resp.json()["ticket"]

    # Wait for TTL to expire
    time.sleep(0.15)

    with pytest.raises(WebSocketDisconnect) as exc_info:
        with client.websocket_connect(f"/api/v1/vms/{vm_id}/terminal/ws?ticket={ticket}"):
            pass
    assert exc_info.value.code == 1008


def test_terminal_ticket_user_and_vm_binding(client, operator_auth, sample_storage):
    # VM 1
    vmx_path_1 = sample_storage / "Ubuntu22" / "Ubuntu22.vmx"
    r1 = client.post("/api/v1/vms/register", json={"vmx_path": str(vmx_path_1), "name": "VM-1"})
    vm_id_1 = r1.json()["id"]
    client.post(
        f"/api/v1/vms/{vm_id_1}/ssh/credentials",
        json={"auth_type": "password", "username": "user", "port": 22, "host_override": "192.168.10.50", "secret": "pwd"},
    )

    # VM 2
    vmx_path_2 = sample_storage / "Debian12" / "Debian12.vmx"
    r2 = client.post("/api/v1/vms/register", json={"vmx_path": str(vmx_path_2), "name": "VM-2"})
    vm_id_2 = r2.json()["id"]
    client.post(
        f"/api/v1/vms/{vm_id_2}/ssh/credentials",
        json={"auth_type": "password", "username": "user", "port": 22, "host_override": "192.168.10.51", "secret": "pwd"},
    )

    mock_p = MockSSHProvider(mode="success")
    set_ssh_provider(mock_p)

    try:
        # Issue ticket for VM 1 under operator user
        headers_op = operator_auth["headers"]
        ticket_resp = client.post(f"/api/v1/vms/{vm_id_1}/terminal/ticket", headers=headers_op)
        ticket = ticket_resp.json()["ticket"]

        # Attack 1: Attempt to consume VM-1's ticket against VM-2 -> rejected with 1008
        with pytest.raises(WebSocketDisconnect) as exc1:
            with client.websocket_connect(
                f"/api/v1/vms/{vm_id_2}/terminal/ws?ticket={ticket}",
                headers={"origin": "http://localhost:3000"},
            ):
                pass
        assert exc1.value.code == 1008

        # Attack 2: Attempt to consume ticket as a different user -> rejected with 1008
        with pytest.raises(WebSocketDisconnect) as exc2:
            with client.websocket_connect(
                f"/api/v1/vms/{vm_id_1}/terminal/ws?ticket={ticket}&user_id=attacker_user",
                headers={"origin": "http://localhost:3000"},
            ):
                pass
        assert exc2.value.code == 1008

        # Legit connection matching user and VM succeeds
        t_legit = client.post(f"/api/v1/vms/{vm_id_1}/terminal/ticket", headers=headers_op).json()["ticket"]
        with client.websocket_connect(
            f"/api/v1/vms/{vm_id_1}/terminal/ws?ticket={t_legit}&user_id={operator_auth['user'].id}",
            headers={"origin": "http://localhost:3000"},
        ) as ws:
            pass

    finally:
        set_ssh_provider(None)


def test_terminal_websocket_origin_validation(client, sample_storage):
    vmx_path = sample_storage / "Ubuntu22" / "Ubuntu22.vmx"
    reg_resp = client.post(
        "/api/v1/vms/register",
        json={"vmx_path": str(vmx_path), "name": "Origin-VM"},
    )
    vm_id = reg_resp.json()["id"]

    client.post(
        f"/api/v1/vms/{vm_id}/ssh/credentials",
        json={"auth_type": "password", "username": "user", "port": 22, "host_override": "192.168.10.50", "secret": "pwd"},
    )

    ticket_resp = client.post(f"/api/v1/vms/{vm_id}/terminal/ticket")
    ticket = ticket_resp.json()["ticket"]

    # Disallowed origin -> rejected with 1008
    with pytest.raises(WebSocketDisconnect) as exc_info:
        with client.websocket_connect(
            f"/api/v1/vms/{vm_id}/terminal/ws?ticket={ticket}",
            headers={"origin": "http://malicious-website.com"},
        ):
            pass
    assert exc_info.value.code == 1008


def test_terminal_websocket_single_use_enforcement(client, sample_storage):
    vmx_path = sample_storage / "Ubuntu22" / "Ubuntu22.vmx"
    reg_resp = client.post(
        "/api/v1/vms/register",
        json={"vmx_path": str(vmx_path), "name": "SingleUse-VM"},
    )
    vm_id = reg_resp.json()["id"]

    client.post(
        f"/api/v1/vms/{vm_id}/ssh/credentials",
        json={"auth_type": "password", "username": "user", "port": 22, "host_override": "192.168.10.50", "secret": "pwd"},
    )

    mock_p = MockSSHProvider(mode="success")
    set_ssh_provider(mock_p)

    try:
        ticket_resp = client.post(f"/api/v1/vms/{vm_id}/terminal/ticket")
        ticket = ticket_resp.json()["ticket"]

        with client.websocket_connect(
            f"/api/v1/vms/{vm_id}/terminal/ws?ticket={ticket}",
            headers={"origin": "http://localhost:3000"},
        ) as ws:
            pass

        # Second connection attempt with SAME ticket must fail (ticket was already consumed)
        with pytest.raises(WebSocketDisconnect) as exc_info:
            with client.websocket_connect(
                f"/api/v1/vms/{vm_id}/terminal/ws?ticket={ticket}",
                headers={"origin": "http://localhost:3000"},
            ):
                pass
        assert exc_info.value.code == 1008
    finally:
        set_ssh_provider(None)


def test_terminal_websocket_streaming_resize_and_cleanup(client, sample_storage):
    vmx_path = sample_storage / "Ubuntu22" / "Ubuntu22.vmx"
    reg_resp = client.post(
        "/api/v1/vms/register",
        json={"vmx_path": str(vmx_path), "name": "Streaming-VM"},
    )
    vm_id = reg_resp.json()["id"]

    client.post(
        f"/api/v1/vms/{vm_id}/ssh/credentials",
        json={"auth_type": "password", "username": "user", "port": 22, "host_override": "192.168.10.50", "secret": "pwd"},
    )

    mock_p = MockSSHProvider(mode="success")
    set_ssh_provider(mock_p)

    try:
        ticket_resp = client.post(f"/api/v1/vms/{vm_id}/terminal/ticket")
        ticket = ticket_resp.json()["ticket"]

        with client.websocket_connect(
            f"/api/v1/vms/{vm_id}/terminal/ws?ticket={ticket}",
            headers={"origin": "http://localhost:3000"},
        ) as ws:
            session = mock_p.last_session
            assert session is not None
            assert not session.is_closed

            # 1. Resize message
            ws.send_text(json.dumps({"action": "resize", "cols": 120, "rows": 40}))
            ws.send_text(json.dumps({"action": "ping"}))
            pong = json.loads(ws.receive_text())
            assert pong == {"action": "pong"}
            assert session.terminal_size == (120, 40)

            # 2. Input bytes
            ws.send_bytes(b"echo 'hello'\n")
            ws.send_text(json.dumps({"action": "ping"}))
            assert json.loads(ws.receive_text()) == {"action": "pong"}
            assert b"echo 'hello'\n" in session.written_data

            # 3. Output bytes
            session.read_queue.put_nowait(b"hello\r\n$ ")
            recv_bytes = ws.receive_bytes()
            assert recv_bytes == b"hello\r\n$ "

        # Clean shutdown and unregister
        closed = False
        for _ in range(20):
            if session.is_closed:
                closed = True
                break
            time.sleep(0.05)
        assert closed, "SSH session was not closed upon WebSocket disconnect"

        audit_resp = client.get("/api/v1/audit/logs")
        actions = [e["action"] for e in audit_resp.json()]
        assert "SSH_TERMINAL_SESSION_START" in actions
        assert "SSH_TERMINAL_SESSION_END" in actions

    finally:
        set_ssh_provider(None)


def test_terminal_concurrency_limit_per_vm(client, sample_storage, monkeypatch):
    monkeypatch.setattr(settings, "TERMINAL_MAX_SESSIONS_PER_VM", 1)

    vmx_path = sample_storage / "Ubuntu22" / "Ubuntu22.vmx"
    reg_resp = client.post(
        "/api/v1/vms/register",
        json={"vmx_path": str(vmx_path), "name": "Limit-VM"},
    )
    vm_id = reg_resp.json()["id"]

    client.post(
        f"/api/v1/vms/{vm_id}/ssh/credentials",
        json={"auth_type": "password", "username": "user", "port": 22, "host_override": "192.168.10.50", "secret": "pwd"},
    )

    mock_p = MockSSHProvider(mode="success")
    set_ssh_provider(mock_p)

    try:
        t1_resp = client.post(f"/api/v1/vms/{vm_id}/terminal/ticket")
        assert t1_resp.status_code == 201
        t1 = t1_resp.json()["ticket"]

        with client.websocket_connect(
            f"/api/v1/vms/{vm_id}/terminal/ws?ticket={t1}",
            headers={"origin": "http://localhost:3000"},
        ):
            # Session 1 is active on this VM. Attempting to get another ticket exceeds limit
            t2_resp = client.post(f"/api/v1/vms/{vm_id}/terminal/ticket")
            assert t2_resp.status_code == 409
            assert "Maximum concurrent terminal sessions" in t2_resp.json()["message"]

    finally:
        set_ssh_provider(None)


def test_terminal_concurrency_limit_per_user(client, operator_auth, sample_storage, monkeypatch):
    monkeypatch.setattr(settings, "TERMINAL_MAX_SESSIONS_PER_USER", 1)
    monkeypatch.setattr(settings, "TERMINAL_MAX_SESSIONS_PER_VM", 5)

    vmx_path = sample_storage / "Ubuntu22" / "Ubuntu22.vmx"
    reg_resp = client.post(
        "/api/v1/vms/register",
        json={"vmx_path": str(vmx_path), "name": "User-Limit-VM"},
    )
    vm_id = reg_resp.json()["id"]

    client.post(
        f"/api/v1/vms/{vm_id}/ssh/credentials",
        json={"auth_type": "password", "username": "user", "port": 22, "host_override": "192.168.10.50", "secret": "pwd"},
    )

    mock_p = MockSSHProvider(mode="success")
    set_ssh_provider(mock_p)

    try:
        user_headers = operator_auth["headers"]
        t1_resp = client.post(f"/api/v1/vms/{vm_id}/terminal/ticket", headers=user_headers)
        assert t1_resp.status_code == 201
        t1 = t1_resp.json()["ticket"]

        with client.websocket_connect(
            f"/api/v1/vms/{vm_id}/terminal/ws?ticket={t1}",
            headers={"origin": "http://localhost:3000"},
        ):
            # User already has 1 active session. Second ticket for same user rejected with 409
            t2_resp = client.post(f"/api/v1/vms/{vm_id}/terminal/ticket", headers=user_headers)
            assert t2_resp.status_code == 409
            assert f"reached for user '{operator_auth['user'].id}'" in t2_resp.json()["message"]

    finally:
        set_ssh_provider(None)


@pytest.mark.asyncio
async def test_session_user_isolation():
    # User B cannot terminate User A's active session
    session = MockSSHSession()
    active_session = await terminal_registry.register_session(
        session_id="session-user-a",
        vm_id=1,
        user_id="user-a",
        client_ip="127.0.0.1",
        ssh_session=session,
    )
    try:
        # Non-admin user-b cannot terminate user-a's session
        with pytest.raises(AuthorizationError, match="not authorized to terminate"):
            await terminal_registry.unregister_session("session-user-a", requesting_user_id="user-b", is_admin=False)

        # Owner can terminate
        unreg = await terminal_registry.unregister_session("session-user-a", requesting_user_id="user-a", is_admin=False)
        assert unreg is not None
        assert session.is_closed
    finally:
        await terminal_registry.close_all()
