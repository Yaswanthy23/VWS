"""Phase 1 RBAC tests for ai_operator role and installation retry permission fix."""

import pytest

from app.core.auth_context import get_role_permissions
from app.core.password import hash_password
from app.core.token_service import create_access_token
from app.models.domain import UserRole
from app.models.orm import UserRecord
from app.services.session_service import create_session


def _create_user_auth(test_db_session, username: str, role: str):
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
    return {"user": user, "headers": {"Authorization": f"Bearer {token}"}}


def test_role_permission_matrix():
    assert get_role_permissions("ai_operator") == {
        "vm:read",
        "vm:control",
        "vm:create",
        "vm:register",
        "vm:exec",
        "image:read",
        "audit:read",
        "system:read",
    }
    assert get_role_permissions("operator") == {
        "vm:read",
        "vm:control",
        "image:read",
        "audit:read",
        "ssh:credentials:read",
        "ssh:credentials:write",
        "ssh:test",
        "terminal:ticket",
    }
    assert get_role_permissions("viewer") == {
        "vm:read",
        "image:read",
        "audit:read",
    }
    assert get_role_permissions("admin") == {"*"}


@pytest.mark.parametrize("bad_role", ["", "   ", "superadmin", "ai-operator", None])
def test_unknown_roles_fail_closed(bad_role):
    assert get_role_permissions(bad_role) == set()


def test_ai_operator_allowed_and_denied_endpoints(client, test_db_session):
    ai_auth = _create_user_auth(test_db_session, "vws-ai-op-test", UserRole.AI_OPERATOR.value)
    headers = ai_auth["headers"]

    # Allowed read & system diagnostics
    assert client.get("/api/v1/vms", headers=headers).status_code == 200
    assert client.get("/api/v1/images", headers=headers).status_code == 200
    assert client.get("/api/v1/audit/logs", headers=headers).status_code == 200
    assert client.get("/api/v1/system/readiness", headers=headers).status_code == 200
    assert client.get("/api/v1/vms/provision/host-info", headers=headers).status_code == 200

    # Denied admin / destructive / terminal / ssh permissions
    assert client.delete("/api/v1/vms/99999", headers=headers).status_code == 403
    assert client.patch(
        "/api/v1/vms/99999/ownership",
        json={"ownership_status": "VWS_MANAGED"},
        headers=headers,
    ).status_code == 403
    assert client.delete("/api/v1/images/99999", headers=headers).status_code == 403
    assert client.post("/api/v1/vms/99999/terminal/ticket", headers=headers).status_code == 403
    assert client.get("/api/v1/vms/99999/ssh/credentials", headers=headers).status_code == 403
    assert client.post("/api/v1/vms/99999/ssh/test", json={}, headers=headers).status_code == 403


def test_viewer_denied_all_mutations_and_installation_retry(client, viewer_auth):
    headers = viewer_auth["headers"]
    assert client.post("/api/v1/vms/99999/start", json={}, headers=headers).status_code == 403
    assert client.patch("/api/v1/vms/99999/hardware", json={"cpus": 2}, headers=headers).status_code == 403
    assert client.post("/api/v1/vms/register", json={"vmx_path": "C:/dummy.vmx"}, headers=headers).status_code == 403
    assert client.post("/api/v1/vms/99999/installation/retry", headers=headers).status_code == 403


def test_installation_retry_uses_vm_control_permission(client, test_db_session, operator_auth):
    """Regression test: installation retry requires vm:control (not undefined vm:start)."""
    ai_auth = _create_user_auth(test_db_session, "vws-ai-op-retry", UserRole.AI_OPERATOR.value)

    # Both operator and ai_operator have vm:control -> pass RBAC (404 for missing VM, not 403)
    op_resp = client.post("/api/v1/vms/99999/installation/retry", headers=operator_auth["headers"])
    assert op_resp.status_code == 404

    ai_resp = client.post("/api/v1/vms/99999/installation/retry", headers=ai_auth["headers"])
    assert ai_resp.status_code == 404
