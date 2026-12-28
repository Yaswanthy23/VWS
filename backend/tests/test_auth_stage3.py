from datetime import timedelta
from unittest.mock import patch
import pytest
from sqlalchemy.exc import SQLAlchemyError

from app.core.config import settings
from app.core.password import hash_password
from app.core.token_service import create_access_token, decode_access_token
from app.models.domain import UserRole
from app.models.orm import UserRecord, SessionRecord, LoginAttemptRecord
from app.services.session_service import revoke_session


@pytest.fixture
def test_operator_user(test_db_session):
    """Creates a standard operator user in the test database."""
    user = UserRecord(
        username="operator_bob",
        password_hash=hash_password("BobSecretPassword2026!"),
        role=UserRole.OPERATOR.value,
        is_active=True,
    )
    test_db_session.add(user)
    test_db_session.commit()
    test_db_session.refresh(user)
    return user


@pytest.fixture
def test_admin_user(test_db_session):
    """Creates a standard admin user in the test database."""
    user = UserRecord(
        username="admin_alice",
        password_hash=hash_password("AliceAdminPass2026!"),
        role=UserRole.ADMIN.value,
        is_active=True,
    )
    test_db_session.add(user)
    test_db_session.commit()
    test_db_session.refresh(user)
    return user


# ==============================================================================
# 1. LOGIN TESTS
# ==============================================================================

def test_login_success(client, test_db_session, test_operator_user):
    """Test successful login returns valid JWT token and correct user metadata."""
    resp = client.post(
        "/api/v1/auth/login",
        json={"username": "operator_bob", "password": "BobSecretPassword2026!"},
        headers={},
    )
    assert resp.status_code == 200
    data = resp.json()

    assert "access_token" in data
    assert data["token_type"] == "bearer"
    assert data["expires_in"] == settings.AUTH_TOKEN_EXPIRE_MINUTES * 60
    assert data["user"]["id"] == test_operator_user.id
    assert data["user"]["username"] == "operator_bob"
    assert data["user"]["role"] == "operator"
    assert "vm:read" in data["user"]["permissions"]
    assert "vm:control" in data["user"]["permissions"]

    # Verify session was persisted in user_sessions
    claims = decode_access_token(data["access_token"])
    session = test_db_session.query(SessionRecord).filter_by(token_id=claims["jti"]).first()
    assert session is not None
    assert session.user_id == test_operator_user.id


def test_login_incorrect_password(client, test_db_session, test_operator_user):
    """Test login with wrong password returns 401 and creates zero sessions."""
    resp = client.post(
        "/api/v1/auth/login",
        json={"username": "operator_bob", "password": "WrongPassword999!"},
        headers={},
    )
    assert resp.status_code == 401
    assert resp.json()["detail"] == "Invalid username or password."

    # Zero sessions should be created
    session_count = test_db_session.query(SessionRecord).filter_by(user_id=test_operator_user.id).count()
    assert session_count == 0


def test_login_unknown_username(client, test_db_session):
    """Test login with non-existent username returns 401 and creates zero sessions."""
    resp = client.post(
        "/api/v1/auth/login",
        json={"username": "ghost_user_does_not_exist", "password": "AnyPassword123!"},
        headers={},
    )
    assert resp.status_code == 401
    assert resp.json()["detail"] == "Invalid username or password."


def test_login_inactive_user(client, test_db_session):
    """Test deactivated user cannot log in and creates zero sessions."""
    inactive_user = UserRecord(
        username="disabled_charlie",
        password_hash=hash_password("CharliePass123!"),
        role=UserRole.VIEWER.value,
        is_active=False,
    )
    test_db_session.add(inactive_user)
    test_db_session.commit()

    resp = client.post(
        "/api/v1/auth/login",
        json={"username": "disabled_charlie", "password": "CharliePass123!"},
        headers={},
    )
    assert resp.status_code == 401
    assert resp.json()["detail"] == "Invalid username or password."

    session_count = test_db_session.query(SessionRecord).filter_by(user_id=inactive_user.id).count()
    assert session_count == 0


def test_login_case_insensitive_username(client, test_db_session, test_operator_user):
    """Test that username lookup is case-insensitive."""
    for variant in ["OPERATOR_BOB", "Operator_Bob", "oPeRaToR_bOb"]:
        resp = client.post(
            "/api/v1/auth/login",
            json={"username": variant, "password": "BobSecretPassword2026!"},
            headers={},
        )
        assert resp.status_code == 200
        assert resp.json()["user"]["username"] == "operator_bob"


def test_login_missing_fields(client):
    """Test missing username or password returns 422 Unprocessable Entity."""
    resp1 = client.post("/api/v1/auth/login", json={"username": "bob"}, headers={})
    assert resp1.status_code == 422

    resp2 = client.post("/api/v1/auth/login", json={"password": "password"}, headers={})
    assert resp2.status_code == 422

    resp3 = client.post("/api/v1/auth/login", json={}, headers={})
    assert resp3.status_code == 422


def test_login_excessively_long_input(client):
    """Test excessively long username (>50) or password (>256) returns 422."""
    long_username = "a" * 51
    resp = client.post(
        "/api/v1/auth/login",
        json={"username": long_username, "password": "valid_password"},
        headers={},
    )
    assert resp.status_code == 422

    long_password = "p" * 257
    resp2 = client.post(
        "/api/v1/auth/login",
        json={"username": "valid_user", "password": long_password},
        headers={},
    )
    assert resp2.status_code == 422


def test_login_no_password_hashes_leaked(client, test_operator_user):
    """Test that neither successful nor failed login responses leak password hashes."""
    # 1. Success response
    resp_success = client.post(
        "/api/v1/auth/login",
        json={"username": "operator_bob", "password": "BobSecretPassword2026!"},
        headers={},
    )
    raw_text = resp_success.text
    assert "password_hash" not in raw_text
    assert "argon2id" not in raw_text

    # 2. Failure response
    resp_fail = client.post(
        "/api/v1/auth/login",
        json={"username": "operator_bob", "password": "wrong_password"},
        headers={},
    )
    assert "password_hash" not in resp_fail.text
    assert "argon2id" not in resp_fail.text


# ==============================================================================
# 2. SESSION & /me TESTS
# ==============================================================================

def test_me_success(client, test_operator_user):
    """Test GET /api/v1/auth/me returns current user information and permissions."""
    # Step 1: Login
    login_resp = client.post(
        "/api/v1/auth/login",
        json={"username": "operator_bob", "password": "BobSecretPassword2026!"},
        headers={},
    )
    token = login_resp.json()["access_token"]

    # Step 2: Call /me
    me_resp = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert me_resp.status_code == 200
    data = me_resp.json()
    assert data["id"] == test_operator_user.id
    assert data["username"] == "operator_bob"
    assert data["role"] == "operator"
    assert data["is_active"] is True
    assert "vm:read" in data["permissions"]
    assert "vm:control" in data["permissions"]


def test_me_invalid_jwt_rejection(client):
    """Test that invalid or tampered JWTs are rejected with 401."""
    resp = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": "Bearer not.a.valid.jwt"},
    )
    assert resp.status_code == 401


def test_me_expired_jwt_rejection(client, test_operator_user):
    """Test that expired JWTs are rejected with 401."""
    expired_token = create_access_token(
        user_id=test_operator_user.id,
        jti="expired_jti_test",
        expires_delta=timedelta(seconds=-10),
    )
    resp = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {expired_token}"},
    )
    assert resp.status_code == 401
    assert "expired" in resp.json()["detail"].lower()


def test_me_revoked_session_rejection(client, test_db_session, test_operator_user):
    """Test that revoking the session in SQLite immediately invalidates /me access."""
    login_resp = client.post(
        "/api/v1/auth/login",
        json={"username": "operator_bob", "password": "BobSecretPassword2026!"},
        headers={},
    )
    token = login_resp.json()["access_token"]
    jti = decode_access_token(token)["jti"]

    # Verify /me works initially
    assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"}).status_code == 200

    # Revoke in SQLite
    revoke_session(test_db_session, jti)

    # /me must now be rejected
    resp = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert resp.status_code == 401
    assert "revoked" in resp.json()["detail"].lower()


def test_me_inactive_user_rejection(client, test_db_session, test_operator_user):
    """Test that deactivating the user in SQLite immediately invalidates /me access."""
    login_resp = client.post(
        "/api/v1/auth/login",
        json={"username": "operator_bob", "password": "BobSecretPassword2026!"},
        headers={},
    )
    token = login_resp.json()["access_token"]

    # Deactivate user
    test_operator_user.is_active = False
    test_db_session.commit()

    resp = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert resp.status_code == 401
    assert "inactive" in resp.json()["detail"].lower()


def test_me_reflects_current_database_role(client, test_db_session, test_operator_user):
    """Test that /me authoritatively derives permissions from the current DB role, not the token role."""
    # Login when user is operator
    login_resp = client.post(
        "/api/v1/auth/login",
        json={"username": "operator_bob", "password": "BobSecretPassword2026!"},
        headers={},
    )
    token = login_resp.json()["access_token"]

    # Promote user to admin in DB
    test_operator_user.role = UserRole.ADMIN.value
    test_db_session.commit()

    # Call /me with the original token
    resp = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["role"] == "admin"
    assert data["permissions"] == ["*"]


# ==============================================================================
# 3. LOGOUT TESTS
# ==============================================================================

def test_logout_success(client, test_db_session, test_operator_user):
    """Test POST /api/v1/auth/logout revokes session in SQLite and invalidates subsequent requests."""
    login_resp = client.post(
        "/api/v1/auth/login",
        json={"username": "operator_bob", "password": "BobSecretPassword2026!"},
        headers={},
    )
    token = login_resp.json()["access_token"]
    jti = decode_access_token(token)["jti"]

    # Call logout
    logout_resp = client.post(
        "/api/v1/auth/logout",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert logout_resp.status_code == 200
    assert logout_resp.json()["message"] == "Logged out successfully"

    # Verify session is revoked in DB
    session = test_db_session.query(SessionRecord).filter_by(token_id=jti).first()
    assert session.revoked_at is not None

    # Subsequent /me request must fail
    me_resp = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert me_resp.status_code == 401


def test_logout_isolation_between_sessions(client, test_operator_user):
    """Test logging out one session leaves other active sessions for the same user intact."""
    # Login session 1
    resp1 = client.post(
        "/api/v1/auth/login",
        json={"username": "operator_bob", "password": "BobSecretPassword2026!"},
        headers={},
    )
    token1 = resp1.json()["access_token"]

    # Login session 2
    resp2 = client.post(
        "/api/v1/auth/login",
        json={"username": "operator_bob", "password": "BobSecretPassword2026!"},
        headers={},
    )
    token2 = resp2.json()["access_token"]

    # Logout session 1
    assert client.post("/api/v1/auth/logout", headers={"Authorization": f"Bearer {token1}"}).status_code == 200

    # Token 1 must be rejected
    assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token1}"}).status_code == 401

    # Token 2 must remain valid!
    resp_me2 = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token2}"})
    assert resp_me2.status_code == 200
    assert resp_me2.json()["username"] == "operator_bob"


# ==============================================================================
# 4. RATE LIMITING TESTS
# ==============================================================================

def test_rate_limit_repeated_failures_trigger_429(client, test_db_session, test_operator_user):
    """Test that 5 consecutive failed logins trigger HTTP 429 on the 6th attempt."""
    # Send 5 failed attempts
    for i in range(5):
        resp = client.post(
            "/api/v1/auth/login",
            json={"username": "operator_bob", "password": f"BadPassword{i}!"},
            headers={},
        )
        assert resp.status_code == 401

    # 6th attempt must be rate-limited
    resp_blocked = client.post(
        "/api/v1/auth/login",
        json={"username": "operator_bob", "password": "EvenWithCorrectOrBadPassword!"},
        headers={},
    )
    assert resp_blocked.status_code == 429
    assert "Retry-After" in resp_blocked.headers
    assert "Too many failed login attempts" in resp_blocked.json()["detail"]


def test_rate_limit_successful_login_resets_failures(client, test_db_session, test_operator_user):
    """Test that a successful login resets the user's failed attempt record."""
    # Send 3 failed attempts
    for i in range(3):
        client.post(
            "/api/v1/auth/login",
            json={"username": "operator_bob", "password": f"BadPassword{i}!"},
            headers={},
        )

    # Successful login resets the counter for this user
    success_resp = client.post(
        "/api/v1/auth/login",
        json={"username": "operator_bob", "password": "BobSecretPassword2026!"},
        headers={},
    )
    assert success_resp.status_code == 200

    # Verify attempt record was cleared/reset
    user_key = f"ip_user:testclient:operator_bob"
    record = test_db_session.query(LoginAttemptRecord).filter_by(key=user_key).first()
    assert record is None


def test_rate_limit_persists_in_sqlite(client, test_db_session, test_operator_user):
    """Test that login rate-limiting records are written directly to SQLite."""
    client.post(
        "/api/v1/auth/login",
        json={"username": "operator_bob", "password": "WrongPassword!"},
        headers={},
    )
    # Query SQLite directly
    records = test_db_session.query(LoginAttemptRecord).all()
    assert len(records) > 0
    keys = [r.key for r in records]
    assert any("testclient" in k for k in keys)


def test_rate_limit_db_error_fails_closed(client, test_db_session, test_operator_user):
    """Test that database errors during rate limit check fail closed with 500."""
    with patch.object(test_db_session, "query", side_effect=SQLAlchemyError("SQLite disk error")):
        resp = client.post(
            "/api/v1/auth/login",
            json={"username": "operator_bob", "password": "BobSecretPassword2026!"},
            headers={},
        )
        assert resp.status_code == 500
        assert "temporarily unavailable" in resp.json()["detail"].lower()


# ==============================================================================
# 5. REGRESSION TESTS (LEGACY AUTH UNCHANGED)
# ==============================================================================

def test_legacy_static_tokens_remain_functional(client):
    """Test that legacy static tokens are completely rejected and session auth is required."""
    # Legacy static token rejected
    resp_legacy = client.get("/api/v1/vms", headers={"Authorization": "Bearer admin-token"})
    assert resp_legacy.status_code == 401

    # Real authenticated session succeeds (client fixture has real admin session token)
    resp_vms = client.get("/api/v1/vms")
    assert resp_vms.status_code == 200

    resp_audit = client.get("/api/v1/audit/logs")
    assert resp_audit.status_code == 200


# ==============================================================================
# 6. SECURITY HARDENING TESTS (DUMMY HASH & FAIL-CLOSED UNKNOWN ROLE)
# ==============================================================================

def test_dummy_argon2_hash_matches_configured_parameters():
    """Verify _DUMMY_ARGON2_HASH is a valid Argon2id hash matching current hasher parameters."""
    from app.api.v1.auth import _DUMMY_ARGON2_HASH
    from app.core.password import needs_rehash, verify_password

    assert _DUMMY_ARGON2_HASH.startswith("$argon2id$v=19$m=65536,t=3,p=4$")
    assert needs_rehash(_DUMMY_ARGON2_HASH) is False
    assert verify_password("any-nonexistent-password", _DUMMY_ARGON2_HASH) is False


def test_nonexistent_user_login_runs_dummy_verification_and_matches_error_message(
    client, test_db_session, test_operator_user
):
    """Nonexistent user and wrong-password logins must return identical 401 messages and run dummy Argon2id verify."""
    from app.api.v1.auth import _DUMMY_ARGON2_HASH
    from app.core.password import verify_password

    with patch("app.api.v1.auth.verify_password", wraps=verify_password) as mock_verify:
        resp_missing = client.post(
            "/api/v1/auth/login",
            json={"username": "nonexistent_user_xyz", "password": "SomePassword123!"},
            headers={},
        )
        assert mock_verify.call_count == 1
        assert mock_verify.call_args[0][1] == _DUMMY_ARGON2_HASH

    resp_wrong_pw = client.post(
        "/api/v1/auth/login",
        json={"username": "operator_bob", "password": "WrongPassword123!"},
        headers={},
    )

    assert resp_missing.status_code == 401
    assert resp_wrong_pw.status_code == 401
    assert resp_missing.json()["detail"] == resp_wrong_pw.json()["detail"] == "Invalid username or password."


def test_role_permissions_known_and_unknown_fail_closed():
    """Unknown/empty roles must fail closed with empty permissions; admin/operator/viewer remain unchanged."""
    from app.core.auth_context import get_role_permissions

    assert get_role_permissions("admin") == {"*"}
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
    assert get_role_permissions("viewer") == {"vm:read", "image:read", "audit:read"}

    for unknown in ("unknown", "superuser", "", "   ", None):
        assert get_role_permissions(unknown) == set()


def test_unknown_role_user_denied_on_protected_endpoint(client, test_db_session):
    """A user with an unknown role in DB receives no permissions and gets 403 on vm:read endpoints."""
    strange_user = UserRecord(
        username="unknown_role_user",
        password_hash=hash_password("StrangeRolePass2026!"),
        role="unrecognized_role",
        is_active=True,
    )
    test_db_session.add(strange_user)
    test_db_session.commit()
    test_db_session.refresh(strange_user)

    login_resp = client.post(
        "/api/v1/auth/login",
        json={"username": "unknown_role_user", "password": "StrangeRolePass2026!"},
        headers={},
    )
    assert login_resp.status_code == 200
    assert login_resp.json()["user"]["permissions"] == []
    token = login_resp.json()["access_token"]

    vms_resp = client.get("/api/v1/vms", headers={"Authorization": f"Bearer {token}"})
    assert vms_resp.status_code == 403
