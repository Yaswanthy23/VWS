"""Phase A tests for OAuth 2.1 Authorization Code + PKCE (S256) backend endpoints."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import hashlib
import secrets

import pytest

from app.core.password import hash_password
from app.core.token_service import create_access_token
from app.models.domain import UserRole
from app.models.orm import AuditLogRecord, MCPAuthCodeRecord, UserRecord
from app.services.mcp_oauth_service import MCP_OAUTH_CLIENT_ID, compute_s256_challenge
from app.services.session_service import create_session


def _create_user_with_cookie_and_headers(test_db_session, username: str, role: str):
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
    return user, token, {"Authorization": f"Bearer {token}"}


def _make_pkce_pair():
    verifier = secrets.token_urlsafe(48)
    challenge = compute_s256_challenge(verifier)
    return verifier, challenge


def test_oauth_metadata_endpoints(client):
    r1 = client.get("/.well-known/oauth-protected-resource")
    assert r1.status_code == 200
    d1 = r1.json()
    assert d1["resource"].endswith("/mcp")
    assert "header" in d1["bearer_methods_supported"]

    r2 = client.get("/.well-known/oauth-authorization-server")
    assert r2.status_code == 200
    d2 = r2.json()
    assert d2["code_challenge_methods_supported"] == ["S256"]
    assert d2["grant_types_supported"] == ["authorization_code", "refresh_token"]
    assert d2["token_endpoint"].endswith("/api/v1/auth/mcp/token")


def test_successful_authorization_pkce_exchange_and_logout_revocation(client, test_db_session):
    user, _, headers = _create_user_with_cookie_and_headers(
        test_db_session, "ai-oauth-user", UserRole.AI_OPERATOR.value
    )
    verifier, challenge = _make_pkce_pair()
    state = "state-csrf-12345678"
    redirect_uri = "http://127.0.0.1:51234/callback"

    auth_resp = client.post(
        "/api/v1/auth/mcp/authorize",
        json={
            "client_id": MCP_OAUTH_CLIENT_ID,
            "redirect_uri": redirect_uri,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": state,
            "consent": True,
        },
        headers=headers,
    )
    assert auth_resp.status_code == 200
    auth_data = auth_resp.json()
    raw_code = auth_data["code"]
    assert auth_data["state"] == state
    assert auth_data["expires_in"] == 60
    assert auth_data["redirect_to"].startswith(f"{redirect_uri}?")

    # Verify only hashed code is stored in SQLite (never raw code)
    expected_hash = hashlib.sha256(raw_code.encode("utf-8")).hexdigest()
    rec = test_db_session.query(MCPAuthCodeRecord).filter_by(code_hash=expected_hash).first()
    assert rec is not None
    assert rec.user_id == user.id
    assert rec.used_at is None
    assert test_db_session.query(MCPAuthCodeRecord).filter_by(code_hash=raw_code).first() is None

    # Exchange code + verifier for JWT
    tok_resp = client.post(
        "/api/v1/auth/mcp/token",
        json={
            "grant_type": "authorization_code",
            "client_id": MCP_OAUTH_CLIENT_ID,
            "code": raw_code,
            "code_verifier": verifier,
            "redirect_uri": redirect_uri,
        },
    )
    assert tok_resp.status_code == 200
    tok_data = tok_resp.json()
    jwt_token = tok_data["access_token"]
    assert tok_data["token_type"] == "bearer"
    assert tok_data["user"]["role"] == "ai_operator"
    assert "vm:exec" in tok_data["user"]["permissions"]

    # Issued JWT works on protected endpoints
    me_resp = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {jwt_token}"})
    assert me_resp.status_code == 200

    # Logout revokes the issued session immediately
    logout_resp = client.post("/api/v1/auth/logout", headers={"Authorization": f"Bearer {jwt_token}"})
    assert logout_resp.status_code == 200
    assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {jwt_token}"}).status_code == 401

    # Secret redaction: audit logs never contain raw code, verifier, or JWT
    audits = test_db_session.query(AuditLogRecord).order_by(AuditLogRecord.id.desc()).limit(5).all()
    for a in audits:
        blob = f"{a.details or ''} {a.error_message or ''}"
        assert raw_code not in blob
        assert verifier not in blob
        assert jwt_token not in blob


def test_replay_and_invalid_verifier_rejected(client, test_db_session):
    _, _, headers = _create_user_with_cookie_and_headers(
        test_db_session, "ai-oauth-replay", UserRole.AI_OPERATOR.value
    )
    verifier, challenge = _make_pkce_pair()
    redirect_uri = "http://127.0.0.1:51235/callback"

    # 1. Invalid verifier consumes the code and rejects with 401
    r1 = client.post(
        "/api/v1/auth/mcp/authorize",
        json={
            "client_id": MCP_OAUTH_CLIENT_ID,
            "redirect_uri": redirect_uri,
            "code_challenge": challenge,
            "state": "state-11111111",
            "consent": True,
        },
        headers=headers,
    )
    code1 = r1.json()["code"]

    bad_tok = client.post(
        "/api/v1/auth/mcp/token",
        json={
            "client_id": MCP_OAUTH_CLIENT_ID,
            "code": code1,
            "code_verifier": secrets.token_urlsafe(48),
            "redirect_uri": redirect_uri,
        },
    )
    assert bad_tok.status_code == 401

    # Even with the right verifier afterward, code1 is already consumed (single-use)
    retry_tok = client.post(
        "/api/v1/auth/mcp/token",
        json={
            "client_id": MCP_OAUTH_CLIENT_ID,
            "code": code1,
            "code_verifier": verifier,
            "redirect_uri": redirect_uri,
        },
    )
    assert retry_tok.status_code == 401

    # 2. Valid exchange followed by replay -> 401
    r2 = client.post(
        "/api/v1/auth/mcp/authorize",
        json={
            "client_id": MCP_OAUTH_CLIENT_ID,
            "redirect_uri": redirect_uri,
            "code_challenge": challenge,
            "state": "state-22222222",
            "consent": True,
        },
        headers=headers,
    )
    code2 = r2.json()["code"]
    ok_tok = client.post(
        "/api/v1/auth/mcp/token",
        json={
            "client_id": MCP_OAUTH_CLIENT_ID,
            "code": code2,
            "code_verifier": verifier,
            "redirect_uri": redirect_uri,
        },
    )
    assert ok_tok.status_code == 200

    replay = client.post(
        "/api/v1/auth/mcp/token",
        json={
            "client_id": MCP_OAUTH_CLIENT_ID,
            "code": code2,
            "code_verifier": verifier,
            "redirect_uri": redirect_uri,
        },
    )
    assert replay.status_code == 401


def test_expired_code_and_deactivated_user_rejected(client, test_db_session):
    user, _, headers = _create_user_with_cookie_and_headers(
        test_db_session, "ai-oauth-exp", UserRole.AI_OPERATOR.value
    )
    verifier, challenge = _make_pkce_pair()
    redirect_uri = "http://127.0.0.1:51236/callback"

    # Expired code
    r1 = client.post(
        "/api/v1/auth/mcp/authorize",
        json={
            "client_id": MCP_OAUTH_CLIENT_ID,
            "redirect_uri": redirect_uri,
            "code_challenge": challenge,
            "state": "state-33333333",
            "consent": True,
        },
        headers=headers,
    )
    code1 = r1.json()["code"]
    rec = test_db_session.query(MCPAuthCodeRecord).filter_by(
        code_hash=hashlib.sha256(code1.encode("utf-8")).hexdigest()
    ).first()
    rec.expires_at = datetime.now(timezone.utc) - timedelta(seconds=5)
    test_db_session.commit()

    exp_resp = client.post(
        "/api/v1/auth/mcp/token",
        json={
            "client_id": MCP_OAUTH_CLIENT_ID,
            "code": code1,
            "code_verifier": verifier,
            "redirect_uri": redirect_uri,
        },
    )
    assert exp_resp.status_code == 401

    # Deactivated user before token exchange
    r2 = client.post(
        "/api/v1/auth/mcp/authorize",
        json={
            "client_id": MCP_OAUTH_CLIENT_ID,
            "redirect_uri": redirect_uri,
            "code_challenge": challenge,
            "state": "state-44444444",
            "consent": True,
        },
        headers=headers,
    )
    code2 = r2.json()["code"]
    user.is_active = False
    test_db_session.commit()

    deact_resp = client.post(
        "/api/v1/auth/mcp/token",
        json={
            "client_id": MCP_OAUTH_CLIENT_ID,
            "code": code2,
            "code_verifier": verifier,
            "redirect_uri": redirect_uri,
        },
    )
    assert deact_resp.status_code == 401


def test_concurrent_code_redemption_allows_only_one_success(client, test_db_session):
    _, _, headers = _create_user_with_cookie_and_headers(
        test_db_session, "ai-oauth-race", UserRole.AI_OPERATOR.value
    )
    verifier, challenge = _make_pkce_pair()
    redirect_uri = "http://127.0.0.1:51237/callback"

    r = client.post(
        "/api/v1/auth/mcp/authorize",
        json={
            "client_id": MCP_OAUTH_CLIENT_ID,
            "redirect_uri": redirect_uri,
            "code_challenge": challenge,
            "state": "state-race-1234",
            "consent": True,
        },
        headers=headers,
    )
    code = r.json()["code"]
    payload = {
        "client_id": MCP_OAUTH_CLIENT_ID,
        "code": code,
        "code_verifier": verifier,
        "redirect_uri": redirect_uri,
    }

    def redeem():
        return client.post("/api/v1/auth/mcp/token", json=payload).status_code

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: redeem(), range(2)))

    assert sorted(results) == [200, 401]


def test_validation_csrf_consent_and_auth_checks(client, test_db_session):
    _, cookie_token, headers = _create_user_with_cookie_and_headers(
        test_db_session, "ai-oauth-val", UserRole.AI_OPERATOR.value
    )
    _, challenge = _make_pkce_pair()
    valid_uri = "http://127.0.0.1:51238/callback"

    # Unauthenticated -> 401
    assert client.post(
        "/api/v1/auth/mcp/authorize",
        json={
            "client_id": MCP_OAUTH_CLIENT_ID,
            "redirect_uri": valid_uri,
            "code_challenge": challenge,
            "state": "state-55555555",
            "consent": True,
        },
        headers={"Authorization": ""},
    ).status_code == 401

    # Cookie auth without CSRF header -> 403
    client.cookies.set("vws_session", cookie_token)
    try:
        assert client.post(
            "/api/v1/auth/mcp/authorize",
            json={
                "client_id": MCP_OAUTH_CLIENT_ID,
                "redirect_uri": valid_uri,
                "code_challenge": challenge,
                "state": "state-55555555",
                "consent": True,
            },
            headers={"Authorization": ""},
        ).status_code == 403

        # Cookie auth WITH CSRF header -> 200
        assert client.post(
            "/api/v1/auth/mcp/authorize",
            json={
                "client_id": MCP_OAUTH_CLIENT_ID,
                "redirect_uri": valid_uri,
                "code_challenge": challenge,
                "state": "state-55555555",
                "consent": True,
            },
            headers={"Authorization": "", "X-Requested-With": "XMLHttpRequest"},
        ).status_code == 200
    finally:
        client.cookies.clear()

    # Missing consent -> 400
    assert client.post(
        "/api/v1/auth/mcp/authorize",
        json={
            "client_id": MCP_OAUTH_CLIENT_ID,
            "redirect_uri": valid_uri,
            "code_challenge": challenge,
            "state": "state-55555555",
            "consent": False,
        },
        headers=headers,
    ).status_code == 400

    # Invalid client_id -> 400
    assert client.post(
        "/api/v1/auth/mcp/authorize",
        json={
            "client_id": "evil-client",
            "redirect_uri": valid_uri,
            "code_challenge": challenge,
            "state": "state-55555555",
            "consent": True,
        },
        headers=headers,
    ).status_code == 400

    # Invalid redirect URIs -> 400
    for bad_uri in (
        "https://evil.example.com/callback",
        "http://localhost:51238/callback",
        "http://127.0.0.1:80/callback",
        "http://127.0.0.1:51238/other",
        "http://127.0.0.1:51238/callback?x=1",
    ):
        assert client.post(
            "/api/v1/auth/mcp/authorize",
            json={
                "client_id": MCP_OAUTH_CLIENT_ID,
                "redirect_uri": bad_uri,
                "code_challenge": challenge,
                "state": "state-55555555",
                "consent": True,
            },
            headers=headers,
        ).status_code == 400

    # Client-side state verification simulation (mismatched state rejected by client)
    expected_state = "state-expected-99"
    r_state = client.post(
        "/api/v1/auth/mcp/authorize",
        json={
            "client_id": MCP_OAUTH_CLIENT_ID,
            "redirect_uri": valid_uri,
            "code_challenge": challenge,
            "state": expected_state,
            "consent": True,
        },
        headers=headers,
    )
    assert r_state.status_code == 200
    assert r_state.json()["state"] == expected_state
    assert r_state.json()["state"] != "state-tampered-00"
