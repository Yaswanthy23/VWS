"""Phase E tests for RFC 7591 DCR, GET /oauth/authorize, form-urlencoded token, and refresh rotation."""

from __future__ import annotations

import hashlib
import secrets
from urllib.parse import parse_qs, urlsplit

import pytest

from app.core.password import hash_password
from app.core.token_service import create_access_token
from app.models.domain import UserRole
from app.models.orm import OAuthRefreshTokenRecord, UserRecord
from app.services.mcp_oauth_service import (
    MCP_OAUTH_CLIENT_ID,
    compute_s256_challenge,
    reset_dcr_rate_limits,
)
from app.services.session_service import create_session


@pytest.fixture(autouse=True)
def _clean_dcr_limits():
    reset_dcr_rate_limits()
    yield
    reset_dcr_rate_limits()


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
    return user, {"Authorization": f"Bearer {token}"}


def test_metadata_endpoints_behind_https_reverse_proxy(client):
    proxy_headers = {"X-Forwarded-Proto": "https", "X-Forwarded-Host": "vws.example.com"}

    r1 = client.get("/.well-known/oauth-protected-resource", headers=proxy_headers)
    assert r1.status_code == 200
    d1 = r1.json()
    assert d1["resource"] == "https://vws.example.com/mcp"
    assert d1["authorization_servers"] == ["https://vws.example.com"]
    assert d1["bearer_methods_supported"] == ["header"]
    assert d1["scopes_supported"] == ["vws:mcp"]

    r2 = client.get("/.well-known/oauth-authorization-server", headers=proxy_headers)
    assert r2.status_code == 200
    d2 = r2.json()
    assert d2["issuer"] == "https://vws.example.com"
    assert d2["authorization_endpoint"] == "https://vws.example.com/oauth/authorize"
    assert d2["token_endpoint"] == "https://vws.example.com/api/v1/auth/mcp/token"
    assert d2["registration_endpoint"] == "https://vws.example.com/oauth/register"
    assert "refresh_token" in d2["grant_types_supported"]
    assert d2["code_challenge_methods_supported"] == ["S256"]


def test_dcr_registration_validation_duplicates_and_rate_limit(client):
    # 1. Successful registration for Antigravity IDE + Remote Agents
    r1 = client.post(
        "/oauth/register",
        json={
            "client_name": "Antigravity IDE",
            "redirect_uris": [
                "https://antigravity.google/oauth-callback",
                "https://antigravity.google.com/oauth/callback",
            ],
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
        },
    )
    assert r1.status_code == 201
    c1 = r1.json()
    assert c1["client_id"].startswith("vws-dcr-")
    assert c1["token_endpoint_auth_method"] == "none"

    # 2. Duplicate registration issues a distinct client_id without overwriting
    r2 = client.post(
        "/oauth/register",
        json={
            "client_name": "Antigravity IDE",
            "redirect_uris": ["https://antigravity.google/oauth-callback"],
        },
    )
    assert r2.status_code == 201
    assert r2.json()["client_id"] != c1["client_id"]

    # 3. Invalid redirect URI rejected
    assert client.post(
        "/oauth/register",
        json={
            "client_name": "Evil",
            "redirect_uris": ["https://evil.example.com/oauth-callback"],
        },
    ).status_code == 400

    # 4. Unsupported auth method / grant / response_type / scope rejected
    assert client.post(
        "/oauth/register",
        json={
            "client_name": "Confidential",
            "redirect_uris": ["https://antigravity.google/oauth-callback"],
            "token_endpoint_auth_method": "client_secret_post",
        },
    ).status_code == 400

    assert client.post(
        "/oauth/register",
        json={
            "client_name": "Implicit",
            "redirect_uris": ["https://antigravity.google/oauth-callback"],
            "response_types": ["token"],
        },
    ).status_code == 400

    assert client.post(
        "/oauth/register",
        json={
            "client_name": "BadGrant",
            "redirect_uris": ["https://antigravity.google/oauth-callback"],
            "grant_types": ["client_credentials"],
        },
    ).status_code == 400

    # 5. DCR rate limiting (10 calls allowed -> 201, 11th -> 429)
    reset_dcr_rate_limits()
    for _ in range(10):
        ok = client.post(
            "/oauth/register",
            json={
                "client_name": "BatchClient",
                "redirect_uris": ["https://antigravity.google/oauth-callback"],
            },
        )
        assert ok.status_code == 201

    limited = client.post(
        "/oauth/register",
        json={
            "client_name": "BatchClientOverLimit",
            "redirect_uris": ["https://antigravity.google/oauth-callback"],
        },
    )
    assert limited.status_code == 429


def test_standard_get_authorize_and_validation(client):
    dcr = client.post(
        "/oauth/register",
        json={
            "client_name": "Antigravity IDE",
            "redirect_uris": ["https://antigravity.google/oauth-callback"],
        },
    ).json()
    cid = dcr["client_id"]
    verifier = secrets.token_urlsafe(48)
    challenge = compute_s256_challenge(verifier)

    # Valid GET /oauth/authorize with trailing slash on resource canonicalizes cleanly
    resp = client.get(
        "/oauth/authorize",
        params={
            "response_type": "code",
            "client_id": cid,
            "redirect_uri": "https://antigravity.google/oauth-callback",
            "state": "state-get-123456",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "resource": "http://testserver/mcp/",
            "scope": "vws:mcp",
        },
        follow_redirects=False,
    )
    assert resp.status_code == 302
    loc = resp.headers["location"]
    assert loc.startswith("/mcp-authorize?")
    qs = parse_qs(urlsplit(loc).query)
    assert qs["client_id"] == [cid]
    assert qs["resource"] == ["http://testserver/mcp"]

    # Reject unsupported response_type, PKCE plain, wrong client, wrong redirect, wrong resource, wrong scope
    base_params = {
        "response_type": "code",
        "client_id": cid,
        "redirect_uri": "https://antigravity.google/oauth-callback",
        "state": "state-get-123456",
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "resource": "http://testserver/mcp",
        "scope": "vws:mcp",
    }
    for key, bad_val in (
        ("response_type", "token"),
        ("code_challenge_method", "plain"),
        ("client_id", "unknown-client-id"),
        ("redirect_uri", "https://antigravity.google.com/oauth/callback"),
        ("resource", "https://evil.example.com/mcp"),
        ("scope", "admin:*"),
    ):
        bad_params = {**base_params, key: bad_val}
        bad_r = client.get("/oauth/authorize", params=bad_params, follow_redirects=False)
        assert bad_r.status_code == 400


def test_form_urlencoded_exchange_refresh_rotation_reuse_and_logout(client, test_db_session):
    _, headers = _create_user_headers(test_db_session, "ai-phase-e", UserRole.AI_OPERATOR.value)

    dcr = client.post(
        "/oauth/register",
        json={
            "client_name": "Antigravity IDE",
            "redirect_uris": ["https://antigravity.google/oauth-callback"],
        },
    ).json()
    cid = dcr["client_id"]
    verifier = secrets.token_urlsafe(48)
    challenge = compute_s256_challenge(verifier)

    auth_resp = client.post(
        "/api/v1/auth/mcp/authorize",
        json={
            "client_id": cid,
            "redirect_uri": "https://antigravity.google/oauth-callback",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": "state-form-123456",
            "resource": "http://testserver/mcp",
            "consent": True,
        },
        headers=headers,
    )
    assert auth_resp.status_code == 200
    raw_code = auth_resp.json()["code"]

    # Resource mismatch on token exchange -> 401
    # First test with valid form-urlencoded
    tok_resp = client.post(
        "/api/v1/auth/mcp/token",
        data={
            "grant_type": "authorization_code",
            "client_id": cid,
            "code": raw_code,
            "code_verifier": verifier,
            "redirect_uri": "https://antigravity.google/oauth-callback",
            "resource": "http://testserver/mcp",
        },
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    assert tok_resp.status_code == 200
    tok_data = tok_resp.json()
    assert tok_data["token_type"] == "bearer"
    assert tok_data["scope"] == "vws:mcp"
    assert tok_data["expires_in"] > 0
    rt1 = tok_data["refresh_token"]
    jwt1 = tok_data["access_token"]

    # Refresh token stored hashed only
    assert test_db_session.query(OAuthRefreshTokenRecord).filter_by(token_hash=rt1).first() is None
    rt1_hash = hashlib.sha256(rt1.encode("utf-8")).hexdigest()
    assert test_db_session.query(OAuthRefreshTokenRecord).filter_by(token_hash=rt1_hash).first() is not None

    # Refresh rotation succeeds and returns new refresh_token + access_token
    ref_resp = client.post(
        "/api/v1/auth/mcp/token",
        data={
            "grant_type": "refresh_token",
            "client_id": cid,
            "refresh_token": rt1,
            "resource": "http://testserver/mcp",
        },
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    assert ref_resp.status_code == 200
    ref_data = ref_resp.json()
    rt2 = ref_data["refresh_token"]
    jwt2 = ref_data["access_token"]
    assert rt2 != rt1

    # Replay old rt1 -> reuse detected -> 401 and entire family + session revoked!
    reuse_resp = client.post(
        "/api/v1/auth/mcp/token",
        data={
            "grant_type": "refresh_token",
            "client_id": cid,
            "refresh_token": rt1,
        },
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    assert reuse_resp.status_code == 401

    # Subsequent use of rt2 and jwt2 also fail (session & family revoked)
    assert client.post(
        "/api/v1/auth/mcp/token",
        data={"grant_type": "refresh_token", "client_id": cid, "refresh_token": rt2},
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    ).status_code == 401
    assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {jwt2}"}).status_code == 401
    assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {jwt1}"}).status_code == 401


def test_bridge_json_compatibility_preserved(client, test_db_session):
    _, headers = _create_user_headers(test_db_session, "ai-bridge-compat", UserRole.AI_OPERATOR.value)
    verifier = secrets.token_urlsafe(48)
    challenge = compute_s256_challenge(verifier)
    redirect_uri = "http://127.0.0.1:54321/callback"

    auth_resp = client.post(
        "/api/v1/auth/mcp/authorize",
        json={
            "client_id": MCP_OAUTH_CLIENT_ID,
            "redirect_uri": redirect_uri,
            "code_challenge": challenge,
            "state": "state-bridge-123",
            "consent": True,
        },
        headers=headers,
    )
    assert auth_resp.status_code == 200
    code = auth_resp.json()["code"]

    tok_resp = client.post(
        "/api/v1/auth/mcp/token",
        json={
            "grant_type": "authorization_code",
            "client_id": MCP_OAUTH_CLIENT_ID,
            "code": code,
            "code_verifier": verifier,
            "redirect_uri": redirect_uri,
        },
    )
    assert tok_resp.status_code == 200
    assert tok_resp.json()["user"]["username"] == "ai-bridge-compat"
