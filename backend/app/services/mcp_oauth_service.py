"""OAuth 2.1 Authorization Code + PKCE (S256) + RFC 7591 DCR + Refresh Rotation service."""

from __future__ import annotations

import base64
from collections import deque
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import re
import secrets
import time
from typing import Any, Deque, Dict, List, Optional
from urllib.parse import urlencode, urlsplit

from fastapi import HTTPException, Request, status
from sqlalchemy.orm import Session

from app.core.auth_context import get_role_permissions
from app.core.config import settings
from app.core.exceptions import AuthenticationError, ValidationError
from app.core.token_service import create_access_token
from app.models.domain import (
    AuditStatus,
    DCRRegisterRequest,
    MCPAuthorizeRequest,
    MCPTokenExchangeRequest,
)
from app.models.orm import (
    MCPAuthCodeRecord,
    OAuthClientRecord,
    OAuthRefreshTokenRecord,
    SessionRecord,
    UserRecord,
)
from app.repositories.audit_repo import AuditRepository
from app.services.session_service import create_session

MCP_OAUTH_CLIENT_ID = "vws-mcp-bridge"
MCP_OAUTH_SCOPE = "vws:mcp"
MCP_AUTH_CODE_TTL_SECONDS = 60

ALLOWED_DCR_REDIRECT_URIS = frozenset(
    {
        "https://antigravity.google/oauth-callback",
        "https://antigravity.google.com/oauth/callback",
    }
)

_CODE_CHALLENGE_RE = re.compile(r"^[A-Za-z0-9_-]{43,128}$")
_CODE_VERIFIER_RE = re.compile(r"^[A-Za-z0-9\-._~]{43,128}$")

_dcr_rate_windows: Dict[str, Deque[float]] = {}


def reset_dcr_rate_limits() -> None:
    """Reset in-memory DCR rate-limit state (for tests)."""
    _dcr_rate_windows.clear()


def check_dcr_rate_limit(client_ip: str) -> None:
    key = client_ip or "127.0.0.1"
    now = time.monotonic()
    window = _dcr_rate_windows.setdefault(key, deque())
    cutoff = now - float(settings.DCR_RATE_LIMIT_WINDOW_SECONDS)
    while window and window[0] < cutoff:
        window.popleft()
    if len(window) >= settings.DCR_RATE_LIMIT_MAX:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Dynamic client registration rate limit exceeded.",
        )
    window.append(now)


def canonicalize_resource_url(raw_url: Optional[str]) -> Optional[str]:
    if raw_url is None:
        return None
    clean = raw_url.strip()
    if not clean:
        return None
    parsed = urlsplit(clean)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc or parsed.fragment or parsed.query:
        raise ValidationError("Invalid OAuth resource URL.")
    path = parsed.path.rstrip("/")
    return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}{path}"


def resolve_oauth_issuer(request: Request) -> str:
    if settings.OAUTH_ISSUER_URL:
        return canonicalize_resource_url(settings.OAUTH_ISSUER_URL) or str(request.base_url).rstrip("/")
    fwd_proto = (request.headers.get("X-Forwarded-Proto") or "").split(",")[0].strip().lower()
    fwd_host = (request.headers.get("X-Forwarded-Host") or "").split(",")[0].strip()
    if fwd_proto in ("http", "https") and fwd_host:
        return f"{fwd_proto}://{fwd_host}".rstrip("/")
    return str(request.base_url).rstrip("/")


def resolve_mcp_resource(request: Request) -> str:
    if settings.MCP_RESOURCE_URL:
        return canonicalize_resource_url(settings.MCP_RESOURCE_URL) or f"{resolve_oauth_issuer(request)}/mcp"
    return f"{resolve_oauth_issuer(request)}/mcp"


def validate_loopback_redirect_uri(redirect_uri: str) -> str:
    """Strictly allow only native-app loopback redirects: http://127.0.0.1:<ephemeral_port>/callback."""
    raw = (redirect_uri or "").strip()
    parsed = urlsplit(raw)
    if (
        parsed.scheme != "http"
        or parsed.hostname != "127.0.0.1"
        or parsed.username is not None
        or parsed.password is not None
        or parsed.port is None
        or parsed.port < 1024
        or parsed.port > 65535
        or parsed.path != "/callback"
        or parsed.query != ""
        or parsed.fragment != ""
    ):
        raise ValidationError(
            "Invalid redirect_uri. Must match 'http://127.0.0.1:<port>/callback' with port 1024..65535."
        )
    return f"http://127.0.0.1:{parsed.port}/callback"


def ensure_default_bridge_client(db: Session) -> OAuthClientRecord:
    existing = db.query(OAuthClientRecord).filter(OAuthClientRecord.client_id == MCP_OAUTH_CLIENT_ID).first()
    if existing:
        return existing
    rec = OAuthClientRecord(
        client_id=MCP_OAUTH_CLIENT_ID,
        client_name="VWS Local MCP Bridge",
        redirect_uris_json=json.dumps(["http://127.0.0.1/callback"]),
        grant_types_json=json.dumps(["authorization_code", "refresh_token"]),
        response_types_json=json.dumps(["code"]),
        token_endpoint_auth_method="none",
        scope=MCP_OAUTH_SCOPE,
        is_active=True,
    )
    db.add(rec)
    db.commit()
    db.refresh(rec)
    return rec


def get_registered_client(db: Session, client_id: str) -> OAuthClientRecord:
    clean = (client_id or "").strip()
    if not clean:
        raise ValidationError("Missing OAuth client_id.")
    if clean == MCP_OAUTH_CLIENT_ID:
        return ensure_default_bridge_client(db)
    rec = db.query(OAuthClientRecord).filter(OAuthClientRecord.client_id == clean).first()
    if not rec or not rec.is_active:
        raise ValidationError(f"Unknown or inactive OAuth client_id '{clean}'.")
    return rec


def validate_client_redirect_uri(client: OAuthClientRecord, redirect_uri: str) -> str:
    raw = (redirect_uri or "").strip()
    if client.client_id == MCP_OAUTH_CLIENT_ID:
        return validate_loopback_redirect_uri(raw)
    registered_uris: List[str] = json.loads(client.redirect_uris_json or "[]")
    if raw not in registered_uris:
        raise ValidationError("redirect_uri is not registered for this client_id.")
    return raw


def validate_code_challenge(code_challenge: str) -> str:
    clean = (code_challenge or "").strip()
    if not _CODE_CHALLENGE_RE.match(clean):
        raise ValidationError("Invalid PKCE code_challenge format.")
    return clean


def validate_code_verifier(code_verifier: str) -> str:
    clean = (code_verifier or "").strip()
    if not _CODE_VERIFIER_RE.match(clean):
        raise ValidationError("Invalid PKCE code_verifier format.")
    return clean


def compute_s256_challenge(code_verifier: str) -> str:
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _hash_secret(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def register_dynamic_client(
    db: Session,
    req: DCRRegisterRequest,
    client_ip: Optional[str] = None,
) -> Dict[str, Any]:
    """RFC 7591 Dynamic Client Registration for public Antigravity PKCE clients."""
    check_dcr_rate_limit(client_ip or "127.0.0.1")

    if req.token_endpoint_auth_method != "none":
        raise ValidationError("Only public clients with token_endpoint_auth_method='none' are supported.")

    allowed_grants = {"authorization_code", "refresh_token"}
    if not req.grant_types or "authorization_code" not in req.grant_types or not set(req.grant_types).issubset(allowed_grants):
        raise ValidationError("grant_types must include 'authorization_code' and only supported grants.")

    if req.response_types != ["code"]:
        raise ValidationError("response_types must be ['code'].")

    clean_scope = (req.scope or MCP_OAUTH_SCOPE).strip()
    if clean_scope != MCP_OAUTH_SCOPE:
        raise ValidationError(f"Unsupported scope '{clean_scope}'. Only '{MCP_OAUTH_SCOPE}' is permitted.")

    clean_uris: List[str] = []
    for uri in req.redirect_uris:
        u = (uri or "").strip()
        if u not in ALLOWED_DCR_REDIRECT_URIS:
            raise ValidationError(
                "Unsupported redirect_uri. Only approved Antigravity OAuth callback URIs are allowed."
            )
        if u not in clean_uris:
            clean_uris.append(u)

    clean_name = req.client_name.strip()
    if not clean_name:
        raise ValidationError("client_name cannot be empty.")

    client_id = f"vws-dcr-{secrets.token_urlsafe(16)}"
    now = datetime.now(timezone.utc)
    rec = OAuthClientRecord(
        client_id=client_id,
        client_name=clean_name,
        redirect_uris_json=json.dumps(clean_uris),
        grant_types_json=json.dumps(list(dict.fromkeys(req.grant_types))),
        response_types_json=json.dumps(["code"]),
        token_endpoint_auth_method="none",
        scope=MCP_OAUTH_SCOPE,
        is_active=True,
        created_at=now,
    )
    db.add(rec)
    db.commit()
    db.refresh(rec)

    AuditRepository.create_entry(
        db=db,
        action="MCP_OAUTH_DCR_REGISTER",
        status=AuditStatus.SUCCESS,
        client_ip=client_ip,
        details=f"Registered public OAuth client '{client_id}' ({clean_name})",
    )

    return {
        "client_id": rec.client_id,
        "client_name": rec.client_name,
        "redirect_uris": clean_uris,
        "grant_types": json.loads(rec.grant_types_json),
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
        "scope": rec.scope,
        "client_id_issued_at": int(now.timestamp()),
    }


def validate_resource_parameter(
    resource: Optional[str],
    expected_resource: Optional[str] = None,
) -> Optional[str]:
    if resource is None or not resource.strip():
        return expected_resource
    canon_req = canonicalize_resource_url(resource)
    if expected_resource:
        canon_exp = canonicalize_resource_url(expected_resource)
        if canon_req != canon_exp:
            raise ValidationError("Invalid or mismatched OAuth resource parameter.")
    return canon_req


def issue_authorization_code(
    db: Session,
    user: UserRecord,
    req: MCPAuthorizeRequest,
    client_ip: Optional[str] = None,
    expected_resource: Optional[str] = None,
) -> Dict[str, Any]:
    """Validate explicit consent + PKCE parameters and persist a hashed 60s auth code."""
    if not req.consent:
        raise ValidationError("Explicit user consent (consent=true) is required.")

    client = get_registered_client(db, req.client_id)
    redirect_uri = validate_client_redirect_uri(client, req.redirect_uri)
    code_challenge = validate_code_challenge(req.code_challenge)
    clean_scope = (req.scope or MCP_OAUTH_SCOPE).strip()
    if clean_scope != MCP_OAUTH_SCOPE:
        raise ValidationError(f"Unsupported scope '{clean_scope}'.")
    bound_resource = validate_resource_parameter(req.resource, expected_resource)

    raw_code = secrets.token_urlsafe(32)
    code_hash = _hash_secret(raw_code)
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(seconds=MCP_AUTH_CODE_TTL_SECONDS)

    record = MCPAuthCodeRecord(
        code_hash=code_hash,
        user_id=user.id,
        client_id=client.client_id,
        redirect_uri=redirect_uri,
        code_challenge=code_challenge,
        state=req.state,
        scope=MCP_OAUTH_SCOPE,
        resource=bound_resource,
        created_at=now,
        expires_at=expires_at,
        used_at=None,
    )
    db.add(record)
    db.commit()

    AuditRepository.create_entry(
        db=db,
        action="MCP_OAUTH_AUTHORIZE",
        status=AuditStatus.SUCCESS,
        client_ip=client_ip,
        details=f"Issued single-use PKCE auth code for user '{user.username}' (id={user.id}), client='{client.client_id}'",
    )

    query = urlencode({"code": raw_code, "state": req.state})
    return {
        "code": raw_code,
        "state": req.state,
        "redirect_to": f"{redirect_uri}?{query}",
        "expires_in": MCP_AUTH_CODE_TTL_SECONDS,
    }


def _issue_refresh_token(
    db: Session,
    user_id: int,
    session_id: int,
    client_id: str,
    resource: Optional[str],
    family_id: Optional[str] = None,
) -> str:
    raw_rt = secrets.token_urlsafe(48)
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(days=settings.OAUTH_REFRESH_TOKEN_EXPIRE_DAYS)
    rec = OAuthRefreshTokenRecord(
        token_hash=_hash_secret(raw_rt),
        family_id=family_id or secrets.token_hex(16),
        session_id=session_id,
        user_id=user_id,
        client_id=client_id,
        resource=resource,
        created_at=now,
        expires_at=expires_at,
    )
    db.add(rec)
    db.commit()
    return raw_rt


def _revoke_refresh_family(db: Session, family_id: str, session_id: int) -> None:
    now = datetime.now(timezone.utc)
    db.query(OAuthRefreshTokenRecord).filter(
        OAuthRefreshTokenRecord.family_id == family_id,
        OAuthRefreshTokenRecord.revoked_at.is_(None),
    ).update({"revoked_at": now}, synchronize_session=False)
    db.query(SessionRecord).filter(
        SessionRecord.id == session_id,
        SessionRecord.revoked_at.is_(None),
    ).update({"revoked_at": now}, synchronize_session=False)
    db.commit()


def exchange_authorization_code(
    db: Session,
    req: MCPTokenExchangeRequest,
    client_ip: Optional[str] = None,
    expected_resource: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Handle authorization_code PKCE S256 exchange and refresh_token rotation.
    """
    if req.grant_type == "refresh_token":
        return _exchange_refresh_token(db=db, req=req, client_ip=client_ip, expected_resource=expected_resource)

    client = get_registered_client(db, req.client_id)
    if not req.redirect_uri or not req.code or not req.code_verifier:
        raise ValidationError("Missing required authorization_code parameters (code, code_verifier, redirect_uri).")

    redirect_uri = validate_client_redirect_uri(client, req.redirect_uri)
    code_verifier = validate_code_verifier(req.code_verifier)
    code_hash = _hash_secret(req.code.strip())
    now = datetime.now(timezone.utc)

    claimed = (
        db.query(MCPAuthCodeRecord)
        .filter(
            MCPAuthCodeRecord.code_hash == code_hash,
            MCPAuthCodeRecord.used_at.is_(None),
            MCPAuthCodeRecord.expires_at > now,
            MCPAuthCodeRecord.client_id == client.client_id,
            MCPAuthCodeRecord.redirect_uri == redirect_uri,
        )
        .update({"used_at": now}, synchronize_session=False)
    )
    db.commit()

    if claimed != 1:
        AuditRepository.create_entry(
            db=db,
            action="MCP_OAUTH_TOKEN_EXCHANGE",
            status=AuditStatus.FAILED,
            client_ip=client_ip,
            error_message="Authorization code invalid, expired, or already used",
            details=f"client='{client.client_id}'",
        )
        raise AuthenticationError("Invalid, expired, or already used authorization code.")

    record = db.query(MCPAuthCodeRecord).filter(MCPAuthCodeRecord.code_hash == code_hash).first()
    if not record:
        raise AuthenticationError("Authorization code record not found.")

    if req.resource is not None and req.resource.strip():
        req_res = canonicalize_resource_url(req.resource)
        if record.resource and req_res != record.resource:
            raise AuthenticationError("Resource mismatch on token exchange.")
        if expected_resource and req_res != canonicalize_resource_url(expected_resource):
            raise AuthenticationError("Resource does not match protected MCP endpoint.")

    computed_challenge = compute_s256_challenge(code_verifier)
    if not hmac.compare_digest(computed_challenge, record.code_challenge):
        AuditRepository.create_entry(
            db=db,
            action="MCP_OAUTH_TOKEN_EXCHANGE",
            status=AuditStatus.FAILED,
            client_ip=client_ip,
            error_message="PKCE code_verifier mismatch",
            details=f"user_id={record.user_id}, client='{client.client_id}'",
        )
        raise AuthenticationError("PKCE code_verifier verification failed.")

    user = db.query(UserRecord).filter(UserRecord.id == record.user_id).first()
    if not user or not user.is_active:
        AuditRepository.create_entry(
            db=db,
            action="MCP_OAUTH_TOKEN_EXCHANGE",
            status=AuditStatus.FAILED,
            client_ip=client_ip,
            error_message="User account inactive or missing",
            details=f"user_id={record.user_id}, client='{client.client_id}'",
        )
        raise AuthenticationError("User account is inactive or unavailable.")

    session, jti = create_session(db, user.id)
    try:
        token = create_access_token(user_id=user.id, jti=jti, role=user.role)
    except Exception:
        from app.services.session_service import revoke_session
        revoke_session(db, jti)
        raise

    grant_types = json.loads(client.grant_types_json or "[]")
    refresh_token = None
    if "refresh_token" in grant_types:
        refresh_token = _issue_refresh_token(
            db=db,
            user_id=user.id,
            session_id=session.id,
            client_id=client.client_id,
            resource=record.resource,
        )

    permissions = sorted(list(get_role_permissions(user.role)))
    AuditRepository.create_entry(
        db=db,
        action="MCP_OAUTH_TOKEN_EXCHANGE",
        status=AuditStatus.SUCCESS,
        client_ip=client_ip,
        details=f"Issued MCP session for user '{user.username}' (id={user.id}, role={user.role}), client='{client.client_id}'",
    )

    resp: Dict[str, Any] = {
        "access_token": token,
        "token_type": "bearer",
        "expires_in": settings.AUTH_TOKEN_EXPIRE_MINUTES * 60,
        "scope": MCP_OAUTH_SCOPE,
        "user": {
            "id": user.id,
            "username": user.username,
            "role": user.role,
            "permissions": permissions,
        },
    }
    if refresh_token:
        resp["refresh_token"] = refresh_token
    return resp


def _exchange_refresh_token(
    db: Session,
    req: MCPTokenExchangeRequest,
    client_ip: Optional[str] = None,
    expected_resource: Optional[str] = None,
) -> Dict[str, Any]:
    client = get_registered_client(db, req.client_id)
    if not req.refresh_token:
        raise ValidationError("Missing refresh_token.")

    token_hash = _hash_secret(req.refresh_token.strip())
    existing = db.query(OAuthRefreshTokenRecord).filter(OAuthRefreshTokenRecord.token_hash == token_hash).first()
    if not existing:
        raise AuthenticationError("Invalid refresh token.")

    # Reuse detection: already rotated or revoked
    if existing.rotated_at is not None or existing.revoked_at is not None:
        _revoke_refresh_family(db, existing.family_id, existing.session_id)
        AuditRepository.create_entry(
            db=db,
            action="MCP_OAUTH_REFRESH_REUSE_DETECTED",
            status=AuditStatus.FAILED,
            client_ip=client_ip,
            error_message="Refresh token reuse detected; token family and session revoked",
            details=f"user_id={existing.user_id}, client='{client.client_id}'",
        )
        raise AuthenticationError("Refresh token reuse detected; session revoked.")

    now = datetime.now(timezone.utc)
    claimed = (
        db.query(OAuthRefreshTokenRecord)
        .filter(
            OAuthRefreshTokenRecord.token_hash == token_hash,
            OAuthRefreshTokenRecord.rotated_at.is_(None),
            OAuthRefreshTokenRecord.revoked_at.is_(None),
            OAuthRefreshTokenRecord.expires_at > now,
            OAuthRefreshTokenRecord.client_id == client.client_id,
        )
        .update({"rotated_at": now}, synchronize_session=False)
    )
    db.commit()

    if claimed != 1:
        raise AuthenticationError("Refresh token expired or invalid for this client.")

    if req.resource is not None and req.resource.strip():
        req_res = canonicalize_resource_url(req.resource)
        if existing.resource and req_res != existing.resource:
            raise AuthenticationError("Resource mismatch on refresh.")
        if expected_resource and req_res != canonicalize_resource_url(expected_resource):
            raise AuthenticationError("Resource does not match protected MCP endpoint.")

    session = db.query(SessionRecord).filter(SessionRecord.id == existing.session_id).first()
    if not session or session.revoked_at is not None:
        raise AuthenticationError("Associated session has been revoked.")

    user = db.query(UserRecord).filter(UserRecord.id == existing.user_id).first()
    if not user or not user.is_active:
        raise AuthenticationError("User account is inactive or unavailable.")

    # Extend session expiry and issue fresh JWT + rotated refresh token
    session.expires_at = now + timedelta(minutes=settings.AUTH_TOKEN_EXPIRE_MINUTES)
    db.commit()

    token = create_access_token(user_id=user.id, jti=session.token_id, role=user.role)
    new_refresh = _issue_refresh_token(
        db=db,
        user_id=user.id,
        session_id=session.id,
        client_id=client.client_id,
        resource=existing.resource,
        family_id=existing.family_id,
    )

    permissions = sorted(list(get_role_permissions(user.role)))
    AuditRepository.create_entry(
        db=db,
        action="MCP_OAUTH_REFRESH",
        status=AuditStatus.SUCCESS,
        client_ip=client_ip,
        details=f"Rotated MCP refresh token for user '{user.username}' (id={user.id}), client='{client.client_id}'",
    )

    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_in": settings.AUTH_TOKEN_EXPIRE_MINUTES * 60,
        "refresh_token": new_refresh,
        "scope": MCP_OAUTH_SCOPE,
        "user": {
            "id": user.id,
            "username": user.username,
            "role": user.role,
            "permissions": permissions,
        },
    }
