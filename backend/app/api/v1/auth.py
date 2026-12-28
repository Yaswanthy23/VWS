"""
Authentication API Endpoints (F5.1 Stage 3).

Provides:
- POST /api/v1/auth/login: Authenticates users with Argon2id, generates persistent sessions and HS256 JWTs.
- GET /api/v1/auth/me: Returns current user information with live database-derived permissions.
- POST /api/v1/auth/logout: Revokes the active session in SQLite.
"""

from datetime import datetime, timezone
from typing import Any, Dict, List
from urllib.parse import parse_qs, urlencode
from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, Field, ValidationError as PydanticValidationError
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.api.deps import get_current_session_user
from app.core.auth_context import SessionAuthContext, get_role_permissions
from app.core.config import settings
from app.core.database import get_db
from app.core.exceptions import AuthenticationError
from app.core.logging import logger
from app.core.password import verify_password
from app.core.token_service import create_access_token, verify_access_token
from app.models.orm import OAuthRefreshTokenRecord, UserRecord
from app.models.domain import (
    DCRRegisterRequest,
    DCRRegisterResponse,
    MCPAuthorizeRequest,
    MCPAuthorizeResponse,
    MCPTokenExchangeRequest,
    OAuthClientInfoResponse,
)
from app.services.mcp_oauth_service import (
    MCP_OAUTH_SCOPE,
    exchange_authorization_code,
    get_registered_client,
    issue_authorization_code,
    register_dynamic_client,
    resolve_mcp_resource,
    resolve_oauth_issuer,
    validate_client_redirect_uri,
    validate_code_challenge,
    validate_resource_parameter,
)
from app.services.rate_limit_service import (
    check_rate_limit,
    record_failed_attempt,
    record_successful_login,
)
from app.services.session_service import create_session, revoke_session, validate_session

router = APIRouter()

# Constant-time dummy hash used for invalid users to mitigate timing attacks / user enumeration
_DUMMY_ARGON2_HASH = "$argon2id$v=19$m=65536,t=3,p=4$sXl6MMqRfwcLE6Cf+7nk6w$bmH3TKeJE+YP8ef9xkDtC0KUM5wlZi7tqy8g9TiwQAA"


# ------------------------------------------------------------------------------
# Request & Response Schemas
# ------------------------------------------------------------------------------

class LoginRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=50, description="User's username")
    password: str = Field(..., min_length=1, max_length=256, description="User's password")


class UserMetadata(BaseModel):
    id: int
    username: str
    role: str
    permissions: List[str]


class LoginResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    user: UserMetadata


class UserInfoResponse(BaseModel):
    id: int
    username: str
    role: str
    permissions: List[str]
    is_active: bool


class LogoutResponse(BaseModel):
    message: str = "Logged out successfully"


# ------------------------------------------------------------------------------
# Endpoints
# ------------------------------------------------------------------------------

@router.post("/login", response_model=LoginResponse)
async def login(
    request: Request,
    response: Response,
    body: LoginRequest,
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """
    Authenticates a user via username and password, enforces rate limiting,
    creates a persistent database session, and returns a signed HS256 JWT access token.
    """
    client_ip = request.client.host if request.client else "127.0.0.1"
    clean_username = body.username.strip()

    # 1. Enforce persistent SQLite-backed rate limiting (fails closed)
    try:
        check_rate_limit(db, client_ip, clean_username)
    except HTTPException:
        raise
    except Exception as exc:
        logger.error("Rate limit check failed unexpectedly: %s", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Security verification service temporarily unavailable.",
        )

    # 2. Case-insensitive user lookup
    user = db.query(UserRecord).filter(
        func.lower(UserRecord.username) == clean_username.lower()
    ).first()

    # 3. Secure password verification with timing side-channel mitigation
    authenticated = False
    if user and user.is_active:
        authenticated = verify_password(body.password, user.password_hash)
    else:
        # Dummy verification against standard Argon2id hash to prevent timing attack enumeration
        verify_password(body.password, _DUMMY_ARGON2_HASH)

    if not authenticated:
        record_failed_attempt(db, client_ip, clean_username)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # 4. Successful authentication -> reset rate limit failed attempt counter
    record_successful_login(db, client_ip, clean_username)

    # 5. Create persistent session in SQLite
    try:
        session, jti = create_session(db, user.id)
    except Exception as exc:
        logger.error("Failed to create session for user %s: %s", user.username, type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Authentication failed due to internal session error.",
        )

    # 6. Generate signed HS256 JWT access token
    try:
        token = create_access_token(
            user_id=user.id,
            jti=jti,
            role=user.role,
        )
    except Exception as exc:
        # Clean up database session so no dangling active sessions remain
        revoke_session(db, jti)
        logger.error("Failed to generate token for user %s: %s", user.username, type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Authentication failed due to token issuance error.",
        )

    permissions = sorted(list(get_role_permissions(user.role)))

    response.set_cookie(
        key="vws_session",
        value=token,
        httponly=True,
        samesite="lax",
        path="/",
        max_age=settings.AUTH_TOKEN_EXPIRE_MINUTES * 60,
    )

    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_in": settings.AUTH_TOKEN_EXPIRE_MINUTES * 60,
        "user": {
            "id": user.id,
            "username": user.username,
            "role": user.role,
            "permissions": permissions,
        },
    }


@router.get("/session", response_model=LoginResponse)
async def restore_session(
    request: Request,
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """
    Restores an active in-memory session from the HttpOnly vws_session cookie
    after a browser page reload, without storing tokens in web storage.
    """
    token = request.cookies.get("vws_session")
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="No active session cookie.",
        )
    try:
        payload = verify_access_token(token)
        session, user = validate_session(db, payload.get("jti"))
    except AuthenticationError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
        )

    permissions = sorted(list(get_role_permissions(user.role)))
    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_in": settings.AUTH_TOKEN_EXPIRE_MINUTES * 60,
        "user": {
            "id": user.id,
            "username": user.username,
            "role": user.role,
            "permissions": permissions,
        },
    }


@router.get("/me", response_model=UserInfoResponse)
async def get_me(
    auth_ctx: SessionAuthContext = Depends(get_current_session_user),
) -> Dict[str, Any]:
    """
    Returns current authenticated user profile and permissions authoritatively
    resolved from the current database state.
    """
    permissions = sorted(list(get_role_permissions(auth_ctx.user.role)))
    return {
        "id": auth_ctx.user.id,
        "username": auth_ctx.user.username,
        "role": auth_ctx.user.role,
        "permissions": permissions,
        "is_active": auth_ctx.user.is_active,
    }


@router.post("/logout", response_model=LogoutResponse)
async def logout(
    response: Response,
    auth_ctx: SessionAuthContext = Depends(get_current_session_user),
    db: Session = Depends(get_db),
) -> Dict[str, str]:
    """
    Immediately revokes the caller's active database session.
    Other active sessions for the same user remain untouched.
    """
    token_id = auth_ctx.session.token_id
    revoke_session(db, token_id)
    db.query(OAuthRefreshTokenRecord).filter(
        OAuthRefreshTokenRecord.session_id == auth_ctx.session.id,
        OAuthRefreshTokenRecord.revoked_at.is_(None),
    ).update({"revoked_at": datetime.now(timezone.utc)}, synchronize_session=False)
    db.commit()
    response.delete_cookie(key="vws_session", path="/")
    return {"message": "Logged out successfully"}


def _resolve_authenticated_user_for_authorize(request: Request, db: Session) -> UserRecord:
    """Authenticate caller via Bearer header or HttpOnly vws_session cookie + CSRF check."""
    auth_header = request.headers.get("Authorization")
    token: str | None = None
    via_cookie = False

    if auth_header and auth_header.startswith("Bearer "):
        token = auth_header[7:].strip()
    else:
        token = request.cookies.get("vws_session")
        via_cookie = True

    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required to authorize MCP access.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if via_cookie:
        has_csrf_header = (
            request.headers.get("X-Requested-With") == "XMLHttpRequest"
            or request.headers.get("X-VWS-CSRF") == "1"
        )
        origin = request.headers.get("Origin")
        if not has_csrf_header or (origin and origin not in settings.ALLOWED_ORIGINS):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="CSRF validation failed for MCP authorization request.",
            )

    try:
        payload = verify_access_token(token)
        _, user = validate_session(db, payload.get("jti"))
        return user
    except AuthenticationError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
            headers={"WWW-Authenticate": "Bearer"},
        )


@router.get("/mcp/client-info", response_model=OAuthClientInfoResponse)
async def mcp_client_info(
    client_id: str,
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """Return registered public client display metadata for the consent UI."""
    client = get_registered_client(db, client_id)
    return {
        "client_id": client.client_id,
        "client_name": client.client_name,
        "scope": client.scope,
    }


@router.post("/mcp/authorize", response_model=MCPAuthorizeResponse)
async def mcp_authorize(
    request: Request,
    body: MCPAuthorizeRequest,
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """Issues a single-use 60s PKCE authorization code after explicit user consent."""
    user = _resolve_authenticated_user_for_authorize(request, db)
    client_ip = request.client.host if request.client else "127.0.0.1"
    expected_res = resolve_mcp_resource(request)
    return issue_authorization_code(
        db=db,
        user=user,
        req=body,
        client_ip=client_ip,
        expected_resource=expected_res,
    )


@router.post("/mcp/token")
async def mcp_token_exchange(
    request: Request,
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """
    Exchanges a single-use authorization code + PKCE S256 verifier (or refresh_token)
    for a VWS JWT. Supports both application/x-www-form-urlencoded and application/json.
    """
    content_type = (request.headers.get("Content-Type") or "").lower()
    raw_bytes = await request.body()
    if "application/x-www-form-urlencoded" in content_type:
        parsed_form = parse_qs(raw_bytes.decode("utf-8"), keep_blank_values=False)
        raw_data = {k: v[0] for k, v in parsed_form.items() if v}
    else:
        try:
            raw_data = await request.json()
        except Exception:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid token request body.")

    try:
        body = MCPTokenExchangeRequest.model_validate(raw_data)
    except PydanticValidationError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    client_ip = request.client.host if request.client else "127.0.0.1"
    expected_res = resolve_mcp_resource(request)
    try:
        return exchange_authorization_code(
            db=db,
            req=body,
            client_ip=client_ip,
            expected_resource=expected_res,
        )
    except AuthenticationError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
            headers={"WWW-Authenticate": "Bearer"},
        )
