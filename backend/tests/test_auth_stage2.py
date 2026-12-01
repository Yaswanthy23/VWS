from datetime import datetime, timezone, timedelta
from unittest.mock import MagicMock
import jwt
import pytest
from sqlalchemy.exc import SQLAlchemyError

from app.core.config import settings
from app.core.exceptions import AuthenticationError, ConfigurationError, NotFoundError
from app.core.token_service import (
    create_access_token,
    decode_access_token,
    verify_access_token,
    validate_signing_secret,
    get_auth_secret_key,
    ALGORITHM,
)
from app.models.domain import UserRole
from app.models.orm import UserRecord, SessionRecord
from app.services.session_service import (
    create_session,
    validate_session,
    revoke_session,
    revoke_all_user_sessions,
)

# Test signing secret (strictly 32+ characters, distinct from any encryption key)
TEST_SECRET_KEY = "test_auth_secret_key_0123456789abcdef0123456789abcdef"
ALT_SECRET_KEY = "alt_auth_secret_key_9876543210fedcba9876543210fedcba"


@pytest.fixture
def test_user(test_db_session):
    """Fixture providing an active test user in the database."""
    user = UserRecord(
        username="stage2_test_user",
        password_hash="$argon2id$v=19$m=65536,t=3,p=4$dummyhash",
        role=UserRole.OPERATOR.value,
        is_active=True,
    )
    test_db_session.add(user)
    test_db_session.commit()
    test_db_session.refresh(user)
    return user


# ==============================================================================
# 1. JWT TOKEN SERVICE TESTS
# ==============================================================================

def test_successful_token_creation():
    """Test generating a valid HS256 JWT access token with all required claims."""
    token = create_access_token(
        user_id=42,
        jti="jti-uuid-unique-12345",
        role="operator",
        secret_key=TEST_SECRET_KEY,
    )
    assert isinstance(token, str)
    assert len(token.split(".")) == 3  # Header, Payload, Signature

    # Direct decode to inspect payload
    payload = jwt.decode(
        token,
        TEST_SECRET_KEY,
        algorithms=[ALGORITHM],
        audience=settings.AUTH_TOKEN_AUDIENCE,
    )
    assert payload["sub"] == "42"
    assert payload["jti"] == "jti-uuid-unique-12345"
    assert payload["role"] == "operator"
    assert payload["iss"] == settings.AUTH_TOKEN_ISSUER
    assert payload["aud"] == settings.AUTH_TOKEN_AUDIENCE
    assert "iat" in payload
    assert "exp" in payload
    assert payload["exp"] > payload["iat"]


def test_valid_token_verification():
    """Test that verify_access_token successfully validates and returns claims."""
    token = create_access_token(
        user_id="user_admin",
        jti="session_jti_999",
        role="admin",
        secret_key=TEST_SECRET_KEY,
    )
    claims = verify_access_token(token, secret_key=TEST_SECRET_KEY)
    assert claims["sub"] == "user_admin"
    assert claims["jti"] == "session_jti_999"
    assert claims["role"] == "admin"


def test_invalid_signature():
    """Test that a token signed with a different key is rejected."""
    token = create_access_token(
        user_id=1,
        jti="session_jti_1",
        secret_key=TEST_SECRET_KEY,
    )
    with pytest.raises(AuthenticationError, match="Invalid token signature"):
        verify_access_token(token, secret_key=ALT_SECRET_KEY)


def test_tampered_payload():
    """Test that altering any character in the JWT payload invalidates verification."""
    token = create_access_token(
        user_id=1,
        jti="session_jti_1",
        role="viewer",
        secret_key=TEST_SECRET_KEY,
    )
    header_b64, payload_b64, sig_b64 = token.split(".")
    # Tamper payload by substituting characters
    tampered_payload = payload_b64[:-2] + "AA"
    tampered_token = f"{header_b64}.{tampered_payload}.{sig_b64}"

    with pytest.raises(AuthenticationError):
        verify_access_token(tampered_token, secret_key=TEST_SECRET_KEY)


def test_expired_token():
    """Test that an expired token is rejected by verify_access_token but decodable with verify_exp=False."""
    token = create_access_token(
        user_id=1,
        jti="expired_jti",
        expires_delta=timedelta(seconds=-10),  # expired 10s ago
        secret_key=TEST_SECRET_KEY,
    )
    with pytest.raises(AuthenticationError, match="Token has expired"):
        verify_access_token(token, secret_key=TEST_SECRET_KEY)

    # decode_access_token with verify_exp=False should still decode
    claims = decode_access_token(token, secret_key=TEST_SECRET_KEY, verify_exp=False)
    assert claims["jti"] == "expired_jti"


def test_invalid_issuer():
    """Test that tokens with an invalid or untrusted issuer claim are rejected."""
    now = datetime.now(timezone.utc)
    raw_payload = {
        "sub": "1",
        "jti": "jti_bad_iss",
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(hours=1)).timestamp()),
        "iss": "untrusted_issuer_malicious",
        "aud": settings.AUTH_TOKEN_AUDIENCE,
    }
    token = jwt.encode(raw_payload, TEST_SECRET_KEY, algorithm=ALGORITHM)

    with pytest.raises(AuthenticationError, match="Invalid token issuer"):
        verify_access_token(token, secret_key=TEST_SECRET_KEY)


def test_invalid_audience():
    """Test that tokens with an untrusted audience claim are rejected."""
    now = datetime.now(timezone.utc)
    raw_payload = {
        "sub": "1",
        "jti": "jti_bad_aud",
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(hours=1)).timestamp()),
        "iss": settings.AUTH_TOKEN_ISSUER,
        "aud": "wrong_audience_service",
    }
    token = jwt.encode(raw_payload, TEST_SECRET_KEY, algorithm=ALGORITHM)

    with pytest.raises(AuthenticationError, match="Invalid token audience"):
        verify_access_token(token, secret_key=TEST_SECRET_KEY)


def test_missing_required_claims():
    """Test that tokens missing any of the required claims (sub, jti, iat, exp, iss, aud) are rejected."""
    now = datetime.now(timezone.utc)
    base_claims = {
        "sub": "1",
        "jti": "jti_test",
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(hours=1)).timestamp()),
        "iss": settings.AUTH_TOKEN_ISSUER,
        "aud": settings.AUTH_TOKEN_AUDIENCE,
    }

    for missing_claim in ["sub", "jti", "iat", "exp", "iss", "aud"]:
        incomplete_claims = {k: v for k, v in base_claims.items() if k != missing_claim}
        token = jwt.encode(incomplete_claims, TEST_SECRET_KEY, algorithm=ALGORITHM)

        with pytest.raises(AuthenticationError):
            verify_access_token(token, secret_key=TEST_SECRET_KEY)


def test_unsupported_algorithm():
    """Test that tokens using algorithms other than HS256 (including none or HS384) are rejected."""
    now = datetime.now(timezone.utc)
    raw_payload = {
        "sub": "1",
        "jti": "jti_algo",
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(hours=1)).timestamp()),
        "iss": settings.AUTH_TOKEN_ISSUER,
        "aud": settings.AUTH_TOKEN_AUDIENCE,
    }

    # Algorithm HS384
    token_hs384 = jwt.encode(raw_payload, TEST_SECRET_KEY, algorithm="HS384")
    with pytest.raises(AuthenticationError):
        verify_access_token(token_hs384, secret_key=TEST_SECRET_KEY)

    # Algorithm none (insecure unsigned)
    token_none = jwt.encode(raw_payload, key="", algorithm="none")
    with pytest.raises(AuthenticationError):
        verify_access_token(token_none, secret_key=TEST_SECRET_KEY)


def test_malformed_token():
    """Test that malformed, empty, or unparseable tokens raise AuthenticationError."""
    with pytest.raises(AuthenticationError):
        verify_access_token("this_is_not_a_jwt")

    with pytest.raises(AuthenticationError):
        verify_access_token("foo.bar")

    with pytest.raises(AuthenticationError):
        verify_access_token("")

    with pytest.raises(AuthenticationError):
        verify_access_token("   ")


def test_signing_secret_validation():
    """Test validation rules for AUTH_SECRET_KEY."""
    # 1. Empty secret
    with pytest.raises(ConfigurationError):
        validate_signing_secret("")

    # 2. Too short (< 32 characters)
    with pytest.raises(ConfigurationError, match="too weak"):
        validate_signing_secret("short_secret_under_32_chars")

    # 3. Exactly equals ENCRYPTION_KEY
    if settings.ENCRYPTION_KEY:
        with pytest.raises(ConfigurationError, match="must not reuse the ENCRYPTION_KEY"):
            validate_signing_secret(settings.ENCRYPTION_KEY)


# ==============================================================================
# 2. PERSISTENT SESSION SERVICE TESTS
# ==============================================================================

def test_successful_session_creation(test_db_session, test_user):
    """Test session creation generates random JTI and persists SessionRecord."""
    session, jti = create_session(test_db_session, test_user.id)

    assert session.id is not None
    assert session.user_id == test_user.id
    assert session.token_id == jti
    assert len(jti) == 64  # 32 bytes hex
    assert session.revoked_at is None
    exp = session.expires_at
    if exp.tzinfo is None:
        exp = exp.replace(tzinfo=timezone.utc)
    assert exp > datetime.now(timezone.utc)

    # Verify queryable from DB
    persisted = test_db_session.query(SessionRecord).filter_by(token_id=jti).first()
    assert persisted is not None
    assert persisted.user_id == test_user.id


def test_successful_session_validation(test_db_session, test_user):
    """Test validate_session returns the session and user record."""
    session, jti = create_session(test_db_session, test_user.id)

    val_session, val_user = validate_session(test_db_session, jti)
    assert val_session.id == session.id
    assert val_user.id == test_user.id
    assert val_user.username == test_user.username


def test_unknown_session_rejection(test_db_session):
    """Test that non-existent session identifiers raise AuthenticationError."""
    with pytest.raises(AuthenticationError, match="Session not found"):
        validate_session(test_db_session, "non_existent_token_id_0000000000000000000000")


def test_expired_session_rejection(test_db_session, test_user):
    """Test that an expired database session raises AuthenticationError."""
    session, jti = create_session(
        test_db_session,
        test_user.id,
        expires_delta=timedelta(seconds=-10),  # expired
    )
    with pytest.raises(AuthenticationError, match="Session has expired"):
        validate_session(test_db_session, jti)


def test_revoked_session_rejection(test_db_session, test_user):
    """Test that a revoked session raises AuthenticationError."""
    session, jti = create_session(test_db_session, test_user.id)
    revoke_session(test_db_session, jti)

    with pytest.raises(AuthenticationError, match="Session has been revoked"):
        validate_session(test_db_session, jti)


def test_inactive_user_rejection(test_db_session, test_user):
    """Test that deactivated users cannot create sessions or validate existing sessions."""
    # 1. Existing session becomes invalid if user is deactivated
    session, jti = create_session(test_db_session, test_user.id)

    test_user.is_active = False
    test_db_session.commit()

    with pytest.raises(AuthenticationError, match="User account is inactive"):
        validate_session(test_db_session, jti)

    # 2. Cannot create new session for inactive user
    with pytest.raises(AuthenticationError, match="Cannot create a session for an inactive user"):
        create_session(test_db_session, test_user.id)


def test_single_session_revocation(test_db_session, test_user):
    """Test revoking a single session leaves other user sessions active."""
    s1, jti1 = create_session(test_db_session, test_user.id)
    s2, jti2 = create_session(test_db_session, test_user.id)

    assert revoke_session(test_db_session, jti1) is True

    # jti1 must now be rejected
    with pytest.raises(AuthenticationError, match="Session has been revoked"):
        validate_session(test_db_session, jti1)

    # jti2 must remain completely valid
    v_s2, v_u2 = validate_session(test_db_session, jti2)
    assert v_s2.token_id == jti2


def test_revocation_of_all_sessions_for_user(test_db_session, test_user):
    """Test revoking all sessions for a user invalidates all active sessions."""
    s1, jti1 = create_session(test_db_session, test_user.id)
    s2, jti2 = create_session(test_db_session, test_user.id)
    s3, jti3 = create_session(test_db_session, test_user.id)

    revoked_count = revoke_all_user_sessions(test_db_session, test_user.id)
    assert revoked_count == 3

    for jti in [jti1, jti2, jti3]:
        with pytest.raises(AuthenticationError, match="Session has been revoked"):
            validate_session(test_db_session, jti)


# ==============================================================================
# 3. SECURITY INTEGRATION TESTS
# ==============================================================================

def test_revoked_database_session_invalidates_otherwise_valid_jwt(test_db_session, test_user):
    """
    Test the fundamental security requirement:
    Even if a JWT has a 100% valid signature and unexpired timestamp,
    revoking its session in the database immediately invalidates authentication.
    """
    session, jti = create_session(test_db_session, test_user.id)

    # Issue JWT matching this session
    token = create_access_token(
        user_id=test_user.id,
        jti=jti,
        secret_key=TEST_SECRET_KEY,
    )

    # Step 1: JWT is valid, session is valid
    claims = verify_access_token(token, secret_key=TEST_SECRET_KEY)
    assert claims["jti"] == jti
    val_session, val_user = validate_session(test_db_session, claims["jti"])
    assert val_user.id == test_user.id

    # Step 2: Revoke database session
    revoke_session(test_db_session, jti)

    # Step 3: JWT cryptographic verification still passes
    claims_after = verify_access_token(token, secret_key=TEST_SECRET_KEY)
    assert claims_after["jti"] == jti

    # Step 4: Full session validation fails closed!
    with pytest.raises(AuthenticationError, match="Session has been revoked"):
        validate_session(test_db_session, claims_after["jti"])


def test_database_errors_fail_closed(test_db_session, test_user):
    """Test that database failures during session validation fail closed with AuthenticationError."""
    session, jti = create_session(test_db_session, test_user.id)

    # Mock database session query to simulate database connection loss/failure
    mock_db = MagicMock()
    mock_db.query.side_effect = SQLAlchemyError("SQLite connection locked")

    with pytest.raises(AuthenticationError, match="Database error during session validation"):
        validate_session(mock_db, jti)


def test_role_changes_reflected_from_current_database_state(test_db_session, test_user):
    """
    Test that user role is always derived authoritatively from the live database record,
    not blindly trusted from claims encoded in an earlier JWT.
    """
    assert test_user.role == UserRole.OPERATOR.value
    session, jti = create_session(test_db_session, test_user.id)

    # JWT issued when user was "operator"
    token = create_access_token(
        user_id=test_user.id,
        jti=jti,
        role=test_user.role,
        secret_key=TEST_SECRET_KEY,
    )
    claims = verify_access_token(token, secret_key=TEST_SECRET_KEY)
    assert claims["role"] == "operator"

    # Admin promotes user to "admin" in database
    test_user.role = UserRole.ADMIN.value
    test_db_session.commit()

    # Session validation resolves the latest database user record
    val_session, val_user = validate_session(test_db_session, claims["jti"])
    assert val_user.role == UserRole.ADMIN.value  # Reflects current DB role, not old token
