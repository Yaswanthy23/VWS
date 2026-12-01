"""
JWT Token Service for Mini Cloud Console.

Handles HS256 JWT access token generation, decoding, and verification.
Strictly separates authentication signing keys from data encryption keys.
Never logs complete tokens, secrets, or raw payload signatures.
"""

from datetime import datetime, timezone, timedelta
from typing import Any, Dict, Optional, Union
import jwt
from jwt.exceptions import (
    ExpiredSignatureError,
    InvalidSignatureError,
    InvalidIssuerError,
    InvalidAudienceError,
    MissingRequiredClaimError,
    InvalidAlgorithmError,
    DecodeError,
    PyJWTError,
)

from app.core.config import settings
from app.core.exceptions import AuthenticationError, ConfigurationError

ALGORITHM = "HS256"
MIN_KEY_LENGTH = 32


def validate_signing_secret(secret: str) -> None:
    """
    Validates that the provided signing secret meets strict cryptographic safety requirements.

    Requirements:
    - Must not be empty or whitespace only.
    - Must never reuse ENCRYPTION_KEY.
    - Must be at least 32 characters long (256 bits).
    """
    if not secret or not isinstance(secret, str) or not secret.strip():
        raise ConfigurationError("AUTH_SECRET_KEY is not configured or is empty.")

    clean_secret = secret.strip()

    if settings.ENCRYPTION_KEY and clean_secret == settings.ENCRYPTION_KEY.strip():
        raise ConfigurationError("AUTH_SECRET_KEY must not reuse the ENCRYPTION_KEY.")

    if len(clean_secret) < MIN_KEY_LENGTH:
        raise ConfigurationError(
            f"AUTH_SECRET_KEY is too weak (length {len(clean_secret)}). "
            f"It must be at least {MIN_KEY_LENGTH} characters long."
        )


def get_auth_secret_key() -> str:
    """
    Retrieves and validates the application's configured authentication signing secret.

    Returns:
        The validated secret key string.

    Raises:
        ConfigurationError: If missing, weak, or reused from ENCRYPTION_KEY.
    """
    secret = (settings.AUTH_SECRET_KEY or "").strip()
    validate_signing_secret(secret)
    return secret


def create_access_token(
    user_id: Union[int, str],
    jti: str,
    role: Optional[str] = None,
    expires_delta: Optional[timedelta] = None,
    secret_key: Optional[str] = None,
) -> str:
    """
    Generates a cryptographically signed HS256 JWT access token.

    Required claims included:
    - sub: User ID string
    - jti: Unique session identifier
    - iat: Issued at (UTC epoch integer)
    - exp: Expiration time (UTC epoch integer)
    - iss: Application issuer
    - aud: Application audience

    Args:
        user_id: User identifier (int or str).
        jti: Unique session identifier / JTI.
        role: Optional user role (informational; authoritatively resolved from DB).
        expires_delta: Optional custom lifetime duration.
        secret_key: Optional custom signing secret (for testing or isolated contexts).

    Returns:
        Encoded JWT token string.
    """
    if user_id is None or (isinstance(user_id, str) and not user_id.strip()):
        raise AuthenticationError("User ID ('sub') cannot be empty.")

    if not jti or not isinstance(jti, str) or not jti.strip():
        raise AuthenticationError("Session token identifier ('jti') cannot be empty.")

    key = secret_key or get_auth_secret_key()
    validate_signing_secret(key)

    now = datetime.now(timezone.utc)
    lifetime = expires_delta or timedelta(minutes=settings.AUTH_TOKEN_EXPIRE_MINUTES)
    expire_time = now + lifetime

    payload: Dict[str, Any] = {
        "sub": str(user_id),
        "jti": str(jti).strip(),
        "iat": int(now.timestamp()),
        "exp": int(expire_time.timestamp()),
        "iss": settings.AUTH_TOKEN_ISSUER,
        "aud": settings.AUTH_TOKEN_AUDIENCE,
    }

    if role:
        payload["role"] = str(role)

    return jwt.encode(payload, key, algorithm=ALGORITHM)


def decode_access_token(
    token: str,
    secret_key: Optional[str] = None,
    verify_exp: bool = True,
) -> Dict[str, Any]:
    """
    Decodes an access token with signature and claim verification.

    Args:
        token: Encoded JWT token string.
        secret_key: Optional custom signing secret.
        verify_exp: Whether to verify expiration.

    Returns:
        Decoded claims dictionary.

    Raises:
        AuthenticationError: If invalid, malformed, expired, or tampered.
    """
    if not token or not isinstance(token, str) or not token.strip():
        raise AuthenticationError("Token cannot be empty or null.")

    key = secret_key or get_auth_secret_key()
    validate_signing_secret(key)

    try:
        payload = jwt.decode(
            token.strip(),
            key,
            algorithms=[ALGORITHM],
            issuer=settings.AUTH_TOKEN_ISSUER,
            audience=settings.AUTH_TOKEN_AUDIENCE,
            options={
                "require": ["sub", "jti", "iat", "exp", "iss", "aud"],
                "verify_signature": True,
                "verify_exp": verify_exp,
                "verify_iat": True,
                "verify_iss": True,
                "verify_aud": True,
            },
        )
        return payload

    except ExpiredSignatureError:
        raise AuthenticationError("Token has expired.")
    except InvalidSignatureError:
        raise AuthenticationError("Invalid token signature.")
    except InvalidIssuerError:
        raise AuthenticationError("Invalid token issuer.")
    except InvalidAudienceError:
        raise AuthenticationError("Invalid token audience.")
    except MissingRequiredClaimError as exc:
        raise AuthenticationError(f"Token missing required claim: {exc}")
    except InvalidAlgorithmError:
        raise AuthenticationError(f"Unsupported algorithm. Only {ALGORITHM} is permitted.")
    except DecodeError:
        raise AuthenticationError("Malformed or unparseable token.")
    except PyJWTError:
        raise AuthenticationError("Token validation failed.")


def verify_access_token(token: str, secret_key: Optional[str] = None) -> Dict[str, Any]:
    """
    Verifies an access token ensuring signature validity, algorithm restriction,
    non-expired status, and presence of all required claims.

    Args:
        token: Encoded JWT token string.
        secret_key: Optional custom signing secret.

    Returns:
        Decoded claims dictionary.

    Raises:
        AuthenticationError: If token fails any validation criteria.
    """
    return decode_access_token(token, secret_key=secret_key, verify_exp=True)
