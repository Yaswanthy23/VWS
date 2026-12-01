"""
Persistent Session Management Service for Mini Cloud Console.

Manages the lifecycle of user sessions stored in the SQLite `user_sessions` table.
Guarantees that token revocation, session expiry, and user account status are
authoritatively validated on every session check.
Database failures fail closed.
Never logs complete JWT tokens or user passwords.
"""

from datetime import datetime, timezone, timedelta
import secrets
from typing import Optional, Tuple
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.exceptions import AuthenticationError, NotFoundError
from app.core.logging import logger
from app.models.orm import SessionRecord, UserRecord


def create_session(
    db: Session,
    user_id: int,
    expires_delta: Optional[timedelta] = None,
) -> Tuple[SessionRecord, str]:
    """
    Creates and persists a new authenticated session for a user.

    - Generates a cryptographically secure random session identifier (JTI).
    - Verifies that the user exists and is active.
    - Persists the session in the database with UTC timestamps.
    - Never persists complete JWT tokens.

    Args:
        db: Active SQLAlchemy database session.
        user_id: Primary key ID of the user.
        expires_delta: Optional custom duration before session expires.

    Returns:
        A tuple of (SessionRecord, token_id/jti string).

    Raises:
        NotFoundError: If the user ID does not exist.
        AuthenticationError: If the user is inactive or a database error occurs.
    """
    try:
        user = db.query(UserRecord).filter_by(id=user_id).first()
    except SQLAlchemyError as exc:
        logger.error("Database error looking up user for session creation: %s", type(exc).__name__)
        raise AuthenticationError("Database error during session creation.")

    if not user:
        raise NotFoundError(f"User with ID {user_id} not found.")

    if not user.is_active:
        raise AuthenticationError("Cannot create a session for an inactive user.")

    # Generate 256-bit cryptographically secure random session token identifier
    token_id = secrets.token_hex(32)

    now = datetime.now(timezone.utc)
    lifetime = expires_delta or timedelta(minutes=settings.AUTH_TOKEN_EXPIRE_MINUTES)
    expires_at = now + lifetime

    session = SessionRecord(
        user_id=user.id,
        token_id=token_id,
        created_at=now,
        expires_at=expires_at,
        revoked_at=None,
    )

    try:
        db.add(session)
        db.commit()
        db.refresh(session)
    except SQLAlchemyError as exc:
        db.rollback()
        logger.error("Database error committing new session: %s", type(exc).__name__)
        raise AuthenticationError("Database error during session creation.")

    return session, token_id


def validate_session(db: Session, token_id: str) -> Tuple[SessionRecord, UserRecord]:
    """
    Validates that a session exists, has not expired, has not been revoked,
    and belongs to an active user.

    Fails closed on any inconsistency or database error.

    Args:
        db: Active SQLAlchemy database session.
        token_id: The unique session identifier (JTI) from the token.

    Returns:
        A tuple of (SessionRecord, UserRecord).

    Raises:
        AuthenticationError: If session is missing, expired, revoked, or user is inactive.
    """
    if not token_id or not isinstance(token_id, str) or not token_id.strip():
        raise AuthenticationError("Missing or invalid session identifier.")

    clean_token_id = token_id.strip()

    try:
        session = db.query(SessionRecord).filter_by(token_id=clean_token_id).first()
    except SQLAlchemyError as exc:
        logger.error("Database error looking up session: %s", type(exc).__name__)
        raise AuthenticationError("Database error during session validation.")

    if not session:
        raise AuthenticationError("Session not found or invalid.")

    # 1. Check revocation
    if session.revoked_at is not None:
        raise AuthenticationError("Session has been revoked.")

    # 2. Check expiration (UTC consistent)
    now = datetime.now(timezone.utc)
    exp = session.expires_at
    if exp.tzinfo is None:
        exp = exp.replace(tzinfo=timezone.utc)

    if exp <= now:
        raise AuthenticationError("Session has expired.")

    # 3. Lookup and validate current user record from database
    try:
        user = db.query(UserRecord).filter_by(id=session.user_id).first()
    except SQLAlchemyError as exc:
        logger.error("Database error looking up user for session: %s", type(exc).__name__)
        raise AuthenticationError("Database error during session validation.")

    if not user:
        raise AuthenticationError("User associated with session not found.")

    if not user.is_active:
        raise AuthenticationError("User account is inactive.")

    return session, user


def revoke_session(db: Session, token_id: str) -> bool:
    """
    Immediately revokes a single session by its unique token_id (JTI).

    Args:
        db: Active SQLAlchemy database session.
        token_id: The unique session identifier.

    Returns:
        True if the session was found and revoked (or already revoked), False if not found.

    Raises:
        AuthenticationError: If a database error occurs.
    """
    if not token_id or not isinstance(token_id, str) or not token_id.strip():
        return False

    clean_token_id = token_id.strip()

    try:
        session = db.query(SessionRecord).filter_by(token_id=clean_token_id).first()
        if not session:
            return False

        if session.revoked_at is None:
            session.revoked_at = datetime.now(timezone.utc)
            db.commit()

        return True
    except SQLAlchemyError as exc:
        db.rollback()
        logger.error("Database error revoking session: %s", type(exc).__name__)
        raise AuthenticationError("Database error during session revocation.")


def revoke_all_user_sessions(db: Session, user_id: int) -> int:
    """
    Immediately revokes all active sessions for a specific user.

    Args:
        db: Active SQLAlchemy database session.
        user_id: Primary key ID of the user.

    Returns:
        The number of active sessions that were revoked.

    Raises:
        AuthenticationError: If a database error occurs.
    """
    try:
        now = datetime.now(timezone.utc)
        active_sessions = db.query(SessionRecord).filter(
            SessionRecord.user_id == user_id,
            SessionRecord.revoked_at.is_(None),
        ).all()

        revoked_count = len(active_sessions)
        for s in active_sessions:
            s.revoked_at = now

        if revoked_count > 0:
            db.commit()

        return revoked_count
    except SQLAlchemyError as exc:
        db.rollback()
        logger.error("Database error revoking all sessions for user %d: %s", user_id, type(exc).__name__)
        raise AuthenticationError("Database error during session revocation.")
