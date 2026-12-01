"""
Persistent SQLite-Backed Login Rate Limiting Service.

Protects against brute-force password guessing attacks without Redis or external infrastructure.
- Uses persistent SQLite storage across backend restarts.
- Tracks attempts by client IP and compound IP:username.
- Primary protection keyed by client IP prevents denial of service against legitimate users.
- Never blindly trusts X-Forwarded-For.
- Fail closed: database errors during rate limit checks raise errors rather than bypassing security.
"""

from datetime import datetime, timezone, timedelta
from typing import Optional
from fastapi import HTTPException, status
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.logging import logger
from app.models.orm import LoginAttemptRecord


def _ensure_utc(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


def check_rate_limit(db: Session, client_ip: str, username: str) -> None:
    """
    Checks whether the client IP or compound IP:username is currently blocked or exceeds
    the configured failure threshold.

    Raises:
        HTTPException(429): If rate limit is exceeded.
        HTTPException(500): If database error occurs (fail closed).
    """
    key_ip = f"ip:{client_ip.strip()}"
    key_user = f"ip_user:{client_ip.strip()}:{username.strip().lower()}"
    now = datetime.now(timezone.utc)

    try:
        records = db.query(LoginAttemptRecord).filter(
            LoginAttemptRecord.key.in_([key_ip, key_user])
        ).all()
    except SQLAlchemyError as exc:
        logger.error("Database error during rate limit check: %s", type(exc).__name__)
        # Fail closed: never bypass rate limiting on database errors
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Security verification service temporarily unavailable.",
        )

    for rec in records:
        blocked = _ensure_utc(rec.blocked_until)
        if blocked and blocked > now:
            retry_after = int((blocked - now).total_seconds()) + 1
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=f"Too many failed login attempts. Please try again in {retry_after} seconds.",
                headers={"Retry-After": str(retry_after)},
            )

        # Check if attempt count in the active window exceeds limit
        first_at = _ensure_utc(rec.first_attempt_at)
        window = timedelta(seconds=settings.LOGIN_RATE_LIMIT_WINDOW_SECONDS)
        if first_at and (now - first_at) < window:
            if rec.attempt_count >= settings.LOGIN_RATE_LIMIT_MAX_ATTEMPTS:
                # Lockout
                rec.blocked_until = now + timedelta(seconds=settings.LOGIN_RATE_LIMIT_LOCKOUT_SECONDS)
                try:
                    db.commit()
                except SQLAlchemyError:
                    db.rollback()
                retry_after = settings.LOGIN_RATE_LIMIT_LOCKOUT_SECONDS
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail=f"Too many failed login attempts. Account access paused for {retry_after} seconds.",
                    headers={"Retry-After": str(retry_after)},
                )


def record_failed_attempt(db: Session, client_ip: str, username: str) -> None:
    """
    Records a failed login attempt for the client IP and compound IP:username.
    """
    key_ip = f"ip:{client_ip.strip()}"
    key_user = f"ip_user:{client_ip.strip()}:{username.strip().lower()}"
    now = datetime.now(timezone.utc)
    window = timedelta(seconds=settings.LOGIN_RATE_LIMIT_WINDOW_SECONDS)
    lockout = timedelta(seconds=settings.LOGIN_RATE_LIMIT_LOCKOUT_SECONDS)

    try:
        for key in [key_ip, key_user]:
            rec = db.query(LoginAttemptRecord).filter_by(key=key).first()
            if not rec:
                rec = LoginAttemptRecord(
                    key=key,
                    attempt_count=1,
                    first_attempt_at=now,
                    last_attempt_at=now,
                    blocked_until=None,
                )
                db.add(rec)
            else:
                first_at = _ensure_utc(rec.first_attempt_at)
                if first_at and (now - first_at) > window:
                    # Window expired; reset counter
                    rec.attempt_count = 1
                    rec.first_attempt_at = now
                    rec.blocked_until = None
                else:
                    rec.attempt_count += 1
                    if rec.attempt_count >= settings.LOGIN_RATE_LIMIT_MAX_ATTEMPTS:
                        rec.blocked_until = now + lockout
                rec.last_attempt_at = now

        db.commit()
    except SQLAlchemyError as exc:
        db.rollback()
        logger.error("Database error recording failed login attempt: %s", type(exc).__name__)


def record_successful_login(db: Session, client_ip: str, username: str) -> None:
    """
    Resets the failed attempt counters upon a successful authentication.
    """
    key_ip = f"ip:{client_ip.strip()}"
    key_user = f"ip_user:{client_ip.strip()}:{username.strip().lower()}"

    try:
        # Reset compound ip:user record completely
        user_rec = db.query(LoginAttemptRecord).filter_by(key=key_user).first()
        if user_rec:
            db.delete(user_rec)

        # Clear IP lockout or decrement IP counter if present
        ip_rec = db.query(LoginAttemptRecord).filter_by(key=key_ip).first()
        if ip_rec:
            ip_rec.attempt_count = max(0, ip_rec.attempt_count - 1)
            ip_rec.blocked_until = None

        db.commit()
    except SQLAlchemyError as exc:
        db.rollback()
        logger.error("Database error resetting rate limit counters on login: %s", type(exc).__name__)
