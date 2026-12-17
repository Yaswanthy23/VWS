"""
P8 — Database Retention Service (Explicit, Non-Scheduled)
=========================================================
Provides explicit, operator/admin-invoked pruning functions for:
- Expired or revoked `user_sessions` older than N days (default 7)
- Expired `login_attempts` older than N days (default 7)

Not scheduled automatically; audit archival/pruning requires a separate
reviewed archival export & verification workflow before deletion.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from sqlalchemy import and_, or_
from sqlalchemy.orm import Session

from app.models.orm import LoginAttemptRecord, SessionRecord


def _utc_cutoff(older_than_days: int) -> datetime:
    if older_than_days < 0:
        raise ValueError("older_than_days must be non-negative.")
    return datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=older_than_days)


def prune_expired_sessions(
    db: Session,
    older_than_days: int = 7,
    *,
    dry_run: bool = False,
) -> int:
    """
    Remove expired or revoked `user_sessions` older than `older_than_days`.
    Never deletes active, unexpired sessions.
    """
    cutoff = _utc_cutoff(older_than_days)
    query = db.query(SessionRecord).filter(
        or_(
            and_(SessionRecord.revoked_at.isnot(None), SessionRecord.revoked_at < cutoff),
            SessionRecord.expires_at < cutoff,
        )
    )
    if dry_run:
        return query.count()
    deleted = query.delete(synchronize_session=False)
    db.commit()
    return int(deleted)


def prune_expired_login_attempts(
    db: Session,
    older_than_days: int = 7,
    *,
    dry_run: bool = False,
) -> int:
    """
    Remove stale `login_attempts` older than `older_than_days` that are no longer blocked.
    """
    cutoff = _utc_cutoff(older_than_days)
    query = db.query(LoginAttemptRecord).filter(
        LoginAttemptRecord.last_attempt_at < cutoff,
        or_(
            LoginAttemptRecord.blocked_until.is_(None),
            LoginAttemptRecord.blocked_until < cutoff,
        ),
    )
    if dry_run:
        return query.count()
    deleted = query.delete(synchronize_session=False)
    db.commit()
    return int(deleted)
