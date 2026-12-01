"""
Administrator bootstrap utility for Mini Cloud Console.

Creates the initial administrator account on an uninitialized/empty users table.
Never overwrites existing administrator or user records.
"""

from typing import Optional
from sqlalchemy.orm import Session
from app.core.config import settings
from app.core.exceptions import ConfigurationError, ValidationError
from app.core.logging import logger
from app.core.password import hash_password
from app.models.domain import UserRole
from app.models.orm import UserRecord


def bootstrap_initial_admin(
    db: Session,
    username: Optional[str] = None,
    password: Optional[str] = None,
    require_credentials: bool = False,
) -> Optional[UserRecord]:
    """
    Bootstrap the initial administrator user if no users exist in the database.

    Rules:
    - If any user already exists, bootstrap is skipped immediately (never overwrites).
    - If no users exist, username and password from arguments or settings are used.
    - If required credentials are missing and require_credentials=True, raises ConfigurationError.
    - If required credentials are missing and require_credentials=False, logs a warning and returns None.
    - Passwords and sensitive data are NEVER logged.

    Args:
        db: Active SQLAlchemy database session.
        username: Administrator username (defaults to settings.INITIAL_ADMIN_USERNAME).
        password: Administrator password (defaults to settings.INITIAL_ADMIN_PASSWORD).
        require_credentials: When True, raises ConfigurationError if credentials are missing.

    Returns:
        The created UserRecord if bootstrap succeeded, or None if skipped.
    """
    # 1. Check if any users already exist
    existing_user_count = db.query(UserRecord).count()
    if existing_user_count > 0:
        logger.info(
            "Users table already contains %d record(s). Skipping initial administrator bootstrap.",
            existing_user_count,
        )
        return None

    # 2. Resolve credentials from parameters or application settings
    admin_user = (username or settings.INITIAL_ADMIN_USERNAME or "").strip()
    admin_pass = password if password is not None else (settings.INITIAL_ADMIN_PASSWORD or "")

    # 3. Handle missing credentials
    if not admin_user or not admin_pass:
        if require_credentials:
            raise ConfigurationError(
                "Initial administrator credentials are required when initializing a new database. "
                "Please configure INITIAL_ADMIN_USERNAME and INITIAL_ADMIN_PASSWORD."
            )
        logger.warning(
            "Users table is empty but INITIAL_ADMIN_USERNAME / INITIAL_ADMIN_PASSWORD are not configured. "
            "Skipping administrator bootstrap."
        )
        return None

    # 4. Input validation
    if len(admin_user) < 3:
        raise ValidationError("Administrator username must be at least 3 characters long.")

    if len(admin_pass) < 8:
        raise ValidationError("Administrator password must be at least 8 characters long.")

    # 5. Hash password and insert record
    hashed = hash_password(admin_pass)
    new_admin = UserRecord(
        username=admin_user,
        password_hash=hashed,
        role=UserRole.ADMIN.value,
        is_active=True,
    )
    db.add(new_admin)
    db.commit()
    db.refresh(new_admin)

    logger.info(
        "Successfully bootstrapped initial administrator user '%s' with role '%s' (id: %d).",
        new_admin.username,
        new_admin.role,
        new_admin.id,
    )
    return new_admin
