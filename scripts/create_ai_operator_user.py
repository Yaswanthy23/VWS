"""
Controlled helper to provision the dedicated `vws-ai-operator` account.

Uses the existing backend database session, ORM model, Argon2id password
hashing, and authoritative RBAC/session verification path.
Never prints or persists the generated password.
"""

from __future__ import annotations

import getpass
import os
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parent.parent
_BACKEND_DIR = _REPO_ROOT / "backend"
if str(_BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(_BACKEND_DIR))

from sqlalchemy import func

from app.core.auth_context import get_role_permissions
from app.core.database import SessionLocal
from app.core.password import hash_password, verify_password
from app.core.token_service import create_access_token, verify_access_token
from app.models.domain import UserRole
from app.models.orm import UserRecord
from app.services.session_service import create_session, revoke_session, validate_session

TARGET_USERNAME = "vws-ai-operator"
TARGET_ROLE = UserRole.AI_OPERATOR.value
EXPECTED_PERMISSIONS = {
    "vm:read",
    "vm:control",
    "vm:create",
    "vm:register",
    "image:read",
    "audit:read",
    "system:read",
}


def _validate_password_strength(password: str) -> str | None:
    """Validate password length and non-blank constraints without exposing the value."""
    if not password or not password.strip():
        return "Password cannot be empty or whitespace."
    if len(password) < 6:
        return "Password must be at least 6 characters long."
    if len(password) > 256:
        return "Password must not exceed 256 characters."
    return None


def _prompt_password() -> str:
    """
    Obtain the password via hidden interactive prompt (getpass) or a
    secure one-time environment variable (popped immediately from os.environ).
    """
    env_pw = os.environ.pop("VWS_PROVISION_PASSWORD", None)
    if env_pw is not None:
        err = _validate_password_strength(env_pw)
        if err:
            env_pw = ""
            raise ValueError(err)
        return env_pw

    password = getpass.getpass(f"Enter password for '{TARGET_USERNAME}': ")
    confirm = getpass.getpass(f"Confirm password for '{TARGET_USERNAME}': ")
    if password != confirm:
        confirm = ""
        password = ""
        raise ValueError("Passwords do not match.")
    confirm = ""
    err = _validate_password_strength(password)
    if err:
        password = ""
        raise ValueError(err)
    return password


def create_ai_operator_account() -> int:
    """Create and verify the dedicated `vws-ai-operator` user without printing secrets."""
    db = SessionLocal()
    temp_jti: str | None = None
    password = ""
    try:
        existing = (
            db.query(UserRecord)
            .filter(func.lower(UserRecord.username) == TARGET_USERNAME.lower())
            .first()
        )
        if existing is not None:
            print(
                f"ERROR: User '{TARGET_USERNAME}' already exists (id={existing.id}). "
                "Refusing to overwrite.",
                file=sys.stderr,
            )
            return 1

        password = _prompt_password()
        password_hash = hash_password(password)

        user = UserRecord(
            username=TARGET_USERNAME,
            password_hash=password_hash,
            role=TARGET_ROLE,
            is_active=True,
        )
        db.add(user)
        db.commit()
        db.refresh(user)

        if not user.is_active or user.role != TARGET_ROLE:
            raise RuntimeError("Created user failed active/role verification.")

        # Verify authentication & authoritative permissions through the normal auth path.
        if not verify_password(password, user.password_hash):
            raise RuntimeError("Password hash verification failed.")

        _, temp_jti = create_session(db, user.id)
        token = create_access_token(user_id=user.id, jti=temp_jti, role=user.role)
        claims = verify_access_token(token)
        _, validated_user = validate_session(db, claims.get("jti"))
        permissions = get_role_permissions(validated_user.role)

        if permissions != EXPECTED_PERMISSIONS:
            raise RuntimeError(
                f"Resolved permissions {sorted(permissions)} do not match expected "
                f"{sorted(EXPECTED_PERMISSIONS)}."
            )

        revoke_session(db, temp_jti)
        temp_jti = None

        print(
            f"SUCCESS: Created user '{user.username}' (id={user.id}, role={user.role}, "
            f"is_active={user.is_active}) with {len(permissions)} verified permissions."
        )
        return 0
    except Exception as exc:
        db.rollback()
        if temp_jti:
            try:
                revoke_session(db, temp_jti)
            except Exception:
                pass
        print(f"ERROR: Account creation failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    finally:
        password = ""
        db.close()


if __name__ == "__main__":
    raise SystemExit(create_ai_operator_account())
