"""
Authentication Context & Permission Mapping for Mini Cloud Console.

Provides authoritatively resolved permission mappings and the authenticated
user context container for active database sessions.
"""

from dataclasses import dataclass
from typing import Dict, Set
from app.models.orm import SessionRecord, UserRecord

# Centralized role permission matrix.
# Admin ('*') includes all permissions including 'vm:create', 'vm:register', 'vm:unregister'.
ROLE_PERMISSIONS: Dict[str, Set[str]] = {
    "admin": {"*"},
    "operator": {
        "vm:read",
        "vm:control",
        "image:read",
        "audit:read",
        "ssh:credentials:read",
        "ssh:credentials:write",
        "ssh:test",
        "terminal:ticket",
    },
    "ai_operator": {
        "vm:read",
        "vm:control",
        "vm:create",
        "vm:register",
        "vm:exec",
        "image:read",
        "audit:read",
        "system:read",
    },
    "viewer": {
        "vm:read",
        "image:read",
        "audit:read",
    },
}


def get_role_permissions(role: str) -> Set[str]:
    """
    Returns the authoritative set of permissions for a given role name.
    Derived purely from backend configuration, never from client input or token claims.
    Fails closed (returns an empty permission set) for unknown or empty roles.
    """
    clean_role = (role or "").strip().lower()
    return set(ROLE_PERMISSIONS.get(clean_role, set()))


@dataclass
class SessionAuthContext:
    """
    Authenticated user context resolving the current active database session and user record.
    """
    user: UserRecord
    session: SessionRecord
    token_claims: dict
    permissions: Set[str]

    @property
    def id(self) -> int:
        return self.user.id

    @property
    def username(self) -> str:
        return self.user.username

    @property
    def role(self) -> str:
        return self.user.role

    @property
    def is_active(self) -> bool:
        return self.user.is_active

    def has_permission(self, permission: str) -> bool:
        if "*" in self.permissions or self.role.lower() == "admin":
            return True
        return permission in self.permissions
