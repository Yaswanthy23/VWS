"""
Authentication & Authorization Domain Models for Mini Cloud Console.

Legacy static tokens (KNOWN_TOKENS), default user fallbacks (DEFAULT_ADMIN_USER),
and header-based identity assertions (X-User-Id / X-User-Role) have been completely removed.
All API endpoints require real SQLite-backed JWT session authentication.
"""

from typing import Dict, List, Optional, Set
from app.core.auth_context import SessionAuthContext, ROLE_PERMISSIONS, get_role_permissions
from app.core.exceptions import AuthenticationError, AuthorizationError

# Domain alias pointing directly to the authoritative session context
AuthenticatedUser = SessionAuthContext

