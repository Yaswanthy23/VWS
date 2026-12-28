"""In-memory session token store for the local VWS MCP bridge."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


@dataclass(frozen=True)
class BridgeSession:
    """In-memory authenticated session metadata (never persisted to disk)."""

    access_token: str
    username: str
    role: str
    permissions: List[str]
    expires_in: int
    acquired_at: datetime


class InMemoryTokenStore:
    """Async-safe in-memory token store that never writes secrets to disk."""

    def __init__(self) -> None:
        self._lock = asyncio.Lock()
        self._session: Optional[BridgeSession] = None

    async def set_session(
        self,
        access_token: str,
        user: Dict[str, Any],
        expires_in: int,
    ) -> BridgeSession:
        clean_token = (access_token or "").strip()
        if not clean_token:
            raise ValueError("Access token cannot be empty.")
        session = BridgeSession(
            access_token=clean_token,
            username=str(user.get("username") or "unknown"),
            role=str(user.get("role") or "unknown"),
            permissions=list(user.get("permissions") or []),
            expires_in=int(expires_in),
            acquired_at=datetime.now(timezone.utc),
        )
        async with self._lock:
            self._session = session
        return session

    async def get_token(self) -> Optional[str]:
        async with self._lock:
            return self._session.access_token if self._session else None

    async def get_status(self) -> Dict[str, Any]:
        async with self._lock:
            if not self._session:
                return {
                    "authenticated": False,
                    "username": None,
                    "role": None,
                    "permissions": [],
                    "expires_in": None,
                    "acquired_at": None,
                }
            return {
                "authenticated": True,
                "username": self._session.username,
                "role": self._session.role,
                "permissions": list(self._session.permissions),
                "expires_in": self._session.expires_in,
                "acquired_at": self._session.acquired_at.isoformat(),
            }

    async def clear(self) -> None:
        async with self._lock:
            self._session = None
