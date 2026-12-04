import asyncio
import secrets
import time
from dataclasses import dataclass
from typing import Dict, Optional, List
from app.core.config import settings
from app.core.exceptions import ConflictError, AuthorizationError
from app.providers.base_ssh import BaseSSHSession


@dataclass
class TerminalTicket:
    ticket: str
    vm_id: int
    user_id: str
    client_ip: Optional[str]
    created_at: float
    expires_at: float
    session_token_id: Optional[str] = None


@dataclass
class ActiveTerminalSession:
    session_id: str
    vm_id: int
    user_id: str
    client_ip: Optional[str]
    created_at: float
    last_activity: float
    ssh_session: BaseSSHSession


class TerminalRegistry:
    """
    In-memory registry managing single-use connection tickets and active terminal sessions.
    Designed for single-process ASGI deployment (uvicorn --workers 1).
    Enforces per-VM and per-User concurrency limits, idle timeouts, and user isolation.
    """

    def __init__(self):
        self._lock = asyncio.Lock()
        self._tickets: Dict[str, TerminalTicket] = {}
        self._sessions: Dict[str, ActiveTerminalSession] = {}

    def _cleanup_dead_sessions_unlocked(self) -> None:
        now = time.time()
        for s_id, s in list(self._sessions.items()):
            is_dead = False
            try:
                is_dead = s.ssh_session.is_closed
            except Exception:
                is_dead = True
            if is_dead or (now - s.last_activity > float(settings.TERMINAL_IDLE_TIMEOUT_SECONDS)):
                self._sessions.pop(s_id, None)

    async def create_ticket(
        self,
        vm_id: int,
        user_id: str,
        client_ip: Optional[str] = None,
        session_token_id: Optional[str] = None,
    ) -> TerminalTicket:
        """
        Issues a cryptographically secure, short-lived single-use ticket
        bound to both the authenticated user_id, session_token_id, and requested vm_id.
        """
        async with self._lock:
            self._cleanup_expired_tickets_unlocked()
            self._cleanup_dead_sessions_unlocked()

            # 1. Enforce per-VM concurrency limit (0 or negative = unlimited)
            if settings.TERMINAL_MAX_SESSIONS_PER_VM > 0:
                active_vm_sessions = sum(1 for s in self._sessions.values() if s.vm_id == vm_id)
                if active_vm_sessions >= settings.TERMINAL_MAX_SESSIONS_PER_VM:
                    raise ConflictError(
                        f"Maximum concurrent terminal sessions ({settings.TERMINAL_MAX_SESSIONS_PER_VM}) "
                        f"reached for VM ID {vm_id}."
                    )

            # 2. Enforce per-User concurrency limit (0 or negative = unlimited)
            if settings.TERMINAL_MAX_SESSIONS_PER_USER > 0:
                active_user_sessions = sum(1 for s in self._sessions.values() if s.user_id == user_id)
                if active_user_sessions >= settings.TERMINAL_MAX_SESSIONS_PER_USER:
                    raise ConflictError(
                        f"Maximum concurrent terminal sessions ({settings.TERMINAL_MAX_SESSIONS_PER_USER}) "
                        f"reached for user '{user_id}'."
                    )

            now = time.time()
            ticket_str = secrets.token_urlsafe(32)
            ticket = TerminalTicket(
                ticket=ticket_str,
                vm_id=vm_id,
                user_id=user_id,
                client_ip=client_ip,
                created_at=now,
                expires_at=now + settings.TERMINAL_TICKET_TTL_SECONDS,
                session_token_id=session_token_id,
            )
            self._tickets[ticket_str] = ticket
            return ticket

    async def consume_ticket(
        self,
        ticket_str: str,
        vm_id: int,
        user_id: Optional[str] = None,
    ) -> Optional[TerminalTicket]:
        """
        Atomically consumes (validates and removes) a ticket.
        Verifies:
        - Ticket exists and has not been used yet.
        - Ticket is bound to the requested vm_id.
        - If user_id provided: ticket is bound to that user_id.
        - Ticket has not expired (TTL check).
        """
        async with self._lock:
            ticket = self._tickets.pop(ticket_str, None)
            if not ticket:
                return None
            if ticket.vm_id != vm_id:
                return None
            if user_id and ticket.user_id != user_id:
                return None
            if time.time() > ticket.expires_at:
                return None
            return ticket

    async def register_session(
        self,
        session_id: str,
        vm_id: int,
        user_id: str,
        client_ip: Optional[str],
        ssh_session: BaseSSHSession,
    ) -> ActiveTerminalSession:
        """Registers an active terminal session, re-verifying concurrency limits."""
        async with self._lock:
            self._cleanup_dead_sessions_unlocked()
            if settings.TERMINAL_MAX_SESSIONS_PER_VM > 0:
                active_vm = sum(1 for s in self._sessions.values() if s.vm_id == vm_id)
                if active_vm >= settings.TERMINAL_MAX_SESSIONS_PER_VM:
                    raise ConflictError(
                        f"Maximum concurrent terminal sessions ({settings.TERMINAL_MAX_SESSIONS_PER_VM}) "
                        f"reached for VM ID {vm_id}."
                    )

            if settings.TERMINAL_MAX_SESSIONS_PER_USER > 0:
                active_user = sum(1 for s in self._sessions.values() if s.user_id == user_id)
                if active_user >= settings.TERMINAL_MAX_SESSIONS_PER_USER:
                    raise ConflictError(
                        f"Maximum concurrent terminal sessions ({settings.TERMINAL_MAX_SESSIONS_PER_USER}) "
                        f"reached for user '{user_id}'."
                    )

            now = time.time()
            session = ActiveTerminalSession(
                session_id=session_id,
                vm_id=vm_id,
                user_id=user_id,
                client_ip=client_ip,
                created_at=now,
                last_activity=now,
                ssh_session=ssh_session,
            )
            self._sessions[session_id] = session
            return session

    async def unregister_session(self, session_id: str, requesting_user_id: Optional[str] = None, is_admin: bool = False) -> Optional[ActiveTerminalSession]:
        """
        Unregisters an active session and closes its SSH connection.
        If requesting_user_id is provided, verifies user authorization to terminate the session.
        """
        async with self._lock:
            session = self._sessions.get(session_id)
            if not session:
                return None
            if requesting_user_id and not is_admin and session.user_id != requesting_user_id:
                raise AuthorizationError(
                    f"User '{requesting_user_id}' is not authorized to terminate session '{session_id}' "
                    f"owned by '{session.user_id}'."
                )
            session = self._sessions.pop(session_id, None)

        if session:
            try:
                await session.ssh_session.close()
            except Exception:
                pass
        return session

    async def touch_session(self, session_id: str) -> None:
        """Updates last_activity timestamp for idle timeout tracking."""
        async with self._lock:
            session = self._sessions.get(session_id)
            if session:
                session.last_activity = time.time()

    async def get_active_session_count(self, vm_id: Optional[int] = None, user_id: Optional[str] = None) -> int:
        async with self._lock:
            if vm_id is not None and user_id is not None:
                return sum(1 for s in self._sessions.values() if s.vm_id == vm_id and s.user_id == user_id)
            if vm_id is not None:
                return sum(1 for s in self._sessions.values() if s.vm_id == vm_id)
            if user_id is not None:
                return sum(1 for s in self._sessions.values() if s.user_id == user_id)
            return len(self._sessions)

    def _cleanup_expired_tickets_unlocked(self) -> None:
        now = time.time()
        expired = [t_str for t_str, t in self._tickets.items() if t.expires_at < now]
        for t_str in expired:
            self._tickets.pop(t_str, None)

    async def close_all(self) -> None:
        """Gracefully closes all active terminal sessions on backend shutdown."""
        async with self._lock:
            sessions = list(self._sessions.values())
            self._sessions.clear()
            self._tickets.clear()

        for s in sessions:
            try:
                await s.ssh_session.close()
            except Exception:
                pass


# Global singleton registry instance
terminal_registry = TerminalRegistry()
