from abc import ABC, abstractmethod
from typing import Optional
from app.models.domain import SSHAuthType, SSHTestConnectionResponse


class BaseSSHSession(ABC):
    """Abstract interface representing an active interactive SSH terminal session."""

    @abstractmethod
    async def read(self, n: int = 4096) -> bytes:
        """Reads up to n bytes from the remote terminal stdout/stderr."""
        pass

    @abstractmethod
    def write(self, data: bytes) -> None:
        """Writes binary data to the remote terminal stdin."""
        pass

    @abstractmethod
    def resize(self, cols: int, rows: int) -> None:
        """Resizes the remote PTY window."""
        pass

    @abstractmethod
    async def close(self) -> None:
        """Terminates the remote shell and closes the SSH connection."""
        pass

    @property
    @abstractmethod
    def is_closed(self) -> bool:
        """Returns True if the session has closed or terminated."""
        pass


class BaseSSHProvider(ABC):
    """Abstract interface for SSH connection and terminal management."""

    @abstractmethod
    async def test_connection(
        self,
        host: str,
        port: int,
        username: str,
        auth_type: SSHAuthType,
        secret: str,
        passphrase: Optional[str] = None,
        timeout: int = 10,
    ) -> SSHTestConnectionResponse:
        """
        Validates SSH credentials and host availability.
        Performs handshake and authentication without opening a shell.
        """
        pass

    @abstractmethod
    async def open_session(
        self,
        host: str,
        port: int,
        username: str,
        auth_type: SSHAuthType,
        secret: str,
        passphrase: Optional[str] = None,
        cols: int = 80,
        rows: int = 24,
        timeout: int = 10,
    ) -> BaseSSHSession:
        """
        Opens an interactive SSH session with an allocated PTY.
        """
        pass
