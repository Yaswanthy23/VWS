import base64
from abc import ABC, abstractmethod
from typing import Dict, Optional, Tuple
from cryptography.fernet import Fernet, InvalidToken

from app.core.config import settings


class CryptoError(Exception):
    """Base exception for cryptographic operations."""
    pass


class InvalidKeyError(CryptoError):
    """Raised when an encryption key is missing, malformed, or invalid."""
    pass


class EncryptionError(CryptoError):
    """Raised when data encryption fails."""
    pass


class DecryptionError(CryptoError):
    """Raised when data decryption fails (corrupted ciphertext, tampering, or wrong key)."""
    pass


class BaseEncryptionProvider(ABC):
    """Abstract base class for encryption providers."""

    @abstractmethod
    def encrypt(self, plaintext: str) -> Tuple[str, str]:
        """
        Encrypts plaintext string.
        Returns:
            Tuple of (ciphertext_str, key_version)
        """
        pass

    @abstractmethod
    def decrypt(self, ciphertext: str, key_version: str) -> str:
        """
        Decrypts ciphertext string given its key version.
        Returns:
            Decrypted plaintext string
        """
        pass


class FernetEncryptionProvider(BaseEncryptionProvider):
    """
    Symmetric encryption provider using Fernet (AES-128-CBC with HMAC-SHA256).
    Supports key versioning to enable seamless key rotation.
    """

    DEFAULT_VERSION = "v1"

    def __init__(self, key: str, version: str = DEFAULT_VERSION, rotation_keys: Optional[Dict[str, str]] = None):
        """
        Initialize provider with a primary base64-encoded 32-byte Fernet key.
        rotation_keys is an optional mapping of {version: key_str} for decrypting older versions.
        """
        self.version = version
        self.keys: Dict[str, Fernet] = {}

        if not key or not isinstance(key, str):
            raise InvalidKeyError("ENCRYPTION_KEY is required and cannot be empty.")

        self.keys[version] = self._init_fernet(key, version)

        if rotation_keys:
            for ver, k in rotation_keys.items():
                if ver != version:
                    self.keys[ver] = self._init_fernet(k, ver)

    @staticmethod
    def _init_fernet(key_str: str, version: str) -> Fernet:
        try:
            key_bytes = key_str.encode("utf-8") if isinstance(key_str, str) else key_str
            # Validate base64 decode and length (must be 32 raw bytes)
            raw = base64.urlsafe_b64decode(key_bytes)
            if len(raw) != 32:
                raise ValueError(f"Fernet key must be 32 url-safe base64-encoded bytes, got {len(raw)} bytes.")
            return Fernet(key_bytes)
        except Exception as e:
            raise InvalidKeyError(f"Invalid encryption key for version '{version}': {str(e)}") from e

    def encrypt(self, plaintext: str) -> Tuple[str, str]:
        if not isinstance(plaintext, str):
            raise EncryptionError("Plaintext must be a string.")
        try:
            primary_fernet = self.keys[self.version]
            token = primary_fernet.encrypt(plaintext.encode("utf-8")).decode("utf-8")
            return token, self.version
        except Exception as e:
            raise EncryptionError(f"Encryption failed: {str(e)}") from e

    def decrypt(self, ciphertext: str, key_version: str) -> str:
        if not ciphertext or not isinstance(ciphertext, str):
            raise DecryptionError("Ciphertext must be a non-empty string.")

        fernet = self.keys.get(key_version)
        if not fernet:
            raise DecryptionError(f"Unknown encryption key version: '{key_version}'. Available: {list(self.keys.keys())}")

        try:
            decrypted_bytes = fernet.decrypt(ciphertext.encode("utf-8"))
            return decrypted_bytes.decode("utf-8")
        except InvalidToken as e:
            raise DecryptionError("Decryption failed: corrupted ciphertext or invalid key/tampered data.") from e
        except Exception as e:
            raise DecryptionError(f"Decryption error: {str(e)}") from e

    def rotate(self, ciphertext: str, old_version: str, new_provider: "FernetEncryptionProvider") -> Tuple[str, str]:
        """Decrypts with self and re-encrypts with new provider."""
        plaintext = self.decrypt(ciphertext, old_version)
        return new_provider.encrypt(plaintext)


_provider_instance: Optional[FernetEncryptionProvider] = None


def get_encryption_provider() -> FernetEncryptionProvider:
    """Returns the singleton FernetEncryptionProvider initialized from settings.ENCRYPTION_KEY."""
    global _provider_instance
    if _provider_instance is None:
        key = settings.ENCRYPTION_KEY
        if not key:
            raise InvalidKeyError("ENCRYPTION_KEY is not configured in environment or .env file.")
        _provider_instance = FernetEncryptionProvider(key=key, version="v1")
    return _provider_instance


def set_encryption_provider(provider: Optional[FernetEncryptionProvider]) -> None:
    """Used for testing or runtime rotation."""
    global _provider_instance
    _provider_instance = provider
