"""
Password hashing and verification utilities using Argon2id.

Complies with modern cryptographic recommendations:
- Argon2id algorithm (hybrid data-dependent / data-independent memory access)
- Memory cost: 64 MiB (65536 KiB)
- Time cost: 3 iterations
- Parallelism: 4 lanes/threads
- Salt: 16 bytes (cryptographically generated per hash)
- Hash output: 32 bytes

Never logs plaintext passwords, hashes, or sensitive input.
"""

from typing import Optional
import argon2
from argon2.exceptions import VerifyMismatchError, VerificationError, InvalidHashError
from app.core.exceptions import ValidationError

# Initialize Argon2id hasher with secure parameters
_hasher = argon2.PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=4,
    hash_len=32,
    salt_len=16,
    type=argon2.Type.ID,
)


def hash_password(password: str) -> str:
    """
    Hash a plaintext password using Argon2id.

    Args:
        password: The plaintext password string to hash.

    Returns:
        The encoded Argon2id hash string.

    Raises:
        ValidationError: If the password is empty, whitespace only, or not a string.
    """
    if not isinstance(password, str) or not password.strip():
        raise ValidationError("Password cannot be empty or contain only whitespace.")

    return _hasher.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    """
    Verify a plaintext password against an Argon2id hash.

    Args:
        password: The plaintext password to verify.
        password_hash: The stored Argon2id hash string.

    Returns:
        True if the password matches the hash, False otherwise.
    """
    if not password or not password_hash:
        return False

    try:
        return _hasher.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False
    except Exception:
        # Fallback for unexpected format issues
        return False


def needs_rehash(password_hash: str) -> bool:
    """
    Check whether a given hash needs to be rehashed to match the current
    hasher parameters.

    Args:
        password_hash: The stored hash to inspect.

    Returns:
        True if the hash should be regenerated, False otherwise.
    """
    if not password_hash:
        return False
    try:
        return _hasher.check_needs_rehash(password_hash)
    except Exception:
        return True
