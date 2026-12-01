import os
from pathlib import Path
from typing import List, Union
from app.core.exceptions import SecurityValidationError, PathNotAllowedError


def validate_vm_path(vmx_path: Union[str, Path], allowed_directories: List[Path]) -> Path:
    """
    Validates that a given VMX file path is safe:
    1. Rejects null bytes and invalid characters.
    2. Canonicalizes the path to an absolute Path object.
    3. Verifies that the file has a .vmx extension.
    4. Verifies that the file exists and is a regular file.
    5. Strictly verifies that the canonical path resides inside at least one of the allowed directories.
    """
    if not vmx_path:
        raise SecurityValidationError("VM path cannot be empty.")

    raw_path_str = str(vmx_path).strip()
    if "\x00" in raw_path_str or "\r" in raw_path_str or "\n" in raw_path_str:
        raise SecurityValidationError("VM path contains forbidden characters.")

    try:
        candidate_path = Path(raw_path_str).resolve()
    except Exception as e:
        raise SecurityValidationError(f"Invalid path format: {e}")

    # Check extension
    if candidate_path.suffix.lower() != ".vmx":
        raise SecurityValidationError(
            f"Invalid file extension '{candidate_path.suffix}'. Only '.vmx' files are permitted."
        )

    # Check file existence
    if not candidate_path.exists():
        raise SecurityValidationError(f"VM file does not exist: {candidate_path}")
    if not candidate_path.is_file():
        raise SecurityValidationError(f"Specified path is not a file: {candidate_path}")

    # Check that candidate_path is contained within at least one allowed directory
    if not allowed_directories:
        raise PathNotAllowedError("No allowed VM directories have been configured.")

    is_allowed = False
    for allowed_dir in allowed_directories:
        try:
            canonical_allowed = allowed_dir.resolve()
            # In Python 3.9+, is_relative_to is standard
            if candidate_path.is_relative_to(canonical_allowed):
                is_allowed = True
                break
        except (ValueError, RuntimeError):
            continue

    if not is_allowed:
        allowed_list_str = ", ".join(str(d) for d in allowed_directories)
        raise PathNotAllowedError(
            f"Path '{candidate_path}' is outside approved VM storage directories ({allowed_list_str})."
        )

    return candidate_path


def is_path_within_allowed(path: Union[str, Path], allowed_directories: List[Path]) -> bool:
    """Helper to check if a directory or file path is within allowed directories without raising."""
    try:
        resolved = Path(path).resolve()
        return any(resolved.is_relative_to(d.resolve()) for d in allowed_directories)
    except Exception:
        return False
