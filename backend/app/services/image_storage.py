"""
P6.2 — Machine Image Storage Management.

Provides path validation, versioned directory layout, and read-only
immutability protection for published machine image VMDKs without
touching existing VM disks or ISO files.
"""

import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.core.config import settings
from app.core.exceptions import PathNotAllowedError, SecurityValidationError, ValidationError
from app.core.logging import logger
from app.core.security import is_path_within_allowed

_SAFE_SLUG_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")


def sanitize_image_segment(value: str, label: str = "segment") -> str:
    """Validates and normalizes an image name or version segment for safe path construction."""
    cleaned = (value or "").strip()
    if not cleaned or len(cleaned) > 64:
        raise ValidationError(f"Image {label} must be between 1 and 64 characters.")
    if ".." in cleaned or "/" in cleaned or "\\" in cleaned or "\x00" in cleaned:
        raise SecurityValidationError(f"Image {label} contains forbidden path characters.")
    if not _SAFE_SLUG_RE.match(cleaned):
        raise ValidationError(
            f"Invalid image {label} '{cleaned}'. Use alphanumeric characters, dots, hyphens, or underscores."
        )
    return cleaned


class ImageStorageManager:
    """Manages approved machine image storage paths and read-only protection."""

    def __init__(
        self,
        storage_dir: Optional[Path] = None,
        allowed_directories: Optional[List[Path]] = None,
    ):
        self._storage_dir = storage_dir
        self._allowed_directories = allowed_directories

    def get_allowed_directories(self) -> List[Path]:
        if self._allowed_directories is not None:
            return self._allowed_directories
        return settings.ALLOWED_IMAGE_DIRECTORIES

    def get_storage_root(self) -> Path:
        raw_root = self._storage_dir if self._storage_dir is not None else settings.IMAGE_STORAGE_DIR
        raw_str = str(raw_root)
        if not raw_str or "\x00" in raw_str or "\r" in raw_str or "\n" in raw_str or ".." in Path(raw_str).parts:
            raise SecurityValidationError("Image storage root contains forbidden characters.")
        resolved = Path(raw_str).resolve()
        if not is_path_within_allowed(resolved, self.get_allowed_directories()):
            raise PathNotAllowedError(
                f"Image storage root '{resolved}' is outside approved image directories."
            )
        return resolved

    def validate_image_path(self, disk_path: str | Path) -> Path:
        """
        Validates that an image VMDK path has no traversal/control characters,
        ends with '.vmdk', and resides strictly inside ALLOWED_IMAGE_DIRECTORIES.
        """
        if not disk_path:
            raise SecurityValidationError("Image disk path cannot be empty.")
        raw = str(disk_path).strip()
        if "\x00" in raw or "\r" in raw or "\n" in raw or ".." in Path(raw).parts:
            raise SecurityValidationError("Image disk path contains forbidden characters or traversal.")

        try:
            resolved = Path(raw).resolve()
        except Exception as exc:
            raise SecurityValidationError(f"Invalid image disk path format: {exc}") from exc

        if resolved.suffix.lower() != ".vmdk":
            raise SecurityValidationError(
                f"Invalid image disk extension '{resolved.suffix}'. Only '.vmdk' files are permitted."
            )

        if not is_path_within_allowed(resolved, self.get_allowed_directories()):
            raise PathNotAllowedError(
                f"Image path '{resolved}' is outside approved image storage directories."
            )
        return resolved

    def build_versioned_disk_path(self, name: str, image_version: str) -> Path:
        """
        Builds a deterministic, traversal-safe versioned VMDK path:
        <IMAGE_STORAGE_DIR>/<name>/v<version>/<name>-v<version>.vmdk
        """
        safe_name = sanitize_image_segment(name, label="name")
        safe_version = sanitize_image_segment(image_version, label="version")
        version_dir = f"v{safe_version}" if not safe_version.startswith("v") else safe_version

        root = self.get_storage_root()
        target_dir = (root / safe_name / version_dir).resolve()
        if not target_dir.is_relative_to(root):
            raise SecurityValidationError("Resolved image directory escapes approved image storage root.")

        vmdk_path = (target_dir / f"{safe_name}-{version_dir}.vmdk").resolve()
        return self.validate_image_path(vmdk_path)

    def ensure_version_directory(self, vmdk_path: Path) -> Path:
        validated = self.validate_image_path(vmdk_path)
        validated.parent.mkdir(parents=True, exist_ok=True)
        return validated

    def write_manifest(self, vmdk_path: Path, metadata: Dict[str, Any]) -> Path:
        validated = self.validate_image_path(vmdk_path)
        validated.parent.mkdir(parents=True, exist_ok=True)
        manifest_path = (validated.parent / "manifest.json").resolve()
        if not manifest_path.is_relative_to(validated.parent):
            raise SecurityValidationError("Manifest path escapes image version directory.")
        manifest_path.write_text(json.dumps(metadata, indent=2, default=str), encoding="utf-8")
        return manifest_path

    def protect_published_image(self, vmdk_path: Path) -> bool:
        """
        Marks a published image VMDK read-only to protect it from accidental modification.
        """
        validated = self.validate_image_path(vmdk_path)
        if not validated.exists():
            return False
        try:
            if sys.platform.startswith("win"):
                os.chmod(validated, stat.S_IREAD)
                username = os.environ.get("USERNAME") or ""
                if username and not any(c in username for c in ('"', "&", "|", ";", "\r", "\n", "\x00")):
                    subprocess.run(
                        ["icacls", str(validated), "/inheritance:r", "/grant:r", f"{username}:R"],
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        shell=False,
                        check=False,
                        timeout=10,
                    )
            else:
                os.chmod(validated, 0o444)
            return True
        except OSError as exc:
            logger.warning("Failed to set read-only protection on %s: %s", validated, exc)
            return False

    def unprotect_for_delete(self, vmdk_path: Path) -> bool:
        """Restores write/delete permissions solely for controlled deletion."""
        validated = self.validate_image_path(vmdk_path)
        if not validated.exists():
            return False
        try:
            if sys.platform.startswith("win"):
                username = os.environ.get("USERNAME") or ""
                if username and not any(c in username for c in ('"', "&", "|", ";", "\r", "\n", "\x00")):
                    subprocess.run(
                        ["icacls", str(validated), "/grant:r", f"{username}:F"],
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        shell=False,
                        check=False,
                        timeout=10,
                    )
                os.chmod(validated, stat.S_IWRITE | stat.S_IREAD)
            else:
                os.chmod(validated, 0o600)
            return True
        except OSError as exc:
            logger.warning("Failed to unprotect %s for deletion: %s", validated, exc)
            return False
