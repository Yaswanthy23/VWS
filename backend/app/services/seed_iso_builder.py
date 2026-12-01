"""
NoCloud CIDATA Seed ISO Builder (P5 Stage 2).

Uses pure-Python `pycdlib` to generate per-VM ISO9660 seed media
labeled `CIDATA` with `/user-data` and `/meta-data` inside the VM's
validated storage directory.
"""

from dataclasses import dataclass
from io import BytesIO
import os
from pathlib import Path
import subprocess
import sys
import uuid
from typing import List, Optional
import pycdlib

from app.core.config import settings
from app.core.exceptions import PathNotAllowedError, SecurityValidationError, ValidationError
from app.core.logging import logger
from app.core.security import is_path_within_allowed
from app.services.autoinstall_config import AutoinstallBundle


@dataclass(frozen=True)
class SeedISOResult:
    """Metadata for a generated NoCloud seed ISO."""

    iso_path: Path
    instance_id: str
    hostname: str
    size_bytes: int


def _restrict_windows_file_permissions(target_path: Path) -> bool:
    """
    Applies restrictive Windows ACLs to sensitive seed media using icacls
    (disables inheritance and grants full access only to the current user).
    Returns True if applied, False if skipped/unsupported.
    """
    if not sys.platform.startswith("win"):
        try:
            os.chmod(target_path, 0o600)
            return True
        except OSError:
            return False

    username = os.environ.get("USERNAME") or ""
    if not username or any(c in username for c in ('"', "&", "|", ";", "\r", "\n", "\x00")):
        return False

    try:
        result = subprocess.run(
            [
                "icacls",
                str(target_path),
                "/inheritance:r",
                "/grant:r",
                f"{username}:F",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            check=False,
            timeout=10,
        )
        if result.returncode != 0:
            logger.warning(
                "icacls returned code %d while restricting permissions on %s",
                result.returncode,
                target_path.name,
            )
            return False
        return True
    except Exception as exc:
        logger.warning("Unable to apply Windows ACLs on %s: %s", target_path.name, exc)
        return False


class SeedISOBuilder:
    """Creates and safely cleans up per-VM NoCloud CIDATA seed ISOs."""

    def __init__(self, allowed_directories: Optional[List[Path]] = None):
        self.allowed_directories = allowed_directories

    def _get_allowed_dirs(self) -> List[Path]:
        if self.allowed_directories is not None:
            return self.allowed_directories
        return settings.ALLOWED_VM_DIRECTORIES

    def _validate_target_directory(self, vm_dir: Path) -> Path:
        if not isinstance(vm_dir, Path):
            vm_dir = Path(vm_dir)

        raw = str(vm_dir)
        if not raw or "\x00" in raw or "\r" in raw or "\n" in raw:
            raise SecurityValidationError("VM directory path contains forbidden characters.")
        if ".." in vm_dir.parts:
            raise SecurityValidationError("Path traversal ('..') is forbidden in VM directory path.")

        resolved = vm_dir.resolve()
        allowed = self._get_allowed_dirs()
        if not is_path_within_allowed(resolved, allowed):
            raise PathNotAllowedError(
                f"Target VM directory '{resolved}' is outside approved VM storage directories."
            )
        if not resolved.exists() or not resolved.is_dir():
            raise ValidationError(f"Target VM directory does not exist: {resolved}")
        return resolved

    def _validate_seed_filename(self, filename: str) -> str:
        clean = (filename or "").strip()
        if not clean or "/" in clean or "\\" in clean or ".." in clean or "\x00" in clean:
            raise SecurityValidationError("Invalid seed ISO filename.")
        if not clean.lower().endswith(".iso"):
            raise ValidationError("Seed ISO filename must end with '.iso'.")
        return clean

    def build_seed_iso(
        self,
        vm_dir: Path,
        bundle: AutoinstallBundle,
        filename: Optional[str] = None,
    ) -> SeedISOResult:
        """
        Generates a NoCloud CIDATA ISO9660 image at `<vm_dir>/<filename>`
        containing `/user-data` and `/meta-data`.
        Cleans up any partial/temporary files on failure.
        """
        validated_dir = self._validate_target_directory(vm_dir)
        iso_name = self._validate_seed_filename(filename or settings.AUTOINSTALL_SEED_ISO_FILENAME)
        target_iso = (validated_dir / iso_name).resolve()

        if not target_iso.is_relative_to(validated_dir):
            raise SecurityValidationError("Resolved seed ISO path escapes VM directory.")

        temp_iso = (validated_dir / f".{iso_name}.{uuid.uuid4().hex[:8]}.tmp").resolve()
        user_bytes = bundle.user_data.encode("utf-8")
        meta_bytes = bundle.meta_data.encode("utf-8")

        iso = pycdlib.PyCdlib()
        try:
            iso.new(
                interchange_level=3,
                vol_ident="CIDATA",
                rock_ridge="1.09",
                joliet=3,
            )
            iso.add_fp(
                BytesIO(user_bytes),
                len(user_bytes),
                iso_path="/USER_DAT.;1",
                rr_name="user-data",
                joliet_path="/user-data",
            )
            iso.add_fp(
                BytesIO(meta_bytes),
                len(meta_bytes),
                iso_path="/META_DAT.;1",
                rr_name="meta-data",
                joliet_path="/meta-data",
            )
            iso.write(str(temp_iso))
            iso.close()

            _restrict_windows_file_permissions(temp_iso)
            os.replace(temp_iso, target_iso)
            _restrict_windows_file_permissions(target_iso)

            size_bytes = target_iso.stat().st_size
            logger.info(
                "Created NoCloud CIDATA seed ISO for VM ID %d at %s (%d bytes)",
                bundle.vm_id,
                target_iso,
                size_bytes,
            )
            return SeedISOResult(
                iso_path=target_iso,
                instance_id=bundle.instance_id,
                hostname=bundle.hostname,
                size_bytes=size_bytes,
            )
        except Exception:
            try:
                iso.close()
            except Exception:
                pass
            if temp_iso.exists():
                try:
                    temp_iso.unlink()
                except OSError:
                    pass
            raise

    def cleanup_seed_iso(self, iso_path: Path) -> bool:
        """
        Securely deletes a generated seed ISO inside an approved VM directory.
        Returns True if removed, False if already absent.
        """
        raw = str(iso_path)
        if not raw or "\x00" in raw or ".." in Path(raw).parts:
            raise SecurityValidationError("Invalid seed ISO cleanup path.")

        resolved = Path(raw).resolve()
        if not is_path_within_allowed(resolved, self._get_allowed_dirs()):
            raise PathNotAllowedError(
                f"Seed ISO path '{resolved}' is outside approved VM storage directories."
            )
        if not resolved.exists():
            return False
        if not resolved.is_file():
            raise ValidationError(f"Target seed ISO path is not a file: {resolved}")

        try:
            file_size = resolved.stat().st_size
            if file_size > 0 and file_size <= 16 * 1024 * 1024:
                with open(resolved, "r+b") as fh:
                    fh.write(b"\x00" * file_size)
                    fh.flush()
                    os.fsync(fh.fileno())
        except OSError as exc:
            logger.warning("Best-effort overwrite before unlink failed for %s: %s", resolved.name, exc)

        resolved.unlink()
        logger.info("Removed seed ISO %s", resolved)
        return True
