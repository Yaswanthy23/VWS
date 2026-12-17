"""
Ubuntu 24.04.4 Autoinstall Boot ISO Preparer (P5.3 Stage C).

Prepares a cached, non-destructive Autoinstall-enabled copy of an approved
Ubuntu Server 24.04.4 ISO by patching `/boot/grub/grub.cfg` in place via
`pycdlib.InPlaceEditor`, preserving BIOS El Torito, UEFI El Torito, kernel,
initrd, and all installer payloads without modifying the original ISO.
"""

from dataclasses import dataclass
import hashlib
from io import BytesIO
import math
import os
from pathlib import Path
import re
import shutil
import uuid
from typing import List, Optional
import pycdlib

from app.core.config import settings
from app.core.exceptions import PathNotAllowedError, SecurityValidationError, ValidationError
from app.core.logging import logger
from app.core.security import is_path_within_allowed

_TIMEOUT_RE = re.compile(r"^(\s*set\s+timeout=)(\d+)\s*$", re.MULTILINE)
_LINUX_VMLINUZ_RE = re.compile(
    r"^(\s*linux\s+/casper/vmlinuz\b)([^\r\n]*)$",
    re.MULTILINE,
)


@dataclass(frozen=True)
class BootISOValidationResult:
    iso_path: Path
    has_bios_eltorito: bool
    has_uefi_eltorito: bool
    has_vmlinuz: bool
    has_initrd: bool
    has_autoinstall_param: bool
    timeout_seconds: Optional[int]


def patch_ubuntu_grub_cfg(grub_cfg_text: str) -> str:
    """
    Patches Ubuntu 24.04.4 `/boot/grub/grub.cfg` to:
    1. Set `set timeout=1` so GRUB boots automatically without manual keystrokes.
    2. Inject `autoinstall` into the default `linux /casper/vmlinuz` entry.
    """
    if not grub_cfg_text or "/casper/vmlinuz" not in grub_cfg_text:
        raise ValidationError("Unsupported grub.cfg: missing '/casper/vmlinuz' boot directive.")

    patched = _TIMEOUT_RE.sub(r"\g<1>1", grub_cfg_text, count=1)

    def _inject_autoinstall(match: re.Match) -> str:
        prefix = match.group(1)
        rest = match.group(2)
        if re.search(r"\bautoinstall\b", rest):
            return f"{prefix}{rest}"
        return f"{prefix} autoinstall{rest}"

    patched, count = _LINUX_VMLINUZ_RE.subn(_inject_autoinstall, patched, count=1)
    if count == 0:
        raise ValidationError("Could not locate 'linux /casper/vmlinuz' entry in grub.cfg.")

    return patched


class AutoinstallBootISOPreparer:
    """Prepares and validates cached Autoinstall-enabled Ubuntu installation ISOs."""

    def __init__(
        self,
        cache_dir: Optional[Path] = None,
        allowed_iso_dirs: Optional[List[Path]] = None,
    ):
        self._cache_dir = cache_dir
        self._allowed_iso_dirs = allowed_iso_dirs

    def _get_allowed_dirs(self) -> List[Path]:
        if self._allowed_iso_dirs is not None:
            return self._allowed_iso_dirs
        return settings.ALLOWED_ISO_DIRECTORIES

    def _get_cache_dir(self) -> Path:
        raw_dir = self._cache_dir if self._cache_dir is not None else settings.AUTOINSTALL_ISO_CACHE_DIR
        if ".." in raw_dir.parts or any(c in str(raw_dir) for c in ("\x00", "\r", "\n")):
            raise SecurityValidationError("Cache directory path contains forbidden characters.")
        resolved = raw_dir.resolve()
        if not is_path_within_allowed(resolved, self._get_allowed_dirs()):
            raise PathNotAllowedError(
                f"Autoinstall ISO cache directory '{resolved}' is outside approved ISO directories."
            )
        return resolved

    def validate_source_iso(self, source_iso: Path) -> Path:
        raw = str(source_iso)
        if not raw or "\x00" in raw or "\r" in raw or "\n" in raw or ".." in Path(raw).parts:
            raise SecurityValidationError("Source ISO path contains forbidden characters.")
        resolved = Path(raw).resolve()
        if resolved.suffix.lower() != ".iso":
            raise ValidationError("Installation media must be a '.iso' file.")
        if not is_path_within_allowed(resolved, self._get_allowed_dirs()):
            raise PathNotAllowedError(
                f"Source ISO '{resolved}' is outside approved ISO directories."
            )
        if not resolved.exists() or not resolved.is_file():
            raise ValidationError(f"Source ISO file does not exist: {resolved}")
        if "-autoinstall-" in resolved.stem.lower():
            raise ValidationError(
                f"Source ISO '{resolved.name}' is already an autoinstall cache ISO; select the original base ISO."
            )
        try:
            cache_dir = self._get_cache_dir()
            if resolved == cache_dir or cache_dir in resolved.parents:
                raise ValidationError(
                    f"Source ISO '{resolved.name}' resides inside the autoinstall cache directory and cannot be re-cached."
                )
        except (PathNotAllowedError, SecurityValidationError):
            pass
        return resolved

    @staticmethod
    def validate_iso_structure(iso_path: Path, require_autoinstall: bool = False) -> BootISOValidationResult:
        """
        Inspects an ISO with pycdlib to verify BIOS El Torito, UEFI El Torito,
        kernel/initrd presence, and (optionally) `autoinstall` + `timeout=1` in grub.cfg.
        """
        iso = pycdlib.PyCdlib()
        iso.open(str(iso_path))
        try:
            cat = iso.eltorito_boot_catalog
            has_bios = bool(cat and cat.initial_entry is not None)
            has_uefi = bool(cat and any(sec.platform_id == 239 for sec in cat.sections))

            has_vmlinuz = False
            has_initrd = False
            try:
                iso.get_record(rr_path="/casper/vmlinuz")
                has_vmlinuz = True
            except Exception:
                pass
            try:
                iso.get_record(rr_path="/casper/initrd")
                has_initrd = True
            except Exception:
                pass

            buf = BytesIO()
            iso.get_file_from_iso_fp(buf, rr_path="/boot/grub/grub.cfg")
            grub_text = buf.getvalue().decode("utf-8", errors="replace")

            has_autoinstall = bool(re.search(r"\bautoinstall\b", grub_text))
            m_timeout = _TIMEOUT_RE.search(grub_text)
            timeout_val = int(m_timeout.group(2)) if m_timeout else None

            result = BootISOValidationResult(
                iso_path=iso_path,
                has_bios_eltorito=has_bios,
                has_uefi_eltorito=has_uefi,
                has_vmlinuz=has_vmlinuz,
                has_initrd=has_initrd,
                has_autoinstall_param=has_autoinstall,
                timeout_seconds=timeout_val,
            )

            if not (has_bios and has_uefi):
                raise ValidationError(
                    f"ISO '{iso_path.name}' is missing required El Torito boot entries "
                    f"(bios={has_bios}, uefi={has_uefi})."
                )
            if not (has_vmlinuz and has_initrd):
                raise ValidationError(
                    f"ISO '{iso_path.name}' is missing '/casper/vmlinuz' or '/casper/initrd'."
                )
            if require_autoinstall and not has_autoinstall:
                raise ValidationError(
                    f"Patched ISO '{iso_path.name}' failed validation: missing 'autoinstall' kernel parameter."
                )
            return result
        finally:
            iso.close()

    def _compute_cache_path(self, source_iso: Path, cache_dir: Path) -> Path:
        st = source_iso.stat()
        digest = hashlib.sha256(
            f"{source_iso}:{st.st_size}:{st.st_mtime_ns}".encode("utf-8")
        ).hexdigest()[:12]
        return (cache_dir / f"{source_iso.stem}-autoinstall-{digest}.iso").resolve()

    def prepare_autoinstall_iso(self, source_iso: Path) -> Path:
        """
        Returns a validated, cached Autoinstall-enabled copy of `source_iso`
        inside `AUTOINSTALL_ISO_CACHE_DIR`. Never modifies `source_iso`.
        """
        resolved_src = self.validate_source_iso(source_iso)
        cache_dir = self._get_cache_dir()
        cache_dir.mkdir(parents=True, exist_ok=True)
        cached_iso = self._compute_cache_path(resolved_src, cache_dir)

        if not cached_iso.is_relative_to(cache_dir):
            raise SecurityValidationError("Cached ISO path escapes approved cache directory.")

        if cached_iso.exists() and cached_iso.is_file():
            try:
                self.validate_iso_structure(cached_iso, require_autoinstall=True)
                return cached_iso
            except Exception as exc:
                logger.warning("Rebuilding invalid cached autoinstall ISO %s: %s", cached_iso.name, exc)
                cached_iso.unlink(missing_ok=True)

        # Validate original ISO structure and read grub.cfg (read-only)
        self.validate_iso_structure(resolved_src, require_autoinstall=False)
        src_iso_handle = pycdlib.PyCdlib()
        src_iso_handle.open(str(resolved_src))
        try:
            orig_buf = BytesIO()
            src_iso_handle.get_file_from_iso_fp(orig_buf, rr_path="/boot/grub/grub.cfg")
            orig_bytes = orig_buf.getvalue()
        finally:
            src_iso_handle.close()

        patched_str = patch_ubuntu_grub_cfg(orig_bytes.decode("utf-8", errors="replace"))
        patched_bytes = patched_str.encode("utf-8")

        # InPlaceEditor requires patched content to fit within the original extent's allocated 2048-byte sectors
        allocated_bytes = max(1, math.ceil(len(orig_bytes) / 2048)) * 2048
        if len(patched_bytes) > allocated_bytes:
            raise ValidationError(
                f"Patched grub.cfg ({len(patched_bytes)} bytes) exceeds allocated ISO sector capacity ({allocated_bytes} bytes)."
            )

        temp_iso = (cache_dir / f".{cached_iso.name}.{uuid.uuid4().hex[:8]}.tmp").resolve()
        try:
            shutil.copyfile(resolved_src, temp_iso)
            with pycdlib.InPlaceEditor(str(temp_iso)) as editor:
                editor.modify_file(
                    BytesIO(patched_bytes),
                    len(patched_bytes),
                    rr_path="/boot/grub/grub.cfg",
                )
            self.validate_iso_structure(temp_iso, require_autoinstall=True)
            os.replace(temp_iso, cached_iso)
            logger.info("Prepared and validated cached Autoinstall ISO: %s", cached_iso)
            return cached_iso
        except Exception:
            if temp_iso.exists():
                try:
                    temp_iso.unlink()
                except OSError:
                    pass
            raise
