"""
P6.2 — Machine Image Lifecycle & Disk Operation Service.

Manages machine image metadata registration, validated lifecycle state
transitions, immutability enforcement for AVAILABLE images, VM dependency
deletion protection, and audited independent VMDK cloning.
"""

from pathlib import Path
from typing import Any, Dict, List, Optional, Set
import time
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.exceptions import (
    ConflictError,
    HypervisorExecutionError,
    NotFoundError,
    SecurityValidationError,
    ValidationError,
)
from app.core.logging import logger
from app.core.security import is_path_within_allowed
from app.drivers.base import BaseHypervisorDriver
from app.drivers.vmx_generator import SUPPORTED_GUEST_OS
from app.models.domain import (
    AuditStatus,
    ImageStatus,
    ImageValidationStatus,
    MachineImageCreateRequest,
    MachineImageResponse,
    MachineImageStateUpdateRequest,
)
from app.models.orm import MachineImageRecord
from app.repositories.audit_repo import AuditRepository
from app.repositories.image_repo import ImageRepository
from app.services.image_storage import ImageStorageManager

# Valid image lifecycle transitions
VALID_IMAGE_TRANSITIONS: Dict[ImageStatus, Set[ImageStatus]] = {
    ImageStatus.CREATING: {ImageStatus.VALIDATING, ImageStatus.FAILED, ImageStatus.DELETING},
    ImageStatus.VALIDATING: {ImageStatus.AVAILABLE, ImageStatus.FAILED, ImageStatus.DELETING},
    ImageStatus.AVAILABLE: {ImageStatus.DELETING},  # Immutable while AVAILABLE
    ImageStatus.FAILED: {ImageStatus.CREATING, ImageStatus.DELETING},
    ImageStatus.DELETING: set(),  # Terminal state
}


class ImageService:
    """Service layer for machine image foundation and independent VMDK cloning."""

    def __init__(
        self,
        db: Session,
        driver: Optional[BaseHypervisorDriver] = None,
        storage_manager: Optional[ImageStorageManager] = None,
    ):
        self.db = db
        self.driver = driver
        self.storage = storage_manager or ImageStorageManager()

    def _to_response(
        self,
        record: MachineImageRecord,
        *,
        include_disk_path: bool = False,
    ) -> MachineImageResponse:
        dep_count = ImageRepository.count_dependent_vms(self.db, record.id)
        return MachineImageResponse(
            id=record.id,
            name=record.name,
            description=record.description,
            os_type=record.os_type,
            os_version=record.os_version,
            image_version=record.image_version,
            disk_path=record.disk_path if include_disk_path else None,
            disk_format=record.disk_format,
            disk_controller=record.disk_controller,
            firmware_type=record.firmware_type,
            virtual_disk_size=record.virtual_disk_size,
            physical_disk_size=record.physical_disk_size,
            checksum_sha256=record.checksum_sha256,
            status=ImageStatus(record.status),
            validation_status=ImageValidationStatus(record.validation_status),
            dependent_vm_count=dep_count,
            created_at=record.created_at,
            updated_at=record.updated_at,
        )

    def list_images(self, *, include_disk_path: bool = False) -> List[MachineImageResponse]:
        records = ImageRepository.list_all(self.db)
        return [self._to_response(r, include_disk_path=include_disk_path) for r in records]

    def get_image(self, image_id: int, *, include_disk_path: bool = False) -> MachineImageResponse:
        record = ImageRepository.get_by_id(self.db, image_id)
        if not record:
            raise NotFoundError(f"Machine image with ID {image_id} not found.")
        return self._to_response(record, include_disk_path=include_disk_path)

    def register_image_metadata(
        self,
        req: MachineImageCreateRequest,
        *,
        user_id: Optional[str] = None,
        client_ip: Optional[str] = None,
    ) -> MachineImageResponse:
        start_time = time.perf_counter()
        clean_os = req.os_type.strip().lower()
        if clean_os not in SUPPORTED_GUEST_OS:
            raise ValidationError(f"Unsupported os_type '{req.os_type}'.")

        vmdk_path = self.storage.build_versioned_disk_path(req.name, req.image_version)

        if ImageRepository.get_by_name_and_version(self.db, req.name, req.image_version):
            raise ConflictError(
                f"Machine image '{req.name}' version '{req.image_version}' already exists."
            )
        if ImageRepository.get_by_disk_path(self.db, str(vmdk_path)):
            raise ConflictError(f"Image disk path '{vmdk_path}' is already registered.")

        audit_entry = AuditRepository.create_entry(
            db=self.db,
            action="image_register",
            status=AuditStatus.IN_PROGRESS,
            vm_name=f"{req.name}:{req.image_version}",
            vmx_path=str(vmdk_path),
            client_ip=client_ip,
            details=f"Registering machine image metadata by user={user_id or 'system'}",
        )

        try:
            self.storage.ensure_version_directory(vmdk_path)
            record = MachineImageRecord(
                name=req.name.strip(),
                description=req.description.strip() if req.description else None,
                os_type=clean_os,
                os_version=req.os_version.strip(),
                image_version=req.image_version.strip(),
                disk_path=str(vmdk_path),
                disk_format=req.disk_format.strip(),
                disk_controller=req.disk_controller.strip(),
                firmware_type=req.firmware_type.strip().lower(),
                virtual_disk_size=req.virtual_disk_size,
                physical_disk_size=req.physical_disk_size,
                checksum_sha256=req.checksum_sha256.strip() if req.checksum_sha256 else None,
                status=ImageStatus.CREATING.value,
                validation_status=ImageValidationStatus.PENDING.value,
            )
            created = ImageRepository.create(self.db, record)
            elapsed_ms = (time.perf_counter() - start_time) * 1000.0
            AuditRepository.update_entry(
                db=self.db,
                entry_id=audit_entry.id,
                status=AuditStatus.SUCCESS,
                execution_time_ms=elapsed_ms,
            )
            return self._to_response(created, include_disk_path=True)
        except IntegrityError as exc:
            self.db.rollback()
            elapsed_ms = (time.perf_counter() - start_time) * 1000.0
            AuditRepository.update_entry(
                db=self.db,
                entry_id=audit_entry.id,
                status=AuditStatus.FAILED,
                execution_time_ms=elapsed_ms,
                error_message=str(exc),
            )
            raise ConflictError("Machine image name/version or disk path already exists.") from exc
        except Exception as exc:
            self.db.rollback()
            elapsed_ms = (time.perf_counter() - start_time) * 1000.0
            AuditRepository.update_entry(
                db=self.db,
                entry_id=audit_entry.id,
                status=AuditStatus.FAILED,
                execution_time_ms=elapsed_ms,
                error_message=str(exc),
            )
            raise

    def transition_state(
        self,
        image_id: int,
        req: MachineImageStateUpdateRequest,
        *,
        user_id: Optional[str] = None,
        client_ip: Optional[str] = None,
    ) -> MachineImageResponse:
        start_time = time.perf_counter()
        record = ImageRepository.get_by_id(self.db, image_id)
        if not record:
            raise NotFoundError(f"Machine image with ID {image_id} not found.")

        current_status = ImageStatus(record.status)
        target_status = req.status

        # Published AVAILABLE images are immutable except transitioning to DELETING
        if current_status == ImageStatus.AVAILABLE and target_status != ImageStatus.DELETING:
            raise ConflictError(
                f"Machine image ID {image_id} is AVAILABLE and immutable; cannot transition to {target_status.value}."
            )

        allowed_targets = VALID_IMAGE_TRANSITIONS.get(current_status, set())
        if target_status not in allowed_targets:
            raise ValidationError(
                f"Invalid image state transition: {current_status.value} -> {target_status.value}."
            )

        if target_status == ImageStatus.AVAILABLE:
            effective_validation = req.validation_status or ImageValidationStatus(record.validation_status)
            if effective_validation != ImageValidationStatus.PASSED:
                raise ValidationError(
                    "Image cannot transition to AVAILABLE until validation_status is PASSED."
                )

        audit_entry = AuditRepository.create_entry(
            db=self.db,
            action="image_transition",
            status=AuditStatus.IN_PROGRESS,
            vm_name=f"{record.name}:{record.image_version}",
            vmx_path=record.disk_path,
            client_ip=client_ip,
            details=f"Transition {current_status.value} -> {target_status.value} by user={user_id or 'system'}",
        )

        try:
            record.status = target_status.value
            if req.validation_status is not None:
                record.validation_status = req.validation_status.value
            if req.physical_disk_size is not None:
                record.physical_disk_size = req.physical_disk_size
            if req.checksum_sha256 is not None:
                record.checksum_sha256 = req.checksum_sha256

            if target_status == ImageStatus.AVAILABLE:
                self.storage.protect_published_image(Path(record.disk_path))

            updated = ImageRepository.update(self.db, record)
            elapsed_ms = (time.perf_counter() - start_time) * 1000.0
            AuditRepository.update_entry(
                db=self.db,
                entry_id=audit_entry.id,
                status=AuditStatus.SUCCESS,
                execution_time_ms=elapsed_ms,
            )
            return self._to_response(updated, include_disk_path=True)
        except Exception as exc:
            self.db.rollback()
            elapsed_ms = (time.perf_counter() - start_time) * 1000.0
            AuditRepository.update_entry(
                db=self.db,
                entry_id=audit_entry.id,
                status=AuditStatus.FAILED,
                execution_time_ms=elapsed_ms,
                error_message=str(exc),
            )
            raise

    def delete_image(
        self,
        image_id: int,
        *,
        user_id: Optional[str] = None,
        client_ip: Optional[str] = None,
    ) -> None:
        start_time = time.perf_counter()
        record = ImageRepository.get_by_id(self.db, image_id)
        if not record:
            raise NotFoundError(f"Machine image with ID {image_id} not found.")

        dep_count = ImageRepository.count_dependent_vms(self.db, image_id)
        if dep_count > 0:
            raise ConflictError(
                f"Cannot delete machine image ID {image_id}: {dep_count} VM(s) reference this image."
            )

        audit_entry = AuditRepository.create_entry(
            db=self.db,
            action="image_delete",
            status=AuditStatus.IN_PROGRESS,
            vm_name=f"{record.name}:{record.image_version}",
            vmx_path=record.disk_path,
            client_ip=client_ip,
            details=f"Deleting machine image ID={image_id} by user={user_id or 'system'}",
        )

        try:
            record.status = ImageStatus.DELETING.value
            ImageRepository.update(self.db, record)

            disk_path = self.storage.validate_image_path(record.disk_path)
            ImageRepository.delete(self.db, record)

            if disk_path.exists():
                self.storage.unprotect_for_delete(disk_path)
                disk_path.unlink()

            elapsed_ms = (time.perf_counter() - start_time) * 1000.0
            AuditRepository.update_entry(
                db=self.db,
                entry_id=audit_entry.id,
                status=AuditStatus.SUCCESS,
                execution_time_ms=elapsed_ms,
            )
        except IntegrityError as exc:
            self.db.rollback()
            elapsed_ms = (time.perf_counter() - start_time) * 1000.0
            AuditRepository.update_entry(
                db=self.db,
                entry_id=audit_entry.id,
                status=AuditStatus.FAILED,
                execution_time_ms=elapsed_ms,
                error_message=str(exc),
            )
            raise ConflictError(
                f"Cannot delete machine image ID {image_id}: referenced by existing VM(s)."
            ) from exc
        except Exception as exc:
            self.db.rollback()
            elapsed_ms = (time.perf_counter() - start_time) * 1000.0
            AuditRepository.update_entry(
                db=self.db,
                entry_id=audit_entry.id,
                status=AuditStatus.FAILED,
                execution_time_ms=elapsed_ms,
                error_message=str(exc),
            )
            raise

    async def create_independent_disk_from_image(
        self,
        image_id: int,
        dest_vmdk_path: Path,
        *,
        user_id: Optional[str] = None,
        client_ip: Optional[str] = None,
        timeout: Optional[int] = None,
    ) -> Dict[str, Any]:
        """
        Creates an independent writable VMDK from a registered, AVAILABLE image
        using VMwareWorkstationDriver.clone_disk_independent and audits the operation.
        """
        if self.driver is None:
            raise RuntimeError("Hypervisor driver is required for disk clone operations.")

        start_time = time.perf_counter()
        record = ImageRepository.get_by_id(self.db, image_id)
        if not record:
            raise NotFoundError(f"Machine image with ID {image_id} not found.")
        if record.status != ImageStatus.AVAILABLE.value:
            raise ConflictError(
                f"Machine image ID {image_id} is in state '{record.status}' and cannot be cloned (must be AVAILABLE)."
            )

        src_path = self.storage.validate_image_path(record.disk_path)
        if not src_path.exists():
            raise NotFoundError(f"Registered image disk file is missing on disk: {src_path}")

        dst_obj = Path(dest_vmdk_path).resolve()
        if not is_path_within_allowed(dst_obj, settings.ALLOWED_VM_DIRECTORIES):
            raise SecurityValidationError(
                f"Destination disk path '{dst_obj}' is outside approved VM storage directories."
            )

        audit_entry = AuditRepository.create_entry(
            db=self.db,
            action="image_clone_disk",
            status=AuditStatus.IN_PROGRESS,
            vm_name=f"{record.name}:{record.image_version}",
            vmx_path=str(dst_obj),
            client_ip=client_ip,
            details=f"Cloning independent VMDK from image_id={image_id} by user={user_id or 'system'}",
        )

        try:
            result = await self.driver.clone_disk_independent(
                source_vmdk=src_path,
                dest_vmdk=dst_obj,
                timeout=timeout,
            )
            elapsed_ms = (time.perf_counter() - start_time) * 1000.0
            AuditRepository.update_entry(
                db=self.db,
                entry_id=audit_entry.id,
                status=AuditStatus.SUCCESS,
                execution_time_ms=elapsed_ms,
            )
            return result
        except (HypervisorExecutionError, Exception) as exc:
            elapsed_ms = (time.perf_counter() - start_time) * 1000.0
            AuditRepository.update_entry(
                db=self.db,
                entry_id=audit_entry.id,
                status=AuditStatus.FAILED,
                execution_time_ms=elapsed_ms,
                error_message=str(exc),
            )
            logger.error("Independent VMDK creation failed for image_id=%d: %s", image_id, exc)
            raise
