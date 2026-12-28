"""
P5.5 – Installation Status API
================================
GET /api/v1/vms/{vm_id}/installation

Returns safe public view of VMInstallationRecord (never exposes seed_iso_path,
boot_iso_path, real_name, or any credential fields).
"""

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.api.deps import get_db, require_permission
from app.core.auth_context import SessionAuthContext
from app.core.exceptions import ConflictError, NotFoundError
from app.models.domain import VMInstallationDetailResponse
from app.models.orm import VMInstallationRecord
from app.repositories.vm_repo import VMRepository

router = APIRouter(prefix="/vms", tags=["VM Installation"])


@router.get(
    "/{vm_id}/installation",
    response_model=VMInstallationDetailResponse,
    summary="Get installation status for an Autoinstall VM",
)
async def get_installation_status(
    vm_id: int,
    auth_ctx: SessionAuthContext = Depends(require_permission("vm:read")),
    db: Session = Depends(get_db),
):
    """
    Returns the current Ubuntu Autoinstall progress for a VM.
    Returns 404 if the VM has no installation record (e.g., not an Autoinstall VM).

    **Never** returns: seed ISO path, boot ISO path, real_name, or any SSH credential.
    """
    vm = VMRepository.get_by_id(db, vm_id)
    if not vm:
        raise NotFoundError(f"Virtual machine with ID {vm_id} not found.")

    record: VMInstallationRecord | None = (
        db.query(VMInstallationRecord)
        .filter(VMInstallationRecord.vm_id == vm_id)
        .first()
    )
    if not record:
        raise NotFoundError(
            f"No installation record found for VM {vm_id}. "
            "This VM was not provisioned with Ubuntu Autoinstall."
        )

    return VMInstallationDetailResponse.model_validate(record)


@router.post(
    "/{vm_id}/installation/retry",
    response_model=VMInstallationDetailResponse,
    summary="Retry a FAILED Ubuntu Autoinstall installation",
)
async def retry_failed_installation(
    vm_id: int,
    auth_ctx: SessionAuthContext = Depends(require_permission("vm:control")),
    db: Session = Depends(get_db),
):
    """
    Safely retries a FAILED installation. Rejects READY or active installations with 409 Conflict.
    """
    from app.services.installation_worker import installation_worker
    from app.services.vm_service import VMService

    vm = VMRepository.get_by_id(db, vm_id)
    if not vm:
        raise NotFoundError(f"Virtual machine with ID {vm_id} not found.")
    VMService._assert_vws_managed(vm, "RETRY_INSTALLATION")

    try:
        installation_worker.retry_installation(vm_id, db=db)
    except ValueError as exc:
        raise NotFoundError(str(exc))
    except RuntimeError as exc:
        raise ConflictError(str(exc))

    record = (
        db.query(VMInstallationRecord)
        .filter(VMInstallationRecord.vm_id == vm_id)
        .first()
    )
    return VMInstallationDetailResponse.model_validate(record)
