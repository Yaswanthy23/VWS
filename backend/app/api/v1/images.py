"""
P6.2 / P6.3 — Machine Image Metadata, Lifecycle & Builder API Routes.
"""

from pathlib import Path
from fastapi import APIRouter, Depends, status
from sqlalchemy.orm import Session

from app.api.deps import get_client_ip, get_db, get_image_service, require_permission
from app.core.auth import AuthenticatedUser
from app.core.config import settings
from app.core.exceptions import ConflictError, NotFoundError, PathNotAllowedError, SecurityValidationError
from app.core.security import is_path_within_allowed
from app.models.domain import (
    AuditStatus,
    ImageBuildStatus,
    MachineImageBuildListResponse,
    MachineImageBuildRequest,
    MachineImageBuildResponse,
    MachineImageCreateRequest,
    MachineImageListResponse,
    MachineImageResponse,
    MachineImageStateUpdateRequest,
)
from app.models.orm import MachineImageBuildRecord
from app.repositories.audit_repo import AuditRepository
from app.repositories.image_repo import ImageRepository
from app.services.image_builder_worker import image_builder_worker
from app.services.image_service import ImageService

router = APIRouter(prefix="/images", tags=["Machine Images"])


@router.get("/builds", response_model=MachineImageBuildListResponse)
def list_image_builds(
    current_user: AuthenticatedUser = Depends(require_permission("image:write")),
    db: Session = Depends(get_db),
):
    records = (
        db.query(MachineImageBuildRecord)
        .order_by(MachineImageBuildRecord.created_at.desc(), MachineImageBuildRecord.id.desc())
        .all()
    )
    return MachineImageBuildListResponse(
        total=len(records),
        builds=[MachineImageBuildResponse.model_validate(r) for r in records],
    )


@router.get("/builds/{build_id}", response_model=MachineImageBuildResponse)
def get_image_build(
    build_id: int,
    current_user: AuthenticatedUser = Depends(require_permission("image:write")),
    db: Session = Depends(get_db),
):
    record = db.query(MachineImageBuildRecord).filter_by(id=build_id).first()
    if not record:
        raise NotFoundError(f"Image build ID {build_id} not found.")
    return MachineImageBuildResponse.model_validate(record)


@router.post("/builds", response_model=MachineImageBuildResponse, status_code=status.HTTP_202_ACCEPTED)
async def start_image_build(
    req: MachineImageBuildRequest,
    current_user: AuthenticatedUser = Depends(require_permission("image:write")),
    client_ip: str = Depends(get_client_ip),
    db: Session = Depends(get_db),
):
    if ImageRepository.get_by_name_and_version(db, req.name, req.image_version):
        raise ConflictError(
            f"Machine image '{req.name}' version '{req.image_version}' already exists."
        )

    raw_iso = (req.iso_path or "").strip()
    if not raw_iso or "\x00" in raw_iso or "\r" in raw_iso or "\n" in raw_iso or ".." in Path(raw_iso).parts:
        raise SecurityValidationError("ISO path contains forbidden characters.")
    resolved_iso = Path(raw_iso).resolve()
    if not is_path_within_allowed(resolved_iso, settings.ALLOWED_ISO_DIRECTORIES):
        raise PathNotAllowedError("ISO path is outside approved ISO directories.")
    if not resolved_iso.exists() or not resolved_iso.is_file():
        raise NotFoundError(f"Approved Ubuntu ISO not found: {resolved_iso}")

    build = MachineImageBuildRecord(
        image_name=req.name.strip(),
        image_version=req.image_version.strip(),
        description=req.description.strip() if req.description else None,
        source_iso_path=str(resolved_iso),
        status=ImageBuildStatus.BUILD_PENDING.value,
        phase_detail="Queued for automated Ubuntu 24.04 image build",
        created_by_user_id=str(current_user.id),
    )
    db.add(build)
    db.commit()
    db.refresh(build)

    image_builder_worker.submit_build(
        build.id,
        req,
        user_id=str(current_user.id),
        client_ip=client_ip,
    )
    return MachineImageBuildResponse.model_validate(build)


@router.post("/builds/{build_id}/cancel", response_model=MachineImageBuildResponse)
async def cancel_image_build(
    build_id: int,
    current_user: AuthenticatedUser = Depends(require_permission("image:write")),
    client_ip: str = Depends(get_client_ip),
    db: Session = Depends(get_db),
):
    record = db.query(MachineImageBuildRecord).filter_by(id=build_id).first()
    if not record:
        raise NotFoundError(f"Image build ID {build_id} not found.")

    cancelled = await image_builder_worker.cancel_build(build_id)
    if not cancelled and record.status in (
        ImageBuildStatus.COMPLETED.value,
        ImageBuildStatus.FAILED.value,
        ImageBuildStatus.CANCELLED.value,
    ):
        raise ConflictError(f"Image build ID {build_id} is already in terminal state '{record.status}'.")

    AuditRepository.create_entry(
        db=db,
        action="image_build_cancel",
        status=AuditStatus.SUCCESS,
        vm_name=f"{record.image_name}:{record.image_version}",
        client_ip=client_ip,
        details=f"Cancelled build ID={build_id} by user={current_user.id}",
    )
    db.refresh(record)
    return MachineImageBuildResponse.model_validate(record)


@router.get("", response_model=MachineImageListResponse)
def list_images(
    current_user: AuthenticatedUser = Depends(require_permission("image:read")),
    service: ImageService = Depends(get_image_service),
):
    include_paths = current_user.has_permission("image:write")
    images = service.list_images(include_disk_path=include_paths)
    return MachineImageListResponse(total=len(images), images=images)


@router.get("/{image_id}", response_model=MachineImageResponse)
def get_image(
    image_id: int,
    current_user: AuthenticatedUser = Depends(require_permission("image:read")),
    service: ImageService = Depends(get_image_service),
):
    include_paths = current_user.has_permission("image:write")
    return service.get_image(image_id, include_disk_path=include_paths)


@router.post("", response_model=MachineImageResponse, status_code=status.HTTP_201_CREATED)
def register_image(
    req: MachineImageCreateRequest,
    current_user: AuthenticatedUser = Depends(require_permission("image:write")),
    client_ip: str = Depends(get_client_ip),
    service: ImageService = Depends(get_image_service),
):
    return service.register_image_metadata(
        req,
        user_id=str(current_user.id),
        client_ip=client_ip,
    )


@router.patch("/{image_id}/state", response_model=MachineImageResponse)
def update_image_state(
    image_id: int,
    req: MachineImageStateUpdateRequest,
    current_user: AuthenticatedUser = Depends(require_permission("image:write")),
    client_ip: str = Depends(get_client_ip),
    service: ImageService = Depends(get_image_service),
):
    return service.transition_state(
        image_id,
        req,
        user_id=str(current_user.id),
        client_ip=client_ip,
    )


@router.delete("/{image_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_image(
    image_id: int,
    current_user: AuthenticatedUser = Depends(require_permission("image:delete")),
    client_ip: str = Depends(get_client_ip),
    service: ImageService = Depends(get_image_service),
):
    service.delete_image(
        image_id,
        user_id=str(current_user.id),
        client_ip=client_ip,
    )
    return None
