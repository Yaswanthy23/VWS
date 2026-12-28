"""
P7.2 — System Host Inventory, Deployment Readiness & Retention API
==================================================================
Read-only host inventory/readiness (`system:read`) and admin-only
database retention, audit archival, and SQLite maintenance (`system:retention`).
"""

from pathlib import Path
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import get_db, require_permission
from app.core.auth_context import SessionAuthContext
from app.models.domain import AuditStatus, HostInventoryResponse, ReadinessReportResponse
from app.repositories.audit_repo import AuditRepository
from app.services.deployment_readiness_service import DeploymentReadinessService
from app.services.host_discovery_service import HostDiscoveryService
from app.services.retention_scheduler import retention_scheduler
from app.services.retention_service import (
    archive_audit_logs,
    get_sqlite_storage_stats,
    retention_exec_lock,
    run_manual_sqlite_vacuum,
    run_retention_cycle,
)

router = APIRouter(prefix="/system", tags=["System"])


class RetentionRunRequest(BaseModel):
    dry_run: bool = True
    confirm: bool = False
    session_days: Optional[int] = Field(default=None, ge=0, le=3650)
    login_attempt_days: Optional[int] = Field(default=None, ge=0, le=3650)
    oauth_code_hours: Optional[int] = Field(default=None, ge=0, le=8760)
    oauth_refresh_token_days: Optional[int] = Field(default=None, ge=0, le=3650)
    audit_online_days: Optional[int] = Field(default=None, ge=0, le=3650)


class AuditArchiveRequest(BaseModel):
    older_than_days: int = Field(default=90, ge=1, le=3650)
    dry_run: bool = True
    approve_delete: bool = False
    confirm: bool = False


class VacuumRequest(BaseModel):
    confirm: bool = False


def get_host_discovery_service() -> HostDiscoveryService:
    return HostDiscoveryService()


def get_deployment_readiness_service() -> DeploymentReadinessService:
    return DeploymentReadinessService()


@router.get("/host-inventory", response_model=HostInventoryResponse)
def get_host_inventory(
    auth_ctx: SessionAuthContext = Depends(require_permission("system:read")),
    discovery_svc: HostDiscoveryService = Depends(get_host_discovery_service),
):
    """Return read-only host OS, CPU, RAM, storage, VMware, and network adapter inventory."""
    return discovery_svc.collect_inventory()


@router.get("/readiness", response_model=ReadinessReportResponse)
def get_deployment_readiness(
    db: Session = Depends(get_db),
    auth_ctx: SessionAuthContext = Depends(require_permission("system:read")),
    readiness_svc: DeploymentReadinessService = Depends(get_deployment_readiness_service),
):
    """Return read-only deployment readiness checks (PASS/WARN/FAIL) without secret values."""
    return readiness_svc.evaluate(db=db)


@router.get("/retention/status")
def get_retention_status(
    db: Session = Depends(get_db),
    auth_ctx: SessionAuthContext = Depends(require_permission("system:retention")),
):
    """Admin-only retention dry-run preview, scheduler state, and SQLite storage stats."""
    return {
        "scheduler": retention_scheduler.get_status(),
        "storage": get_sqlite_storage_stats(db),
        "dry_run_preview": run_retention_cycle(db, dry_run=True),
    }


@router.post("/retention/run")
def run_retention(
    body: RetentionRunRequest,
    request: Request,
    db: Session = Depends(get_db),
    auth_ctx: SessionAuthContext = Depends(require_permission("system:retention")),
):
    """
    Admin-only database retention execution.
    Requires confirm=true when dry_run=false. Never deletes audit logs.
    """
    if not body.dry_run and not body.confirm:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Explicit confirmation (confirm=true) is required for destructive retention execution.",
        )

    client_ip = request.client.host if request.client else None
    if not body.dry_run:
        if not retention_exec_lock.acquire(blocking=False):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="A database retention job is already in progress.",
            )
        try:
            report = run_retention_cycle(
                db,
                dry_run=False,
                session_days=body.session_days,
                login_attempt_days=body.login_attempt_days,
                oauth_code_hours=body.oauth_code_hours,
                oauth_refresh_token_days=body.oauth_refresh_token_days,
                audit_online_days=body.audit_online_days,
            )
        finally:
            retention_exec_lock.release()
    else:
        report = run_retention_cycle(
            db,
            dry_run=True,
            session_days=body.session_days,
            login_attempt_days=body.login_attempt_days,
            oauth_code_hours=body.oauth_code_hours,
            oauth_refresh_token_days=body.oauth_refresh_token_days,
            audit_online_days=body.audit_online_days,
        )
    AuditRepository.create_entry(
        db=db,
        action="SYSTEM_RETENTION_RUN",
        status=AuditStatus.FAILED if report["errors"] else AuditStatus.SUCCESS,
        client_ip=client_ip,
        details=(
            f"actor='{auth_ctx.username}' dry_run={body.dry_run} "
            f"eligible={report['total_eligible']} deleted={report['total_deleted']}"
        ),
    )
    return report


@router.post("/retention/audit-archive")
def archive_audit_logs_endpoint(
    body: AuditArchiveRequest,
    request: Request,
    db: Session = Depends(get_db),
    auth_ctx: SessionAuthContext = Depends(require_permission("system:retention")),
):
    """
    Admin-only audit log archival with SHA-256 verification.
    Requires both approve_delete=true and confirm=true to delete archived rows.
    """
    if body.approve_delete and not body.dry_run and not body.confirm:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Explicit confirmation (confirm=true) is required to delete archived audit logs.",
        )
    client_ip = request.client.host if request.client else None
    result = archive_audit_logs(
        db,
        older_than_days=body.older_than_days,
        dry_run=body.dry_run,
        approve_delete=body.approve_delete,
    )
    AuditRepository.create_entry(
        db=db,
        action="SYSTEM_AUDIT_ARCHIVE",
        status=AuditStatus.SUCCESS,
        client_ip=client_ip,
        details=(
            f"actor='{auth_ctx.username}' dry_run={body.dry_run} older_than_days={body.older_than_days} "
            f"archived={result['archived_count']} deleted={result['deleted_count']} verified={result['verified']}"
        ),
    )
    return {
        "dry_run": result["dry_run"],
        "older_than_days": result["older_than_days"],
        "eligible_count": result["eligible_count"],
        "archived_count": result["archived_count"],
        "deleted_count": result["deleted_count"],
        "verified": result["verified"],
        "oldest_eligible_at": result.get("oldest_eligible_at"),
        "newest_eligible_at": result.get("newest_eligible_at"),
        "archive_filename": Path(result["archive_path"]).name if result.get("archive_path") else None,
        "manifest_filename": Path(result["manifest_path"]).name if result.get("manifest_path") else None,
        "metadata_filename": Path(result["metadata_path"]).name if result.get("metadata_path") else None,
        "sha256": result.get("sha256"),
    }


@router.post("/retention/vacuum")
def vacuum_sqlite_database(
    body: VacuumRequest,
    request: Request,
    db: Session = Depends(get_db),
    auth_ctx: SessionAuthContext = Depends(require_permission("system:retention")),
):
    """Admin-only manual SQLite WAL checkpoint and VACUUM."""
    if not body.confirm:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Explicit confirmation (confirm=true) is required for SQLite VACUUM.",
        )
    client_ip = request.client.host if request.client else None
    result = run_manual_sqlite_vacuum(db, approve_vacuum=True)
    AuditRepository.create_entry(
        db=db,
        action="SYSTEM_SQLITE_VACUUM",
        status=AuditStatus.SUCCESS,
        client_ip=client_ip,
        details=f"actor='{auth_ctx.username}' bytes_reclaimed={result.get('bytes_reclaimed', 0)}",
    )
    return {
        "dry_run": result["dry_run"],
        "older_than_days": result["older_than_days"],
        "eligible_count": result["eligible_count"],
        "archived_count": result["archived_count"],
        "deleted_count": result["deleted_count"],
        "verified": result["verified"],
        "oldest_eligible_at": result.get("oldest_eligible_at"),
        "newest_eligible_at": result.get("newest_eligible_at"),
        "archive_filename": Path(result["archive_path"]).name if result.get("archive_path") else None,
        "manifest_filename": Path(result["manifest_path"]).name if result.get("manifest_path") else None,
        "metadata_filename": Path(result["metadata_path"]).name if result.get("metadata_path") else None,
        "sha256": result.get("sha256"),
    }
