"""
P7.2 — System Host Inventory & Deployment Readiness API
=======================================================
Read-only endpoints exposing non-sensitive host hardware/OS/VMware/network
inventory and deployment readiness checks (Admin-only via `system:read`).
"""

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.api.deps import get_db, require_permission
from app.core.auth_context import SessionAuthContext
from app.models.domain import HostInventoryResponse, ReadinessReportResponse
from app.services.deployment_readiness_service import DeploymentReadinessService
from app.services.host_discovery_service import HostDiscoveryService

router = APIRouter(prefix="/system", tags=["System"])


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
