from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.api.deps import get_db, get_discovery_service, require_permission
from app.core.auth_context import SessionAuthContext
from app.models.domain import DiscoveryResponse
from app.services.discovery_service import DiscoveryService

router = APIRouter(prefix="/discovery", tags=["Discovery"])


@router.get("/scan", response_model=DiscoveryResponse)
async def scan_storage_directories(
    max_depth: int = Query(5, ge=1, le=10, description="Max directory search depth"),
    auth_ctx: SessionAuthContext = Depends(require_permission("vm:read")),
    db: Session = Depends(get_db),
    discovery_service: DiscoveryService = Depends(get_discovery_service),
):
    """
    Scans configured VM storage directories for .vmx files.
    Purely read-only; does not automatically register VMs in the database.
    """
    return await discovery_service.scan_directories(db=db, max_depth=max_depth)
