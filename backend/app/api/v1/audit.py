from typing import List
from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.api.deps import get_db, require_permission
from app.core.auth_context import SessionAuthContext
from app.models.domain import AuditLogResponse
from app.repositories.audit_repo import AuditRepository

router = APIRouter(prefix="/audit", tags=["Audit Logs"])


@router.get("/logs", response_model=List[AuditLogResponse])
def get_audit_logs(
    limit: int = Query(50, ge=1, le=500, description="Number of recent log entries to retrieve"),
    auth_ctx: SessionAuthContext = Depends(require_permission("audit:read")),
    db: Session = Depends(get_db),
):
    """Retrieves immutable audit logs of all VM actions and outcomes."""
    records = AuditRepository.list_recent(db=db, limit=limit)
    return [AuditLogResponse.model_validate(r) for r in records]
