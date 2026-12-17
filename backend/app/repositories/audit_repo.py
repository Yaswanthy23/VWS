from typing import List, Optional
from sqlalchemy.orm import Session
from app.models.orm import AuditLogRecord
from app.models.domain import AuditStatus


class AuditRepository:
    @staticmethod
    def create_entry(
        db: Session,
        action: str,
        vm_id: Optional[int] = None,
        vm_name: Optional[str] = None,
        vmx_path: Optional[str] = None,
        mode: Optional[str] = None,
        status: AuditStatus = AuditStatus.IN_PROGRESS,
        execution_time_ms: Optional[float] = None,
        error_message: Optional[str] = None,
        client_ip: Optional[str] = None,
        details: Optional[str] = None,
        commit: bool = True,
    ) -> AuditLogRecord:
        """
        Records an audit entry. Defaults to status 'in_progress'.
        Set commit=False to participate in a caller-managed transaction.
        """
        status_val = status.value if isinstance(status, AuditStatus) else str(status)
        record = AuditLogRecord(
            action=action,
            vm_id=vm_id,
            vm_name=vm_name,
            vmx_path=vmx_path,
            mode=mode,
            status=status_val,
            execution_time_ms=execution_time_ms,
            error_message=error_message,
            client_ip=client_ip,
            details=details,
        )
        db.add(record)
        if commit:
            db.commit()
            db.refresh(record)
        else:
            db.flush()
        return record

    @staticmethod
    def update_entry(
        db: Session,
        entry_id: int,
        status: AuditStatus,
        execution_time_ms: Optional[float] = None,
        error_message: Optional[str] = None,
    ) -> Optional[AuditLogRecord]:
        """
        Updates the final outcome afterward (SUCCESS, FAILED, TIMEOUT).
        """
        record = db.query(AuditLogRecord).filter(AuditLogRecord.id == entry_id).first()
        if record:
            record.status = status.value
            record.execution_time_ms = execution_time_ms
            record.error_message = error_message
            db.commit()
            db.refresh(record)
        return record

    @staticmethod
    def list_recent(db: Session, limit: int = 100) -> List[AuditLogRecord]:
        return (
            db.query(AuditLogRecord)
            .order_by(AuditLogRecord.timestamp.desc())
            .limit(limit)
            .all()
        )
