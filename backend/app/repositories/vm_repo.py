from typing import List, Optional
from sqlalchemy import func
from sqlalchemy.orm import Session
from app.models.orm import VMRecord, utc_now


class VMRepository:
    @staticmethod
    def get_by_id(db: Session, vm_id: int) -> Optional[VMRecord]:
        return db.query(VMRecord).filter(VMRecord.id == vm_id).first()

    @staticmethod
    def get_by_path(db: Session, vmx_path: str) -> Optional[VMRecord]:
        return (
            db.query(VMRecord)
            .filter(func.lower(VMRecord.vmx_path) == str(vmx_path).lower())
            .first()
        )

    @staticmethod
    def get_by_name(db: Session, name: str) -> Optional[VMRecord]:
        return (
            db.query(VMRecord)
            .filter(func.lower(VMRecord.name) == str(name).strip().lower())
            .first()
        )

    @staticmethod
    def list_all(db: Session) -> List[VMRecord]:
        return db.query(VMRecord).order_by(VMRecord.id.asc()).all()

    @staticmethod
    def create(db: Session, record: VMRecord) -> VMRecord:
        db.add(record)
        db.commit()
        db.refresh(record)
        return record

    @staticmethod
    def update_status(db: Session, vm_id: int, status: str) -> Optional[VMRecord]:
        record = db.query(VMRecord).filter(VMRecord.id == vm_id).first()
        if record:
            record.status = status
            record.updated_at = utc_now()
            db.commit()
            db.refresh(record)
        return record

    @staticmethod
    def update_specs(
        db: Session,
        vm_id: int,
        name: str,
        cpus: int,
        memory_mb: int,
        guest_os: str,
        status: str,
    ) -> Optional[VMRecord]:
        record = db.query(VMRecord).filter(VMRecord.id == vm_id).first()
        if record:
            record.name = name
            record.cpus = cpus
            record.memory_mb = memory_mb
            record.guest_os = guest_os
            record.status = status
            record.updated_at = utc_now()
            db.commit()
            db.refresh(record)
        return record

    @staticmethod
    def delete(db: Session, vm_id: int) -> bool:
        record = db.query(VMRecord).filter(VMRecord.id == vm_id).first()
        if record:
            db.delete(record)
            db.commit()
            return True
        return False
