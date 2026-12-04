"""
P6.2 — Machine Image SQLAlchemy Repository.
"""

from typing import List, Optional
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.models.orm import MachineImageRecord, VMRecord


class ImageRepository:
    """Data access layer for machine_images and VM dependency checks."""

    @staticmethod
    def get_by_id(db: Session, image_id: int) -> Optional[MachineImageRecord]:
        return db.query(MachineImageRecord).filter(MachineImageRecord.id == image_id).first()

    @staticmethod
    def get_by_name_and_version(
        db: Session, name: str, image_version: str
    ) -> Optional[MachineImageRecord]:
        return (
            db.query(MachineImageRecord)
            .filter(
                func.lower(MachineImageRecord.name) == name.strip().lower(),
                func.lower(MachineImageRecord.image_version) == image_version.strip().lower(),
            )
            .first()
        )

    @staticmethod
    def get_by_disk_path(db: Session, disk_path: str) -> Optional[MachineImageRecord]:
        return (
            db.query(MachineImageRecord)
            .filter(func.lower(MachineImageRecord.disk_path) == disk_path.strip().lower())
            .first()
        )

    @staticmethod
    def list_all(db: Session) -> List[MachineImageRecord]:
        return (
            db.query(MachineImageRecord)
            .order_by(MachineImageRecord.created_at.desc(), MachineImageRecord.id.desc())
            .all()
        )

    @staticmethod
    def count_dependent_vms(db: Session, image_id: int) -> int:
        return (
            db.query(func.count(VMRecord.id))
            .filter(VMRecord.source_image_id == image_id)
            .scalar()
            or 0
        )

    @staticmethod
    def create(db: Session, record: MachineImageRecord) -> MachineImageRecord:
        db.add(record)
        db.commit()
        db.refresh(record)
        return record

    @staticmethod
    def update(db: Session, record: MachineImageRecord) -> MachineImageRecord:
        db.commit()
        db.refresh(record)
        return record

    @staticmethod
    def delete(db: Session, record: MachineImageRecord) -> None:
        db.delete(record)
        db.commit()
