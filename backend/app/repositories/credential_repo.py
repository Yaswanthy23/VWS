from typing import Optional
from sqlalchemy.orm import Session
from app.models.orm import VMCredentialRecord, utc_now


class CredentialRepository:
    @staticmethod
    def get_by_vm_id(db: Session, vm_id: int) -> Optional[VMCredentialRecord]:
        return db.query(VMCredentialRecord).filter(VMCredentialRecord.vm_id == vm_id).first()

    @staticmethod
    def save(
        db: Session,
        vm_id: int,
        auth_type: str,
        username: str,
        port: int,
        key_version: str,
        encrypted_secret: str,
        encrypted_passphrase: Optional[str] = None,
        host_override: Optional[str] = None,
    ) -> VMCredentialRecord:
        record = db.query(VMCredentialRecord).filter(VMCredentialRecord.vm_id == vm_id).first()
        if record:
            record.auth_type = auth_type
            record.username = username
            record.port = port
            record.host_override = host_override
            record.key_version = key_version
            record.encrypted_secret = encrypted_secret
            record.encrypted_passphrase = encrypted_passphrase
            record.updated_at = utc_now()
        else:
            record = VMCredentialRecord(
                vm_id=vm_id,
                auth_type=auth_type,
                username=username,
                port=port,
                host_override=host_override,
                key_version=key_version,
                encrypted_secret=encrypted_secret,
                encrypted_passphrase=encrypted_passphrase,
                created_at=utc_now(),
                updated_at=utc_now(),
            )
            db.add(record)
        db.commit()
        db.refresh(record)
        return record

    @staticmethod
    def delete_by_vm_id(db: Session, vm_id: int) -> bool:
        record = db.query(VMCredentialRecord).filter(VMCredentialRecord.vm_id == vm_id).first()
        if record:
            db.delete(record)
            db.commit()
            return True
        return False
