from typing import Optional, Dict, Any
from sqlalchemy.orm import Session

from app.core.crypto import get_encryption_provider, BaseEncryptionProvider
from app.core.exceptions import NotFoundError, ValidationError
from app.core.ssh_security import resolve_and_validate_host, validate_ssh_port
from app.models.domain import (
    AuditStatus,
    SSHAuthType,
    VMCredentialCreateRequest,
    VMCredentialResponse,
)
from app.repositories.audit_repo import AuditRepository
from app.repositories.credential_repo import CredentialRepository
from app.repositories.vm_repo import VMRepository


class CredentialService:
    def __init__(self, db: Session, crypto_provider: Optional[BaseEncryptionProvider] = None):
        self.db = db
        self.crypto = crypto_provider or get_encryption_provider()

    def save_credentials(
        self,
        vm_id: int,
        req: VMCredentialCreateRequest,
        user_id: Optional[str] = None,
        client_ip: Optional[str] = None,
    ) -> VMCredentialResponse:
        vm = VMRepository.get_by_id(self.db, vm_id)
        if not vm:
            raise NotFoundError(f"VM with ID {vm_id} not found.")

        validate_ssh_port(req.port)

        host_override = None
        if req.host_override:
            # Resolves and validates against allowed VM CIDRs; protects against DNS rebinding and loopback
            host_override = resolve_and_validate_host(req.host_override)

        # Encrypt secret and optional passphrase
        enc_secret, key_version = self.crypto.encrypt(req.secret)
        enc_passphrase = None
        if req.passphrase:
            enc_passphrase, _ = self.crypto.encrypt(req.passphrase)

        existing = CredentialRepository.get_by_vm_id(self.db, vm_id)
        action_name = "SSH_CREDENTIAL_UPDATE" if existing else "SSH_CREDENTIAL_CREATE"

        record = CredentialRepository.save(
            db=self.db,
            vm_id=vm_id,
            auth_type=req.auth_type.value,
            username=req.username,
            port=req.port,
            key_version=key_version,
            encrypted_secret=enc_secret,
            encrypted_passphrase=enc_passphrase,
            host_override=host_override,
        )

        user_tag = f"by user '{user_id}' " if user_id else ""
        AuditRepository.create_entry(
            db=self.db,
            action=action_name,
            vm_id=vm_id,
            vm_name=vm.name,
            vmx_path=vm.vmx_path,
            status=AuditStatus.SUCCESS,
            client_ip=client_ip,
            details=f"Configured {req.auth_type.value} SSH credentials {user_tag}for user '{req.username}', port {req.port}",
        )

        return VMCredentialResponse(
            id=record.id,
            vm_id=record.vm_id,
            auth_type=SSHAuthType(record.auth_type),
            username=record.username,
            port=record.port,
            host_override=record.host_override,
            has_passphrase=bool(record.encrypted_passphrase),
            key_version=record.key_version,
            created_at=record.created_at,
            updated_at=record.updated_at,
        )

    def get_credentials(self, vm_id: int) -> VMCredentialResponse:
        vm = VMRepository.get_by_id(self.db, vm_id)
        if not vm:
            raise NotFoundError(f"VM with ID {vm_id} not found.")

        record = CredentialRepository.get_by_vm_id(self.db, vm_id)
        if not record:
            raise NotFoundError(f"No SSH credentials configured for VM ID {vm_id}.")

        return VMCredentialResponse(
            id=record.id,
            vm_id=record.vm_id,
            auth_type=SSHAuthType(record.auth_type),
            username=record.username,
            port=record.port,
            host_override=record.host_override,
            has_passphrase=bool(record.encrypted_passphrase),
            key_version=record.key_version,
            created_at=record.created_at,
            updated_at=record.updated_at,
        )

    def delete_credentials(self, vm_id: int, user_id: Optional[str] = None, client_ip: Optional[str] = None) -> bool:
        vm = VMRepository.get_by_id(self.db, vm_id)
        if not vm:
            raise NotFoundError(f"VM with ID {vm_id} not found.")

        existing = CredentialRepository.get_by_vm_id(self.db, vm_id)
        if not existing:
            return False

        deleted = CredentialRepository.delete_by_vm_id(self.db, vm_id)
        if deleted:
            user_tag = f"by user '{user_id}' " if user_id else ""
            AuditRepository.create_entry(
                db=self.db,
                action="SSH_CREDENTIAL_DELETE",
                vm_id=vm_id,
                vm_name=vm.name,
                vmx_path=vm.vmx_path,
                status=AuditStatus.SUCCESS,
                client_ip=client_ip,
                details=f"Deleted SSH credentials for VM ID {vm_id} {user_tag}".strip(),
            )
        return deleted

    def get_decrypted_credentials(self, vm_id: int) -> Dict[str, Any]:
        """
        Internal retrieval of decrypted credentials for establishing SSH connections.
        Secrets are never leaked to external callers or loggers.
        """
        vm = VMRepository.get_by_id(self.db, vm_id)
        if not vm:
            raise NotFoundError(f"VM with ID {vm_id} not found.")

        record = CredentialRepository.get_by_vm_id(self.db, vm_id)
        if not record:
            raise NotFoundError(f"No SSH credentials configured for VM ID {vm_id}.")

        secret = self.crypto.decrypt(record.encrypted_secret, record.key_version)
        passphrase = None
        if record.encrypted_passphrase:
            passphrase = self.crypto.decrypt(record.encrypted_passphrase, record.key_version)

        return {
            "vm_id": vm_id,
            "vm_name": vm.name,
            "vmx_path": vm.vmx_path,
            "auth_type": SSHAuthType(record.auth_type),
            "username": record.username,
            "port": record.port,
            "host_override": record.host_override,
            "secret": secret,
            "passphrase": passphrase,
        }
