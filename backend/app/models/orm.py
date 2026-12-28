from datetime import datetime, timezone
from sqlalchemy import Column, Integer, String, Text, DateTime, Float, ForeignKey, Boolean, UniqueConstraint
from sqlalchemy.orm import relationship
from app.core.database import Base


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class VMRecord(Base):
    __tablename__ = "vms"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(255), nullable=False, index=True)
    vmx_path = Column(String(1024, collation="NOCASE"), unique=True, nullable=False, index=True)
    status = Column(String(50), nullable=False, default="stopped")
    description = Column(Text, nullable=True)
    cpus = Column(Integer, default=1)
    memory_mb = Column(Integer, default=1024)
    guest_os = Column(String(100), default="other")
    source_image_id = Column(Integer, ForeignKey("machine_images.id", ondelete="RESTRICT"), nullable=True, index=True)
    ownership_status = Column(String(32), nullable=False, default="UNCLASSIFIED", server_default="UNCLASSIFIED")
    created_at = Column(DateTime, default=utc_now)
    updated_at = Column(DateTime, default=utc_now, onupdate=utc_now)

    credential = relationship("VMCredentialRecord", back_populates="vm", uselist=False, cascade="all, delete-orphan")
    installation = relationship("VMInstallationRecord", back_populates="vm", uselist=False, cascade="all, delete-orphan")
    source_image = relationship("MachineImageRecord", back_populates="dependent_vms")


class MachineImageRecord(Base):
    __tablename__ = "machine_images"
    __table_args__ = (
        UniqueConstraint("name", "image_version", name="uq_machine_images_name_version"),
    )

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(100), nullable=False, index=True)
    description = Column(Text, nullable=True)
    os_type = Column(String(64), nullable=False, default="ubuntu-64")
    os_version = Column(String(64), nullable=False, default="24.04")
    image_version = Column(String(32), nullable=False, default="1.0.0")
    disk_path = Column(String(1024, collation="NOCASE"), unique=True, nullable=False, index=True)
    disk_format = Column(String(32), nullable=False, default="monolithicSparse")
    disk_controller = Column(String(32), nullable=False, default="lsilogic")
    firmware_type = Column(String(16), nullable=False, default="bios")
    virtual_disk_size = Column(Integer, nullable=False)
    physical_disk_size = Column(Integer, nullable=False, default=0)
    checksum_sha256 = Column(String(64), nullable=True)
    status = Column(String(32), nullable=False, default="CREATING", index=True)
    validation_status = Column(String(32), nullable=False, default="PENDING")
    created_at = Column(DateTime, default=utc_now)
    updated_at = Column(DateTime, default=utc_now, onupdate=utc_now)

    dependent_vms = relationship("VMRecord", back_populates="source_image")


class MachineImageBuildRecord(Base):
    __tablename__ = "machine_image_builds"

    id = Column(Integer, primary_key=True, index=True)
    image_id = Column(Integer, ForeignKey("machine_images.id", ondelete="SET NULL"), nullable=True, index=True)
    image_name = Column(String(100), nullable=False)
    image_version = Column(String(32), nullable=False)
    description = Column(Text, nullable=True)
    source_iso_path = Column(String(1024), nullable=False)
    status = Column(String(32), nullable=False, default="BUILD_PENDING", index=True)
    phase_detail = Column(Text, nullable=True)
    error_message = Column(Text, nullable=True)
    builder_vm_id = Column(Integer, nullable=True)
    builder_vmx_path = Column(String(1024), nullable=True)
    validation_vm_id = Column(Integer, nullable=True)
    validation_vmx_path = Column(String(1024), nullable=True)
    capture_duration_seconds = Column(Float, nullable=True)
    checksum_sha256 = Column(String(64), nullable=True)
    virtual_disk_size = Column(Integer, nullable=True)
    physical_disk_size = Column(Integer, nullable=True)
    installed_packages = Column(Text, nullable=True)
    created_by_user_id = Column(String(64), nullable=True)
    created_at = Column(DateTime, default=utc_now)
    updated_at = Column(DateTime, default=utc_now, onupdate=utc_now)
    completed_at = Column(DateTime, nullable=True)


class VMInstallationRecord(Base):
    __tablename__ = "vm_installations"

    id = Column(Integer, primary_key=True, index=True)
    vm_id = Column(Integer, ForeignKey("vms.id", ondelete="CASCADE"), nullable=False, unique=True, index=True)
    status = Column(String(50), nullable=False, default="INSTALLATION_PENDING")
    guest_os = Column(String(64), nullable=False)
    real_name = Column(String(100), nullable=False)
    hostname = Column(String(64), nullable=False)
    username = Column(String(32), nullable=False)
    instance_id = Column(String(128), nullable=False)
    seed_iso_path = Column(String(1024), nullable=True)
    boot_iso_path = Column(String(1024), nullable=True)
    source_vmdk_bytes = Column(Integer, nullable=True)
    clone_initial_bytes = Column(Integer, nullable=True)
    clone_post_boot_bytes = Column(Integer, nullable=True)
    clone_ready_bytes = Column(Integer, nullable=True)
    seed_cleanup_pending = Column(Boolean, nullable=False, default=False)
    seed_cleanup_error = Column(Text, nullable=True)
    error_message = Column(Text, nullable=True)
    phase_detail = Column(Text, nullable=True)
    completed_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=utc_now)
    updated_at = Column(DateTime, default=utc_now, onupdate=utc_now)

    vm = relationship("VMRecord", back_populates="installation")


class VMCredentialRecord(Base):
    __tablename__ = "vm_credentials"

    id = Column(Integer, primary_key=True, index=True)
    vm_id = Column(Integer, ForeignKey("vms.id", ondelete="CASCADE"), nullable=False, unique=True, index=True)
    auth_type = Column(String(50), nullable=False)  # "password" or "private_key"
    username = Column(String(100), nullable=False)
    port = Column(Integer, default=22, nullable=False)
    host_override = Column(String(255), nullable=True)
    key_version = Column(String(20), nullable=False, default="v1")
    encrypted_secret = Column(Text, nullable=False)
    encrypted_passphrase = Column(Text, nullable=True)
    created_at = Column(DateTime, default=utc_now)
    updated_at = Column(DateTime, default=utc_now, onupdate=utc_now)

    vm = relationship("VMRecord", back_populates="credential")


class AuditLogRecord(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime, default=utc_now, index=True)
    vm_id = Column(Integer, nullable=True, index=True)
    vm_name = Column(String(255), nullable=True)
    vmx_path = Column(String(1024), nullable=True)
    action = Column(String(50), nullable=False)
    mode = Column(String(20), nullable=True)
    status = Column(String(50), nullable=False, default="in_progress")
    execution_time_ms = Column(Float, nullable=True)
    error_message = Column(Text, nullable=True)
    client_ip = Column(String(50), nullable=True)
    details = Column(Text, nullable=True)


class UserRecord(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(50, collation="NOCASE"), unique=True, nullable=False, index=True)
    password_hash = Column(String(255), nullable=False)
    role = Column(String(20), nullable=False, default="viewer")
    is_active = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime, default=utc_now)
    updated_at = Column(DateTime, default=utc_now, onupdate=utc_now)

    sessions = relationship("SessionRecord", back_populates="user", cascade="all, delete-orphan")


class SessionRecord(Base):
    __tablename__ = "user_sessions"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    token_id = Column(String(64), unique=True, nullable=False, index=True)
    created_at = Column(DateTime, default=utc_now)
    expires_at = Column(DateTime, nullable=False, index=True)
    revoked_at = Column(DateTime, nullable=True, default=None)

    user = relationship("UserRecord", back_populates="sessions")


class LoginAttemptRecord(Base):
    __tablename__ = "login_attempts"

    id = Column(Integer, primary_key=True, index=True)
    key = Column(String(255), unique=True, nullable=False, index=True)
    attempt_count = Column(Integer, default=1, nullable=False)
    first_attempt_at = Column(DateTime, default=utc_now, nullable=False)
    last_attempt_at = Column(DateTime, default=utc_now, onupdate=utc_now, nullable=False)
    blocked_until = Column(DateTime, nullable=True, default=None)


class MCPAuthCodeRecord(Base):
    __tablename__ = "mcp_auth_codes"

    id = Column(Integer, primary_key=True, index=True)
    code_hash = Column(String(64), unique=True, nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    client_id = Column(String(64), nullable=False)
    redirect_uri = Column(String(255), nullable=False)
    code_challenge = Column(String(128), nullable=False)
    state = Column(String(256), nullable=False)
    scope = Column(String(64), nullable=False, default="vws:mcp")
    resource = Column(String(512), nullable=True, default=None)
    created_at = Column(DateTime, default=utc_now, nullable=False)
    expires_at = Column(DateTime, nullable=False, index=True)
    used_at = Column(DateTime, nullable=True, default=None)


class OAuthClientRecord(Base):
    __tablename__ = "oauth_clients"

    id = Column(Integer, primary_key=True, index=True)
    client_id = Column(String(96), unique=True, nullable=False, index=True)
    client_name = Column(String(120), nullable=False)
    redirect_uris_json = Column(Text, nullable=False)
    grant_types_json = Column(Text, nullable=False)
    response_types_json = Column(Text, nullable=False)
    token_endpoint_auth_method = Column(String(32), nullable=False, default="none")
    scope = Column(String(64), nullable=False, default="vws:mcp")
    is_active = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime, default=utc_now, nullable=False)


class OAuthRefreshTokenRecord(Base):
    __tablename__ = "oauth_refresh_tokens"

    id = Column(Integer, primary_key=True, index=True)
    token_hash = Column(String(64), unique=True, nullable=False, index=True)
    family_id = Column(String(64), nullable=False, index=True)
    session_id = Column(Integer, ForeignKey("user_sessions.id", ondelete="CASCADE"), nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    client_id = Column(String(96), nullable=False)
    resource = Column(String(512), nullable=True, default=None)
    created_at = Column(DateTime, default=utc_now, nullable=False)
    expires_at = Column(DateTime, nullable=False, index=True)
    rotated_at = Column(DateTime, nullable=True, default=None)
    revoked_at = Column(DateTime, nullable=True, default=None)


