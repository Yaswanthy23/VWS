from datetime import datetime, timezone
from sqlalchemy import Column, Integer, String, Text, DateTime, Float, ForeignKey, Boolean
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
    created_at = Column(DateTime, default=utc_now)
    updated_at = Column(DateTime, default=utc_now, onupdate=utc_now)

    credential = relationship("VMCredentialRecord", back_populates="vm", uselist=False, cascade="all, delete-orphan")
    installation = relationship("VMInstallationRecord", back_populates="vm", uselist=False, cascade="all, delete-orphan")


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


