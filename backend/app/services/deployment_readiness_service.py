"""
P7.2 — Deployment Readiness Service
====================================
Evaluates whether the current host is ready for VWS authentication, storage,
and VMware virtualization operations without exposing any secret values.
"""

from __future__ import annotations

import os
import shutil
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional

from cryptography.fernet import Fernet
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.database import SessionLocal
from app.models.domain import (
    HostInventoryResponse,
    ReadinessCheckItem,
    ReadinessReportResponse,
    ReadinessStatus,
)
from app.services.host_discovery_service import HostDiscoveryService


def _is_dir_writable(path: Path) -> bool:
    """Non-destructive writability check on an existing directory."""
    if not path.exists() or not path.is_dir():
        return False
    probe = path / f".vws_write_probe_{uuid.uuid4().hex[:8]}"
    try:
        probe.write_text("", encoding="utf-8")
        probe.unlink(missing_ok=True)
        return True
    except OSError:
        return False


class DeploymentReadinessService:
    """Runs read-only/non-destructive readiness checks against host & config."""

    def __init__(self, discovery_service: Optional[HostDiscoveryService] = None):
        self._discovery = discovery_service or HostDiscoveryService()

    def evaluate(
        self,
        db: Optional[Session] = None,
        inventory: Optional[HostInventoryResponse] = None,
    ) -> ReadinessReportResponse:
        inv = inventory or self._discovery.collect_inventory()
        checks: List[ReadinessCheckItem] = [
            self._check_database(db),
            self._check_encryption_secret(),
            self._check_auth_secret(),
            self._check_vmware_executables(inv),
            self._check_vmware_services(inv),
            self._check_app_data_directory(),
            self._check_vm_directories(),
            self._check_image_directory(),
            self._check_iso_directories(),
            self._check_filesystem_permissions(),
            self._check_network_adapters(inv),
        ]

        has_fail = any(c.status == ReadinessStatus.FAIL for c in checks)
        has_warn = any(c.status == ReadinessStatus.WARN for c in checks)
        overall = (
            ReadinessStatus.FAIL
            if has_fail
            else (ReadinessStatus.WARN if has_warn else ReadinessStatus.PASS)
        )
        can_run_vm_ops = not any(
            c.status == ReadinessStatus.FAIL and c.blocks_operations for c in checks
        )

        return ReadinessReportResponse(
            overall_status=overall,
            can_run_vm_operations=can_run_vm_ops,
            checks=checks,
            checked_at=datetime.now(timezone.utc),
        )

    def _check_database(self, db: Optional[Session]) -> ReadinessCheckItem:
        owns_session = db is None
        sess = db or SessionLocal()
        try:
            sess.execute(text("SELECT 1"))
            return ReadinessCheckItem(
                id="database_connectivity",
                status=ReadinessStatus.PASS,
                message="SQLite database connection is healthy.",
                blocks_operations=False,
            )
        except Exception as exc:
            return ReadinessCheckItem(
                id="database_connectivity",
                status=ReadinessStatus.FAIL,
                message=f"Database connectivity check failed: {type(exc).__name__}",
                remediation="Verify DATABASE_URL and ensure APP_DATA_DIR is writable.",
                blocks_operations=True,
            )
        finally:
            if owns_session:
                sess.close()

    def _check_encryption_secret(self) -> ReadinessCheckItem:
        key = (settings.ENCRYPTION_KEY or "").strip()
        if not key:
            return ReadinessCheckItem(
                id="encryption_secret",
                status=ReadinessStatus.FAIL,
                message="ENCRYPTION_KEY is not configured.",
                remediation="Generate a Fernet key and set ENCRYPTION_KEY in backend/.env.",
                blocks_operations=True,
            )
        try:
            Fernet(key.encode("utf-8"))
        except Exception:
            return ReadinessCheckItem(
                id="encryption_secret",
                status=ReadinessStatus.FAIL,
                message="ENCRYPTION_KEY is invalid (expected 32-byte urlsafe base64 Fernet key).",
                remediation="Replace ENCRYPTION_KEY in backend/.env with a valid Fernet key.",
                blocks_operations=True,
            )
        return ReadinessCheckItem(
            id="encryption_secret",
            status=ReadinessStatus.PASS,
            message="ENCRYPTION_KEY is configured and valid.",
            blocks_operations=False,
        )

    def _check_auth_secret(self) -> ReadinessCheckItem:
        secret = (settings.AUTH_SECRET_KEY or "").strip()
        enc = (settings.ENCRYPTION_KEY or "").strip()
        if not secret:
            return ReadinessCheckItem(
                id="auth_secret",
                status=ReadinessStatus.FAIL,
                message="AUTH_SECRET_KEY is not configured.",
                remediation="Generate a random 64-char hex secret and set AUTH_SECRET_KEY in backend/.env.",
                blocks_operations=True,
            )
        if enc and secret == enc:
            return ReadinessCheckItem(
                id="auth_secret",
                status=ReadinessStatus.FAIL,
                message="AUTH_SECRET_KEY must not reuse ENCRYPTION_KEY.",
                remediation="Set a distinct AUTH_SECRET_KEY in backend/.env.",
                blocks_operations=True,
            )
        if len(secret) < 32:
            return ReadinessCheckItem(
                id="auth_secret",
                status=ReadinessStatus.FAIL,
                message=f"AUTH_SECRET_KEY is too short ({len(secret)} chars; minimum 32).",
                remediation="Generate a stronger AUTH_SECRET_KEY (>= 32 chars) in backend/.env.",
                blocks_operations=True,
            )
        return ReadinessCheckItem(
            id="auth_secret",
            status=ReadinessStatus.PASS,
            message="AUTH_SECRET_KEY is configured and meets length requirements.",
            blocks_operations=False,
        )

    def _check_vmware_executables(self, inv: HostInventoryResponse) -> ReadinessCheckItem:
        if not inv.vmware.vmrun_path:
            return ReadinessCheckItem(
                id="vmware_executables",
                status=ReadinessStatus.FAIL,
                message="VMware vmrun executable was not found.",
                remediation="Install VMware Workstation Pro or set VMRUN_PATH in backend/.env.",
                blocks_operations=True,
            )
        if not inv.vmware.vdiskmanager_path:
            return ReadinessCheckItem(
                id="vmware_executables",
                status=ReadinessStatus.WARN,
                message="vmrun found, but vmware-vdiskmanager executable was not found.",
                remediation="Set VDISKMANAGER_PATH in backend/.env for disk creation, expansion, and Golden Image capture.",
                blocks_operations=False,
            )
        ver_note = f" (version {inv.vmware.version})" if inv.vmware.version else ""
        return ReadinessCheckItem(
            id="vmware_executables",
            status=ReadinessStatus.PASS,
            message=f"VMware executables detected{ver_note}.",
            blocks_operations=False,
        )

    def _check_vmware_services(self, inv: HostInventoryResponse) -> ReadinessCheckItem:
        if not inv.vmware.installed:
            return ReadinessCheckItem(
                id="vmware_services",
                status=ReadinessStatus.WARN,
                message="VMware services unavailable because VMware Workstation is not installed.",
                remediation="Install VMware Workstation Pro to enable VMware NAT/DHCP services.",
                blocks_operations=False,
            )
        stopped = [s.name for s in inv.vmware.services if s.status != "RUNNING"]
        if stopped:
            return ReadinessCheckItem(
                id="vmware_services",
                status=ReadinessStatus.WARN,
                message=f"Some VMware services are not running: {', '.join(stopped)}.",
                remediation="Start the stopped VMware services in Windows Services (services.msc) for NAT/DHCP networking.",
                blocks_operations=False,
            )
        return ReadinessCheckItem(
            id="vmware_services",
            status=ReadinessStatus.PASS,
            message="All checked VMware host services are running.",
            blocks_operations=False,
        )

    def _check_app_data_directory(self) -> ReadinessCheckItem:
        data_dir = settings.APP_DATA_DIR
        if _is_dir_writable(data_dir):
            return ReadinessCheckItem(
                id="app_data_directory",
                status=ReadinessStatus.PASS,
                message=f"Application data directory is writable ({data_dir}).",
                blocks_operations=False,
            )
        return ReadinessCheckItem(
            id="app_data_directory",
            status=ReadinessStatus.FAIL,
            message=f"Application data directory is missing or not writable ({data_dir}).",
            remediation="Ensure APP_DATA_DIR exists and the service account has write permissions.",
            blocks_operations=True,
        )

    def _check_vm_directories(self) -> ReadinessCheckItem:
        dirs = settings.ALLOWED_VM_DIRECTORIES
        writable = [d for d in dirs if _is_dir_writable(d)]
        if writable:
            return ReadinessCheckItem(
                id="vm_storage_directories",
                status=ReadinessStatus.PASS,
                message=f"{len(writable)}/{len(dirs)} configured VM storage directories are writable.",
                blocks_operations=False,
            )
        existing = [d for d in dirs if d.exists() and d.is_dir()]
        if existing:
            return ReadinessCheckItem(
                id="vm_storage_directories",
                status=ReadinessStatus.FAIL,
                message="Configured VM storage directories exist but are not writable.",
                remediation="Grant write permissions to at least one ALLOWED_VM_DIRECTORIES path.",
                blocks_operations=True,
            )
        return ReadinessCheckItem(
            id="vm_storage_directories",
            status=ReadinessStatus.WARN,
            message="No configured ALLOWED_VM_DIRECTORIES currently exist on disk.",
            remediation="Create the target VM storage directory or update ALLOWED_VM_DIRECTORIES in backend/.env.",
            blocks_operations=False,
        )

    def _check_image_directory(self) -> ReadinessCheckItem:
        img_dir = settings.IMAGE_STORAGE_DIR
        if _is_dir_writable(img_dir):
            return ReadinessCheckItem(
                id="image_storage_directory",
                status=ReadinessStatus.PASS,
                message=f"Golden Image storage directory is writable ({img_dir}).",
                blocks_operations=False,
            )
        if not img_dir.exists():
            return ReadinessCheckItem(
                id="image_storage_directory",
                status=ReadinessStatus.WARN,
                message=f"Golden Image storage directory does not exist yet ({img_dir}).",
                remediation="Create IMAGE_STORAGE_DIR or run an image build to initialize it.",
                blocks_operations=False,
            )
        return ReadinessCheckItem(
            id="image_storage_directory",
            status=ReadinessStatus.FAIL,
            message=f"Golden Image storage directory is not writable ({img_dir}).",
            remediation="Grant write permissions to IMAGE_STORAGE_DIR.",
            blocks_operations=False,
        )

    def _check_iso_directories(self) -> ReadinessCheckItem:
        dirs = settings.ALLOWED_ISO_DIRECTORIES
        readable = [d for d in dirs if d.exists() and d.is_dir() and os.access(d, os.R_OK)]
        if readable:
            return ReadinessCheckItem(
                id="iso_storage_directories",
                status=ReadinessStatus.PASS,
                message=f"{len(readable)}/{len(dirs)} configured ISO directories are accessible.",
                blocks_operations=False,
            )
        return ReadinessCheckItem(
            id="iso_storage_directories",
            status=ReadinessStatus.WARN,
            message="No configured ALLOWED_ISO_DIRECTORIES are currently accessible.",
            remediation="Create an ISO directory or update ALLOWED_ISO_DIRECTORIES in backend/.env.",
            blocks_operations=False,
        )

    def _check_filesystem_permissions(self) -> ReadinessCheckItem:
        if sys.platform.startswith("win"):
            if shutil.which("icacls"):
                return ReadinessCheckItem(
                    id="filesystem_permissions",
                    status=ReadinessStatus.PASS,
                    message="Windows ACL enforcement tool (icacls.exe) is available.",
                    blocks_operations=False,
                )
            return ReadinessCheckItem(
                id="filesystem_permissions",
                status=ReadinessStatus.WARN,
                message="icacls.exe was not found on PATH; Windows ACL hardening may fail.",
                remediation="Ensure C:\\Windows\\System32 is on PATH.",
                blocks_operations=False,
            )
        return ReadinessCheckItem(
            id="filesystem_permissions",
            status=ReadinessStatus.PASS,
            message="POSIX filesystem permission enforcement is available.",
            blocks_operations=False,
        )

    def _check_network_adapters(self, inv: HostInventoryResponse) -> ReadinessCheckItem:
        up_adapters = [a for a in inv.network_adapters if a.status == "UP"]
        if not up_adapters:
            return ReadinessCheckItem(
                id="network_adapters",
                status=ReadinessStatus.WARN,
                message="No active (UP) network adapters were detected.",
                remediation="Verify host network connectivity and VMware VMnet adapters.",
                blocks_operations=False,
            )
        has_eth = any(a.adapter_type == "ethernet" for a in up_adapters)
        has_wifi = any(a.adapter_type == "wifi" for a in up_adapters)
        if has_wifi and not has_eth:
            return ReadinessCheckItem(
                id="network_adapters",
                status=ReadinessStatus.WARN,
                message="Host is connected via Wi-Fi only (no active wired Ethernet adapter detected).",
                remediation="Use NAT networking for automated VM provisioning; Bridged mode over Wi-Fi may be blocked by AP MAC filtering.",
                blocks_operations=False,
            )
        return ReadinessCheckItem(
            id="network_adapters",
            status=ReadinessStatus.PASS,
            message=f"Detected {len(up_adapters)} active network adapter(s).",
            blocks_operations=False,
        )
