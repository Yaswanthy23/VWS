"""
P7.2 — Host Discovery Service & Deployment Readiness Checker Tests (Mocked).
"""

import json
import sys
from unittest.mock import MagicMock, patch

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.core.auth_context import SessionAuthContext
from app.core.config import settings
from app.core.database import init_db
from app.core.exceptions import HypervisorNotFoundError
from app.main import app, lifespan
from app.models.domain import (
    HostInventoryResponse,
    NetworkAdapterInfo,
    ReadinessStatus,
    StorageVolumeInfo,
    VMwareInstallInfo,
    VMwareServiceInfo,
)
from app.services.deployment_readiness_service import DeploymentReadinessService
from app.services.host_discovery_service import (
    HostDiscoveryService,
    _classify_adapter,
    _detect_network_adapters,
    _detect_vmware_info,
)


def test_adapter_classification_wifi_ethernet_vmnet():
    assert _classify_adapter("Wi-Fi", "Intel(R) Dual Band Wireless-AC 8265") == ("wifi", False)
    assert _classify_adapter("Ethernet", "Realtek PCIe GbE Family Controller") == ("ethernet", False)
    assert _classify_adapter("VMware Network Adapter VMnet8", "VMware Virtual Ethernet Adapter for VMnet8") == (
        "vmware_vmnet",
        True,
    )


def test_windows_network_adapter_discovery_mocked(monkeypatch):
    monkeypatch.setattr(sys, "platform", "win32")
    sample = json.dumps([
        {"Name": "Wi-Fi", "Desc": "Intel(R) Dual Band Wireless-AC 8265", "Status": "Up", "IPs": ["192.168.1.59"]},
        {"Name": "VMware Network Adapter VMnet8", "Desc": "VMware Virtual Ethernet Adapter", "Status": "Up", "IPs": "192.168.233.1"},
        {"Name": "Ethernet", "Desc": "Realtek PCIe GbE", "Status": "Disconnected", "IPs": []},
    ])
    with patch("app.services.host_discovery_service._run_subprocess", return_value=sample):
        nics = _detect_network_adapters()
    assert len(nics) == 3
    assert nics[0].adapter_type == "wifi" and nics[0].status == "UP"
    assert nics[1].is_vmware_vmnet is True and nics[1].ipv4_addresses == ["192.168.233.1"]
    assert nics[2].adapter_type == "ethernet" and nics[2].status == "DOWN"


def test_linux_host_discovery_mocked(tmp_path, monkeypatch):
    monkeypatch.setattr(sys, "platform", "linux")
    with (
        patch("app.services.host_discovery_service._detect_os_info", return_value=("Linux", "24.04", "Ubuntu 24.04 LTS", "x86_64", "vws-linux")),
        patch("app.services.host_discovery_service._detect_cpu_info", return_value=("AMD EPYC", 4, 8, None)),
        patch("app.services.host_discovery_service.get_host_memory_mb", return_value=(16384, 8192)),
        patch("app.services.host_discovery_service._detect_storage_volumes", return_value=[
            StorageVolumeInfo(mount="/", filesystem="ext4", total_gb=100.0, free_gb=60.0, used_percent=40.0)
        ]),
        patch("app.services.host_discovery_service._detect_vmware_info", return_value=VMwareInstallInfo(
            installed=True, install_dir="/usr/bin", version="17.6.0", vmrun_path="/usr/bin/vmrun",
            vdiskmanager_path="/usr/bin/vmware-vdiskmanager",
            services=[VMwareServiceInfo(name="vmware", display_name="VMware Service", status="RUNNING")],
        )),
        patch("app.services.host_discovery_service._detect_network_adapters", return_value=[
            NetworkAdapterInfo(name="eth0", description="eth0", adapter_type="ethernet", status="UP", is_vmware_vmnet=False)
        ]),
    ):
        inv = HostDiscoveryService().collect_inventory()

    assert inv.os_name == "Linux"
    assert inv.hostname == "vws-linux"
    assert inv.cpu_physical_cores == 4
    assert inv.memory_utilization_percent == 50.0
    assert inv.vmware.installed is True


def test_missing_vmware_and_services_detection(monkeypatch):
    monkeypatch.setattr(sys, "platform", "win32")
    with (
        patch("app.services.host_discovery_service.locate_vmrun", side_effect=HypervisorNotFoundError("not found")),
        patch("app.services.host_discovery_service.locate_vdiskmanager", side_effect=HypervisorNotFoundError("not found")),
        patch("app.services.host_discovery_service._query_windows_service_status", return_value="NOT_INSTALLED"),
    ):
        info = _detect_vmware_info()
    assert info.installed is False
    assert info.vmrun_path is None
    assert all(s.status == "NOT_INSTALLED" for s in info.services)


def test_readiness_checks_missing_secrets_vmware_and_storage(tmp_path, monkeypatch):
    db_file = tmp_path / "rdy.db"
    engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
    init_db(target_engine=engine)
    Sess = sessionmaker(bind=engine)
    db = Sess()

    monkeypatch.setattr(settings, "ENCRYPTION_KEY", "")
    monkeypatch.setattr(settings, "AUTH_SECRET_KEY", "")
    monkeypatch.setattr(settings, "APP_DATA_DIR", tmp_path)
    monkeypatch.setattr(settings, "ALLOWED_VM_DIRECTORIES", [tmp_path / "missing_vm_dir"])
    monkeypatch.setattr(settings, "IMAGE_STORAGE_DIR", tmp_path / "missing_img_dir")
    monkeypatch.setattr(settings, "ALLOWED_ISO_DIRECTORIES", [tmp_path / "missing_iso_dir"])

    inv = HostDiscoveryService().collect_inventory() if False else HostInventoryResponse(
        os_name="Windows",
        os_version="24H2",
        architecture="AMD64",
        hostname="test-host",
        cpu_logical_processors=8,
        memory_total_mb=16384,
        memory_available_mb=8192,
        memory_utilization_percent=50.0,
        storage_volumes=[],
        vmware=VMwareInstallInfo(installed=False, services=[]),
        network_adapters=[
            NetworkAdapterInfo(name="Wi-Fi", description="Wireless", adapter_type="wifi", status="UP")
        ],
        collected_at="2026-12-15T00:00:00Z",
    )

    svc = DeploymentReadinessService()
    report = svc.evaluate(db=db, inventory=inv)
    by_id = {c.id: c for c in report.checks}

    assert report.overall_status == ReadinessStatus.FAIL
    assert report.can_run_vm_operations is False
    assert by_id["database_connectivity"].status == ReadinessStatus.PASS
    assert by_id["encryption_secret"].status == ReadinessStatus.FAIL
    assert by_id["auth_secret"].status == ReadinessStatus.FAIL
    assert by_id["vmware_executables"].status == ReadinessStatus.FAIL
    assert by_id["vmware_services"].status == ReadinessStatus.WARN
    assert by_id["network_adapters"].status == ReadinessStatus.WARN
    db.close()


def test_readiness_passes_and_redacts_secrets(tmp_path, monkeypatch):
    db_file = tmp_path / "ok.db"
    engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
    init_db(target_engine=engine)
    db = sessionmaker(bind=engine)()

    vm_dir = tmp_path / "vms"
    img_dir = tmp_path / "imgs"
    iso_dir = tmp_path / "isos"
    vm_dir.mkdir()
    img_dir.mkdir()
    iso_dir.mkdir()

    enc_key = Fernet.generate_key().decode("utf-8")
    auth_key = "a" * 64
    monkeypatch.setattr(settings, "ENCRYPTION_KEY", enc_key)
    monkeypatch.setattr(settings, "AUTH_SECRET_KEY", auth_key)
    monkeypatch.setattr(settings, "APP_DATA_DIR", tmp_path)
    monkeypatch.setattr(settings, "ALLOWED_VM_DIRECTORIES", [vm_dir])
    monkeypatch.setattr(settings, "IMAGE_STORAGE_DIR", img_dir)
    monkeypatch.setattr(settings, "ALLOWED_ISO_DIRECTORIES", [iso_dir])

    inv = HostInventoryResponse(
        os_name="Windows",
        os_version="24H2",
        architecture="AMD64",
        hostname="prod-host",
        cpu_logical_processors=8,
        memory_total_mb=16384,
        memory_available_mb=8192,
        memory_utilization_percent=50.0,
        storage_volumes=[],
        vmware=VMwareInstallInfo(
            installed=True,
            install_dir="C:\\VMware",
            version="17.6.0",
            vmrun_path="C:\\VMware\\vmrun.exe",
            vdiskmanager_path="C:\\VMware\\vmware-vdiskmanager.exe",
            services=[VMwareServiceInfo(name="VMnetDHCP", display_name="VMware DHCP", status="RUNNING")],
        ),
        network_adapters=[
            NetworkAdapterInfo(name="Ethernet", description="GbE", adapter_type="ethernet", status="UP")
        ],
        collected_at="2026-12-15T00:00:00Z",
    )

    report = DeploymentReadinessService().evaluate(db=db, inventory=inv)
    assert report.overall_status == ReadinessStatus.PASS
    assert report.can_run_vm_operations is True
    serialized = report.model_dump_json()
    assert enc_key not in serialized
    assert auth_key not in serialized
    db.close()


def test_system_api_rbac_and_secret_redaction(monkeypatch):
    from app.api.deps import get_current_session_user

    client = TestClient(app)

    # 1. Unauthenticated -> 401
    assert client.get("/api/v1/system/host-inventory").status_code == 401
    assert client.get("/api/v1/system/readiness").status_code == 401

    # 2. Operator -> 403
    app.dependency_overrides[get_current_session_user] = lambda: SessionAuthContext(
        user=MagicMock(id=2, username="op", role="operator", is_active=True),
        session=MagicMock(),
        token_claims={},
        permissions={"vm:read", "vm:control"},
    )
    try:
        assert client.get("/api/v1/system/host-inventory").status_code == 403
        assert client.get("/api/v1/system/readiness").status_code == 403
    finally:
        app.dependency_overrides.clear()

    # 3. Admin -> 200 and no secrets leaked
    enc_key = Fernet.generate_key().decode("utf-8")
    auth_key = "b" * 64
    monkeypatch.setattr(settings, "ENCRYPTION_KEY", enc_key)
    monkeypatch.setattr(settings, "AUTH_SECRET_KEY", auth_key)
    app.dependency_overrides[get_current_session_user] = lambda: SessionAuthContext(
        user=MagicMock(id=1, username="admin", role="admin", is_active=True),
        session=MagicMock(),
        token_claims={},
        permissions={"*"},
    )
    try:
        r_inv = client.get("/api/v1/system/host-inventory")
        r_rdy = client.get("/api/v1/system/readiness")
        assert r_inv.status_code == 200
        assert r_rdy.status_code == 200
        assert enc_key not in r_rdy.text
        assert auth_key not in r_rdy.text
    finally:
        app.dependency_overrides.clear()


@pytest.mark.asyncio
async def test_startup_succeeds_without_vmware_and_disables_workers(monkeypatch):
    monkeypatch.setattr(settings, "INITIAL_ADMIN_USERNAME", None)
    monkeypatch.setattr(settings, "INITIAL_ADMIN_PASSWORD", None)
    with (
        patch("app.main.init_db"),
        patch("app.services.worker_runtime.initialize_worker_runtime", side_effect=HypervisorNotFoundError("missing vmrun")),
        patch("app.services.worker_runtime.recover_worker_runtime") as mock_recover,
        patch("app.services.worker_runtime.shutdown_worker_runtime"),
    ):
        async with lifespan(app):
            mock_recover.assert_not_called()
