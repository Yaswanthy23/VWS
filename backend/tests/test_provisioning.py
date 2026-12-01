from pathlib import Path
import pytest

from app.core.config import settings
from app.core.exceptions import HypervisorExecutionError
from app.models.domain import AuditStatus, VMStatus
from app.models.orm import AuditLogRecord, VMRecord


def test_host_info_requires_admin(client, anonymous_client, operator_auth, viewer_auth, monkeypatch, tmp_path):
    iso_dir = tmp_path / "isos"
    iso_dir.mkdir()
    sample_iso = iso_dir / "ubuntu-24.04.iso"
    sample_iso.write_bytes(b"MOCK_ISO")
    monkeypatch.setattr(settings, "ALLOWED_ISO_DIRECTORIES", [iso_dir.resolve()])

    # Anonymous -> 401
    assert anonymous_client.get("/api/v1/vms/provision/host-info").status_code == 401
    # Viewer -> 403
    assert anonymous_client.get("/api/v1/vms/provision/host-info", headers=viewer_auth["headers"]).status_code == 403
    # Operator -> 403
    assert anonymous_client.get("/api/v1/vms/provision/host-info", headers=operator_auth["headers"]).status_code == 403

    # Admin -> 200
    resp = client.get("/api/v1/vms/provision/host-info")
    assert resp.status_code == 200
    data = resp.json()
    assert data["cpu_count"] >= 1
    assert data["max_safe_cpus"] >= 1
    assert data["total_memory_mb"] >= 512
    assert data["max_safe_memory_mb"] >= 128
    assert len(data["storage_directories"]) >= 1
    assert set(data["supported_network_types"]) == {"nat", "bridged", "hostonly"}

    os_ids = [os_item["id"] for os_item in data["supported_guest_os"]]
    assert "ubuntu-64" in os_ids
    assert "debian12-64" in os_ids
    assert "windows11-64" not in os_ids

    iso_names = [iso["filename"] for iso in data["available_isos"]]
    assert "ubuntu-24.04.iso" in iso_names


def test_provision_vm_authorization(anonymous_client, operator_auth, viewer_auth, sample_storage):
    payload = {
        "name": "AuthTestVM",
        "guest_os": "ubuntu-64",
        "storage_directory": str(sample_storage),
        "cpus": 1,
        "memory_mb": 512,
        "disk_gb": 5,
        "network_mode": "nat",
    }
    assert anonymous_client.post("/api/v1/vms/provision", json=payload).status_code == 401
    assert anonymous_client.post("/api/v1/vms/provision", json=payload, headers=viewer_auth["headers"]).status_code == 403
    assert anonymous_client.post("/api/v1/vms/provision", json=payload, headers=operator_auth["headers"]).status_code == 403


def test_provision_vm_success_with_iso_and_autostart(
    client, test_db_session, mock_driver, sample_storage, monkeypatch, tmp_path
):
    iso_dir = tmp_path / "isos"
    iso_dir.mkdir()
    iso_file = iso_dir / "debian-12.iso"
    iso_file.write_bytes(b"ISO_DATA")
    monkeypatch.setattr(settings, "ALLOWED_ISO_DIRECTORIES", [iso_dir.resolve()])

    payload = {
        "name": "WebApp Node 01",
        "description": "Debian test server",
        "guest_os": "debian12-64",
        "storage_directory": str(sample_storage),
        "cpus": 1,
        "memory_mb": 512,
        "disk_gb": 2,
        "network_mode": "bridged",
        "iso_path": str(iso_file),
        "start_after_creation": True,
    }

    resp = client.post("/api/v1/vms/provision", json=payload)
    assert resp.status_code == 201
    data = resp.json()

    assert data["started"] is True
    assert data["start_error"] is None
    vm = data["vm"]
    assert vm["name"] == "WebApp Node 01"
    assert vm["guest_os"] == "debian12-64"
    assert vm["cpus"] == 1
    assert vm["memory_mb"] == 512
    assert vm["status"] == VMStatus.RUNNING.value

    vmx_path = Path(vm["vmx_path"])
    assert vmx_path.exists()
    vmx_text = vmx_path.read_text(encoding="utf-8")
    assert 'displayName = "WebApp Node 01"' in vmx_text
    assert 'guestOS = "debian12-64"' in vmx_text
    assert 'ethernet0.connectionType = "bridged"' in vmx_text
    assert str(iso_file.resolve()) in vmx_text

    # Verify sparse growable disk (-t 0) was requested
    assert len(mock_driver.created_disks) == 1
    assert mock_driver.created_disks[0]["disk_type"] == 0
    assert mock_driver.created_disks[0]["size_gb"] == 2

    # Verify appears in inventory
    inv_resp = client.get("/api/v1/vms")
    assert inv_resp.status_code == 200
    assert any(item["id"] == vm["id"] for item in inv_resp.json())

    # Verify audit log entry
    audit = test_db_session.query(AuditLogRecord).filter_by(action="PROVISION", vm_id=vm["id"]).first()
    assert audit is not None
    assert audit.status == AuditStatus.SUCCESS.value


def test_provision_vm_rejects_unsafe_paths_and_windows11(client, sample_storage, tmp_path):
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()
    outside_iso = tmp_path / "outside.iso"
    outside_iso.write_bytes(b"ISO")

    # Path outside allowed storage
    r1 = client.post("/api/v1/vms/provision", json={
        "name": "BadStorageVM",
        "guest_os": "ubuntu-64",
        "storage_directory": str(outside_dir),
        "cpus": 1,
        "memory_mb": 512,
        "disk_gb": 2,
        "network_mode": "nat",
    })
    assert r1.status_code == 403

    # ISO outside allowed ISO dirs
    r2 = client.post("/api/v1/vms/provision", json={
        "name": "BadIsoVM",
        "guest_os": "ubuntu-64",
        "storage_directory": str(sample_storage),
        "cpus": 1,
        "memory_mb": 512,
        "disk_gb": 2,
        "network_mode": "nat",
        "iso_path": str(outside_iso),
    })
    assert r2.status_code == 403

    # Windows 11 rejected
    r3 = client.post("/api/v1/vms/provision", json={
        "name": "Win11VM",
        "guest_os": "windows11-64",
        "storage_directory": str(sample_storage),
        "cpus": 1,
        "memory_mb": 512,
        "disk_gb": 2,
        "network_mode": "nat",
    })
    assert r3.status_code == 400

    # Path traversal in name
    r4 = client.post("/api/v1/vms/provision", json={
        "name": "../EscapeVM",
        "guest_os": "ubuntu-64",
        "storage_directory": str(sample_storage),
        "cpus": 1,
        "memory_mb": 512,
        "disk_gb": 2,
        "network_mode": "nat",
    })
    assert r4.status_code == 400


def test_provision_vm_prevents_duplicates_and_preserves_existing_dir(client, sample_storage):
    # Pre-existing directory on disk must NOT be deleted on conflict
    existing_dir = sample_storage / "PreExistingVM"
    existing_dir.mkdir()
    sentinel = existing_dir / "keep.txt"
    sentinel.write_text("do not delete")

    r_conflict = client.post("/api/v1/vms/provision", json={
        "name": "PreExistingVM",
        "guest_os": "ubuntu-64",
        "storage_directory": str(sample_storage),
        "cpus": 1,
        "memory_mb": 512,
        "disk_gb": 2,
        "network_mode": "nat",
    })
    assert r_conflict.status_code == 409
    assert sentinel.exists()


def test_provision_vm_rollback_on_disk_failure(client, test_db_session, mock_driver, sample_storage):
    async def failing_create_disk(*args, **kwargs):
        raise HypervisorExecutionError("Simulated vdiskmanager crash")

    mock_driver.create_disk = failing_create_disk

    resp = client.post("/api/v1/vms/provision", json={
        "name": "RollbackTestVM",
        "guest_os": "ubuntu-64",
        "storage_directory": str(sample_storage),
        "cpus": 1,
        "memory_mb": 512,
        "disk_gb": 2,
        "network_mode": "nat",
    })
    assert resp.status_code == 502

    # Directory created during failed provisioning must be cleaned up
    assert not (sample_storage / "RollbackTestVM").exists()

    # No partial VM record in SQLite
    assert test_db_session.query(VMRecord).filter_by(name="RollbackTestVM").first() is None

    # Audit log must record FAILED
    audit = test_db_session.query(AuditLogRecord).filter_by(action="PROVISION", vm_name="RollbackTestVM").first()
    assert audit is not None
    assert audit.status == AuditStatus.FAILED.value
    assert "Simulated vdiskmanager crash" in (audit.error_message or "")
