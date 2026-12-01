import logging
from pathlib import Path
import pytest

from app.core.config import settings
from app.models.orm import AuditLogRecord, VMCredentialRecord, VMInstallationRecord, VMRecord
from app.services.credential_service import CredentialService
from tests.test_dual_iso_and_boot import _create_synthetic_ubuntu_iso


def _setup_iso_env(tmp_path, monkeypatch):
    iso_dir = tmp_path / "isos"
    cache_dir = iso_dir / ".autoinstall_cache"
    iso_dir.mkdir(parents=True, exist_ok=True)
    ubuntu_iso = iso_dir / "ubuntu-24.04.4-live-server-amd64.iso"
    _create_synthetic_ubuntu_iso(ubuntu_iso, include_uefi=True)

    monkeypatch.setattr(settings, "ALLOWED_ISO_DIRECTORIES", [iso_dir.resolve()])
    monkeypatch.setattr(settings, "AUTOINSTALL_ISO_CACHE_DIR", cache_dir.resolve())
    return iso_dir, cache_dir, ubuntu_iso


def test_ubuntu_autoinstall_provisioning_end_to_end(
    client, test_db_session, sample_storage, tmp_path, monkeypatch, caplog
):
    _, cache_dir, ubuntu_iso = _setup_iso_env(tmp_path, monkeypatch)
    secret_pw = "SuperSecret_Ubuntu24!"

    with caplog.at_level(logging.DEBUG):
        resp = client.post(
            "/api/v1/vms/provision",
            json={
                "name": "ubuntu-auto-01",
                "description": "Automated Ubuntu test",
                "guest_os": "ubuntu-64",
                "storage_directory": str(sample_storage),
                "cpus": 2,
                "memory_mb": 2048,
                "disk_gb": 10,
                "network_mode": "bridged",
                "iso_path": str(ubuntu_iso),
                "start_after_creation": False,
                "autoinstall": {
                    "enabled": True,
                    "real_name": "Ubuntu Admin",
                    "hostname": "ubuntu-auto-01",
                    "username": "ubuntu",
                    "password": secret_pw,
                },
            },
        )

    assert resp.status_code == 201, resp.text
    data = resp.json()

    # API response must never contain plaintext password or hash
    resp_text = resp.text
    assert secret_pw not in resp_text
    assert "$6$" not in resp_text
    assert secret_pw not in caplog.text
    assert "$6$" not in caplog.text

    vm = data["vm"]
    assert vm["name"] == "ubuntu-auto-01"
    assert vm["status"] == "stopped"
    assert data["installation"]["status"] == "INSTALLATION_PENDING"
    assert data["installation"]["hostname"] == "ubuntu-auto-01"
    assert data["installation"]["username"] == "ubuntu"

    # Verify DB records
    vm_rec = test_db_session.query(VMRecord).filter_by(id=vm["id"]).one()
    inst_rec = test_db_session.query(VMInstallationRecord).filter_by(vm_id=vm["id"]).one()
    cred_rec = test_db_session.query(VMCredentialRecord).filter_by(vm_id=vm["id"]).one()
    assert inst_rec.status == "INSTALLATION_PENDING"
    assert vm_rec.status == "stopped"

    # Encrypted credential decrypts to original password
    decrypted = CredentialService(test_db_session).get_decrypted_credentials(vm["id"])
    assert decrypted["secret"] == secret_pw
    assert cred_rec.encrypted_secret != secret_pw

    # Verify dual ISO VMX & preserved bridged networking
    vmx_path = Path(vm["vmx_path"])
    vmx_text = vmx_path.read_text(encoding="utf-8")
    assert 'ethernet0.connectionType = "bridged"' in vmx_text
    assert 'ide1:0.present = "TRUE"' in vmx_text
    assert 'ide1:1.present = "TRUE"' in vmx_text
    assert 'seed.iso"' in vmx_text
    assert 'bios.bootOrder = "cdrom,hdd"' in vmx_text
    assert str(cache_dir.resolve()) in vmx_text
    assert (vmx_path.parent / "seed.iso").exists()

    # Audit log must never contain plaintext password
    audit_rows = test_db_session.query(AuditLogRecord).all()
    for row in audit_rows:
        assert secret_pw not in (row.details or "")
        assert secret_pw not in (row.error_message or "")


def test_ordinary_vm_provisioning_backward_compatible(client, test_db_session, sample_storage, tmp_path, monkeypatch):
    _, _, ubuntu_iso = _setup_iso_env(tmp_path, monkeypatch)
    resp = client.post(
        "/api/v1/vms/provision",
        json={
            "name": "ordinary-vm-01",
            "guest_os": "ubuntu-64",
            "storage_directory": str(sample_storage),
            "cpus": 2,
            "memory_mb": 2048,
            "disk_gb": 10,
            "network_mode": "nat",
            "iso_path": str(ubuntu_iso),
            "start_after_creation": False,
        },
    )
    assert resp.status_code == 201
    data = resp.json()
    assert data["installation"] is None
    vmx_text = Path(data["vm"]["vmx_path"]).read_text(encoding="utf-8")
    assert "ide1:1" not in vmx_text
    assert not (Path(data["vm"]["vmx_path"]).parent / "seed.iso").exists()
    assert test_db_session.query(VMInstallationRecord).count() == 0


def test_autoinstall_rejects_invalid_configs_and_path_traversal(client, sample_storage, tmp_path, monkeypatch):
    _, _, ubuntu_iso = _setup_iso_env(tmp_path, monkeypatch)

    # 1. Non-Ubuntu OS rejected
    r1 = client.post(
        "/api/v1/vms/provision",
        json={
            "name": "bad-os-auto",
            "guest_os": "debian12-64",
            "storage_directory": str(sample_storage),
            "cpus": 2,
            "memory_mb": 2048,
            "disk_gb": 10,
            "network_mode": "nat",
            "iso_path": str(ubuntu_iso),
            "autoinstall": {
                "enabled": True,
                "real_name": "Admin",
                "hostname": "debian-box",
                "username": "adminuser",
                "password": "Password123!",
            },
        },
    )
    assert r1.status_code == 400

    # 2. Missing ISO rejected
    r2 = client.post(
        "/api/v1/vms/provision",
        json={
            "name": "no-iso-auto",
            "guest_os": "ubuntu-64",
            "storage_directory": str(sample_storage),
            "cpus": 2,
            "memory_mb": 2048,
            "disk_gb": 10,
            "network_mode": "nat",
            "iso_path": None,
            "autoinstall": {
                "enabled": True,
                "real_name": "Admin",
                "hostname": "ubuntu-box",
                "username": "ubuntu",
                "password": "Password123!",
            },
        },
    )
    assert r2.status_code == 400

    # 3. Invalid hostname rejected
    r3 = client.post(
        "/api/v1/vms/provision",
        json={
            "name": "bad-host-auto",
            "guest_os": "ubuntu-64",
            "storage_directory": str(sample_storage),
            "cpus": 2,
            "memory_mb": 2048,
            "disk_gb": 10,
            "network_mode": "nat",
            "iso_path": str(ubuntu_iso),
            "autoinstall": {
                "enabled": True,
                "real_name": "Admin",
                "hostname": "bad.host!",
                "username": "ubuntu",
                "password": "Password123!",
            },
        },
    )
    assert r3.status_code == 400

    # 4. Path traversal in iso_path rejected
    r4 = client.post(
        "/api/v1/vms/provision",
        json={
            "name": "traversal-auto",
            "guest_os": "ubuntu-64",
            "storage_directory": str(sample_storage),
            "cpus": 2,
            "memory_mb": 2048,
            "disk_gb": 10,
            "network_mode": "nat",
            "iso_path": str(ubuntu_iso.parent / ".." / "outside.iso"),
            "autoinstall": {
                "enabled": True,
                "real_name": "Admin",
                "hostname": "ubuntu-box",
                "username": "ubuntu",
                "password": "Password123!",
            },
        },
    )
    assert r4.status_code == 403


def test_autoinstall_rollback_preserves_shared_iso_cache(
    client, test_db_session, sample_storage, tmp_path, monkeypatch
):
    _, cache_dir, ubuntu_iso = _setup_iso_env(tmp_path, monkeypatch)

    def boom_generate_vmx(*args, **kwargs):
        raise RuntimeError("Simulated VMX write failure")

    monkeypatch.setattr("app.services.provisioning_service.generate_vmx_content", boom_generate_vmx)

    with pytest.raises(RuntimeError, match="Simulated VMX write failure"):
        client.post(
            "/api/v1/vms/provision",
            json={
                "name": "rollback-auto-vm",
                "guest_os": "ubuntu-64",
                "storage_directory": str(sample_storage),
                "cpus": 2,
                "memory_mb": 2048,
                "disk_gb": 10,
                "network_mode": "nat",
                "iso_path": str(ubuntu_iso),
                "autoinstall": {
                    "enabled": True,
                    "real_name": "Admin",
                    "hostname": "rollback-vm",
                    "username": "ubuntu",
                    "password": "Password123!",
                },
            },
        )

    # Newly created VM directory and DB records must be rolled back
    assert not (sample_storage / "rollback-auto-vm").exists()
    assert test_db_session.query(VMRecord).filter_by(name="rollback-auto-vm").count() == 0
    assert test_db_session.query(VMInstallationRecord).count() == 0
    assert test_db_session.query(VMCredentialRecord).count() == 0

    # Shared cached Autoinstall ISO must remain intact!
    cached_files = list(cache_dir.glob("*-autoinstall-*.iso"))
    assert len(cached_files) == 1
