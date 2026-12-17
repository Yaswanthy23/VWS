"""
P6.4-A — Golden Image Based VM Provisioning Backend Tests (Mocked VMware/SSH).
Tests image validation, checksum verification, independent VMDK cloning,
disk expansion, VMX generation, unique cloud-init seed ISOs, orchestrator
cloud-init readiness verification, storage byte tracking, failure rollback,
restart recovery, and audit logging.
"""

import hashlib
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.core.config import settings
from app.core.database import init_db
from app.core.exceptions import ConflictError, NotFoundError, ValidationError
from app.models.domain import (
    CloudInitProvisionConfig,
    ImageStatus,
    ImageValidationStatus,
    InstallationStatus,
    NetworkMode,
    ProvisionVMRequest,
    VMStatus,
)
from app.models.orm import AuditLogRecord, MachineImageRecord, VMInstallationRecord, VMRecord
from app.services.installation_orchestrator import InstallationOrchestrator
from app.services.installation_worker import installation_worker
from app.services.provisioning_service import VMProvisioningService


def _make_sparse_vmdk_bytes() -> bytes:
    header = (
        b"KDMV"
        + b"\x00" * 508
        + b'# Disk DescriptorFile\nversion=1\nencoding="windows-1252"\n'
        b'CID=0e0bac0e\nparentCID=ffffffff\ncreateType="monolithicSparse"\n'
        b'RW 41943040 SPARSE "base.vmdk"\n'
    )
    return header.ljust(2048, b"\x00")


def _setup_env(tmp_path: Path, monkeypatch):
    db_file = tmp_path / "p64a.db"
    engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
    init_db(target_engine=engine)
    TestSession = sessionmaker(autocommit=False, autoflush=False, bind=engine)

    vm_root = tmp_path / "vms_storage"
    img_root = tmp_path / "images_storage"
    vm_root.mkdir()
    img_root.mkdir()

    monkeypatch.setattr(settings, "ALLOWED_VM_DIRECTORIES", [vm_root])
    monkeypatch.setattr(settings, "ALLOWED_IMAGE_DIRECTORIES", [img_root])
    monkeypatch.setattr(settings, "IMAGE_STORAGE_DIR", img_root)
    monkeypatch.setattr("app.services.provisioning_service.get_disk_usage_gb", lambda _: (150.0, 100.0, True))

    img_dir = img_root / "ubuntu-24.04-minimal" / "v1.0.0"
    img_dir.mkdir(parents=True)
    src_vmdk = img_dir / "ubuntu-24.04-minimal-v1.0.0.vmdk"
    raw = _make_sparse_vmdk_bytes()
    src_vmdk.write_bytes(raw)
    sha = hashlib.sha256(raw).hexdigest()

    db = TestSession()
    img = MachineImageRecord(
        name="ubuntu-24.04-minimal",
        description="Clean Ubuntu 24.04",
        os_type="ubuntu-64",
        os_version="24.04",
        image_version="1.0.0",
        disk_path=str(src_vmdk),
        disk_format="monolithicSparse",
        disk_controller="lsilogic",
        firmware_type="bios",
        virtual_disk_size=20,
        physical_disk_size=len(raw),
        checksum_sha256=sha,
        status=ImageStatus.AVAILABLE.value,
        validation_status=ImageValidationStatus.PASSED.value,
    )
    db.add(img)
    db.commit()
    db.refresh(img)
    return TestSession, db, vm_root, img_root, src_vmdk, img


def _make_mock_driver(expand_side_effect=None):
    driver = MagicMock()
    driver.get_host_resources = AsyncMock(
        return_value={"total_cpu_threads": 8, "total_memory_mb": 16384, "free_disk_gb": 100.0}
    )

    async def fake_clone(source_vmdk: Path, dest_vmdk: Path, timeout=None):
        dest_vmdk.parent.mkdir(parents=True, exist_ok=True)
        dest_vmdk.write_bytes(_make_sparse_vmdk_bytes())
        return {
            "dest_path": str(dest_vmdk),
            "disk_format": "monolithicSparse",
            "virtual_size_gb": 20,
            "physical_size_bytes": dest_vmdk.stat().st_size,
            "independent": True,
        }

    driver.clone_disk_independent = AsyncMock(side_effect=fake_clone)
    driver.expand_disk = AsyncMock(side_effect=expand_side_effect)
    driver.start = AsyncMock()
    driver.stop = AsyncMock()
    driver.list_running_vms = AsyncMock(return_value=[])
    driver.get_vm_status = AsyncMock(return_value=VMStatus.STOPPED)
    return driver


class TestGoldenImageProvisioning:
    @pytest.mark.asyncio
    async def test_rejects_unavailable_or_corrupted_source_image(self, tmp_path, monkeypatch):
        TestSession, db, vm_root, _, src_vmdk, img = _setup_env(tmp_path, monkeypatch)
        svc = VMProvisioningService(driver=_make_mock_driver())
        req = ProvisionVMRequest(
            name="bad-img-vm",
            guest_os="ubuntu-64",
            storage_directory=str(vm_root),
            cpus=2,
            memory_mb=2048,
            disk_gb=20,
            source_image_id=img.id,
            cloud_init=CloudInitProvisionConfig(hostname="bad-img", username="ubuntu", password="SecretPassword123!"),
        )

        # 1. Missing image
        req_missing = req.model_copy(update={"source_image_id": 9999})
        with pytest.raises(NotFoundError):
            await svc.provision_vm(db=db, req=req_missing)

        # 2. Non-AVAILABLE image
        img.status = ImageStatus.FAILED.value
        db.commit()
        with pytest.raises(ConflictError, match="AVAILABLE"):
            await svc.provision_vm(db=db, req=req)

        # 3. Corrupted checksum
        img.status = ImageStatus.AVAILABLE.value
        img.checksum_sha256 = "0" * 64
        db.commit()
        with pytest.raises(ConflictError, match="SHA-256"):
            await svc.provision_vm(db=db, req=req)

        assert not (vm_root / "bad-img-vm").exists()
        db.close()

    @pytest.mark.asyncio
    @pytest.mark.parametrize("network_mode", [NetworkMode.NAT, NetworkMode.BRIDGED])
    async def test_clones_expands_generates_vmx_and_unique_cloud_init(self, tmp_path, monkeypatch, network_mode):
        TestSession, db, vm_root, _, src_vmdk, img = _setup_env(tmp_path, monkeypatch)
        orig_sha = hashlib.sha256(src_vmdk.read_bytes()).hexdigest()
        driver = _make_mock_driver()
        svc = VMProvisioningService(driver=driver)

        req = ProvisionVMRequest(
            name=f"app-{network_mode.value}-1",
            guest_os="ubuntu-64",
            storage_directory=str(vm_root),
            cpus=2,
            memory_mb=2048,
            disk_gb=30,
            network_mode=network_mode,
            source_image_id=img.id,
            start_after_creation=False,
            cloud_init=CloudInitProvisionConfig(
                hostname=f"app-{network_mode.value}-1",
                username="ubuntu",
                password="StrongPassword123!",
            ),
        )
        res = await svc.provision_vm(db=db, req=req, user_id="1", client_ip="127.0.0.1")

        # Independent clone + expansion invoked; source image untouched
        assert driver.clone_disk_independent.await_count == 1
        assert driver.expand_disk.await_count == 1
        assert hashlib.sha256(src_vmdk.read_bytes()).hexdigest() == orig_sha

        # VMX checks
        vmx_path = Path(res.vm.vmx_path)
        vmx_txt = vmx_path.read_text(encoding="utf-8")
        assert f'ethernet0.connectionType = "{network_mode.value}"' in vmx_txt
        assert 'uuid.action = "create"' in vmx_txt
        assert 'ide1:0.present = "TRUE"' in vmx_txt
        assert "seed.iso" in vmx_txt
        assert "ide1:1" not in vmx_txt
        assert 'bios.bootOrder = "hdd,cdrom"' in vmx_txt
        assert str(src_vmdk) not in vmx_txt

        # DB lineage, storage measurements, and audit checks
        assert res.vm.source_image_id == img.id
        assert res.installation is not None
        assert res.installation.source_vmdk_bytes == len(_make_sparse_vmdk_bytes())
        assert res.installation.clone_initial_bytes == len(_make_sparse_vmdk_bytes())
        assert (vm_root / f"app-{network_mode.value}-1" / "seed.iso").exists()

        audit_prov = db.query(AuditLogRecord).filter_by(action="PROVISION").order_by(AuditLogRecord.id.desc()).first()
        assert audit_prov is not None and f"source_image_id={img.id}" in (audit_prov.details or "")
        audit_clone = db.query(AuditLogRecord).filter_by(action="image_clone_disk").order_by(AuditLogRecord.id.desc()).first()
        assert audit_clone is not None and audit_clone.status == "success"

        # Second VM gets unique instance-id
        req2 = req.model_copy(
            update={
                "name": f"app-{network_mode.value}-2",
                "cloud_init": CloudInitProvisionConfig(
                    hostname=f"app-{network_mode.value}-2",
                    username="ubuntu",
                    password="StrongPassword456!",
                ),
            }
        )
        res2 = await svc.provision_vm(db=db, req=req2, user_id="1", client_ip="127.0.0.1")
        assert res2.installation.instance_id != res.installation.instance_id
        db.close()

    @pytest.mark.asyncio
    async def test_failure_during_provisioning_rolls_back_and_preserves_source_image(self, tmp_path, monkeypatch):
        TestSession, db, vm_root, _, src_vmdk, img = _setup_env(tmp_path, monkeypatch)
        driver = _make_mock_driver(expand_side_effect=RuntimeError("expand failed"))
        svc = VMProvisioningService(driver=driver)

        req = ProvisionVMRequest(
            name="fail-expand-vm",
            guest_os="ubuntu-64",
            storage_directory=str(vm_root),
            cpus=2,
            memory_mb=2048,
            disk_gb=25,
            source_image_id=img.id,
            cloud_init=CloudInitProvisionConfig(hostname="fail-expand", username="ubuntu", password="StrongPassword123!"),
        )
        with pytest.raises(RuntimeError, match="expand failed"):
            await svc.provision_vm(db=db, req=req, user_id="1")

        assert not (vm_root / "fail-expand-vm").exists()
        assert db.query(VMRecord).filter_by(name="fail-expand-vm").first() is None
        assert src_vmdk.exists()
        db.close()

    @pytest.mark.asyncio
    async def test_orchestrator_cloud_init_boot_verification_and_restart_recovery(self, tmp_path, monkeypatch):
        TestSession, db, vm_root, _, src_vmdk, img = _setup_env(tmp_path, monkeypatch)
        monkeypatch.setattr("app.services.installation_orchestrator.SessionLocal", TestSession)
        monkeypatch.setattr("app.services.installation_worker.SessionLocal", TestSession)

        driver = _make_mock_driver()
        svc = VMProvisioningService(driver=driver)
        req = ProvisionVMRequest(
            name="ci-verify-vm",
            guest_os="ubuntu-64",
            storage_directory=str(vm_root),
            cpus=2,
            memory_mb=2048,
            disk_gb=20,
            source_image_id=img.id,
            start_after_creation=False,
            cloud_init=CloudInitProvisionConfig(hostname="ci-verify", username="ubuntu", password="StrongPassword123!"),
        )
        res = await svc.provision_vm(db=db, req=req, user_id="1")
        vm_id = res.vm.id
        seed_path = vm_root / "ci-verify-vm" / "seed.iso"
        assert seed_path.exists()

        orch = InstallationOrchestrator(driver=driver)
        mock_conn = AsyncMock()
        mock_conn.run = AsyncMock(
            return_value=MagicMock(
                exit_status=0,
                stdout=f"HOST=ci-verify\nMID={'b' * 32}\nKEY=ssh-ed25519 AAAAC3MockHostKey\n",
                stderr="",
            )
        )
        mock_ctx = AsyncMock()
        mock_ctx.__aenter__ = AsyncMock(return_value=mock_conn)
        mock_ctx.__aexit__ = AsyncMock(return_value=False)

        with (
            patch("app.services.installation_orchestrator._wait_for_vm_in_vmrun_list", new=AsyncMock(return_value=True)),
            patch.object(orch, "_wait_for_guest_ssh_port", new=AsyncMock(return_value=("192.168.233.160", 22))),
            patch.object(orch, "_trust_host_key_safe", new=AsyncMock()),
            patch.object(orch, "_verify_ssh_auth", new=AsyncMock()),
            patch("asyncssh.connect", return_value=mock_ctx),
        ):
            await orch.run_installation(vm_id)

        db.expire_all()
        inst = db.query(VMInstallationRecord).filter_by(vm_id=vm_id).first()
        assert inst.status == InstallationStatus.READY
        assert inst.clone_post_boot_bytes is not None and inst.clone_post_boot_bytes > 0
        assert inst.clone_ready_bytes is not None and inst.clone_ready_bytes > 0
        assert not seed_path.exists()

        # Verify startup recovery re-submits an interrupted VERIFYING_GUEST Golden Image record
        inst.status = InstallationStatus.VERIFYING_GUEST
        db.commit()
        submit_mock = MagicMock(return_value=True)
        monkeypatch.setattr(installation_worker, "_orchestrator", orch)
        monkeypatch.setattr(installation_worker, "submit_installation", submit_mock)
        await installation_worker.recover_pending_installations()
        submit_mock.assert_called_once_with(vm_id)
        db.close()

    @pytest.mark.asyncio
    async def test_seed_iso_cleanup_detaches_ide1_0_and_audits_success(self, tmp_path, monkeypatch):
        TestSession, db, vm_root, _, _, img = _setup_env(tmp_path, monkeypatch)
        monkeypatch.setattr("app.services.installation_orchestrator.SessionLocal", TestSession)

        driver = _make_mock_driver()
        driver.disconnect_device = AsyncMock()
        driver.get_vm_status = AsyncMock(return_value=VMStatus.RUNNING)
        svc = VMProvisioningService(driver=driver)
        req = ProvisionVMRequest(
            name="detach-ok-vm",
            guest_os="ubuntu-64",
            storage_directory=str(vm_root),
            cpus=2,
            memory_mb=2048,
            disk_gb=20,
            source_image_id=img.id,
            start_after_creation=False,
            cloud_init=CloudInitProvisionConfig(hostname="detach-ok", username="ubuntu", password="StrongPassword123!"),
        )
        res = await svc.provision_vm(db=db, req=req, user_id="1")
        vm_id = res.vm.id
        seed_path = vm_root / "detach-ok-vm" / "seed.iso"
        assert seed_path.exists()

        orch = InstallationOrchestrator(driver=driver)
        inst = db.query(VMInstallationRecord).filter_by(vm_id=vm_id).first()
        inst.status = InstallationStatus.READY
        db.commit()

        await orch._cleanup_seed_iso_safe(str(seed_path), db, inst, vmx_path=res.vm.vmx_path)

        driver.disconnect_device.assert_awaited_once_with(res.vm.vmx_path, "ide1:0")
        assert not seed_path.exists()
        assert inst.seed_iso_path is None
        assert inst.seed_cleanup_pending is False
        assert inst.seed_cleanup_error is None
        audit = db.query(AuditLogRecord).filter_by(action="SEED_ISO_CLEANUP", vm_id=vm_id).first()
        assert audit is not None and audit.status == "success"
        db.close()

    @pytest.mark.asyncio
    async def test_seed_iso_windows_lock_failure_defers_cleanup_preserves_ready_and_recovers(self, tmp_path, monkeypatch):
        TestSession, db, vm_root, _, _, img = _setup_env(tmp_path, monkeypatch)
        monkeypatch.setattr("app.services.installation_orchestrator.SessionLocal", TestSession)
        monkeypatch.setattr("app.services.installation_worker.SessionLocal", TestSession)

        driver = _make_mock_driver()
        driver.disconnect_device = AsyncMock()
        driver.get_vm_status = AsyncMock(return_value=VMStatus.RUNNING)
        svc = VMProvisioningService(driver=driver)
        req = ProvisionVMRequest(
            name="lock-defer-vm",
            guest_os="ubuntu-64",
            storage_directory=str(vm_root),
            cpus=2,
            memory_mb=2048,
            disk_gb=20,
            source_image_id=img.id,
            start_after_creation=False,
            cloud_init=CloudInitProvisionConfig(hostname="lock-defer", username="ubuntu", password="StrongPassword123!"),
        )
        res = await svc.provision_vm(db=db, req=req, user_id="1")
        vm_id = res.vm.id
        seed_path = vm_root / "lock-defer-vm" / "seed.iso"
        assert seed_path.exists()

        orch = InstallationOrchestrator(driver=driver)
        inst = db.query(VMInstallationRecord).filter_by(vm_id=vm_id).first()
        inst.status = InstallationStatus.READY
        db.commit()

        # Simulate WinError 32 file lock during initial cleanup while VM is running (1 attempt, no repeated retries)
        with patch(
            "app.services.installation_orchestrator.SeedISOBuilder.cleanup_seed_iso",
            side_effect=PermissionError("[WinError 32] The process cannot access the file"),
        ) as mock_clean:
            await orch._cleanup_seed_iso_safe(str(seed_path), db, inst, vmx_path=res.vm.vmx_path)
            assert mock_clean.call_count == 1

        assert inst.status == InstallationStatus.READY  # Never failed when READY
        assert inst.seed_cleanup_pending is True
        assert "WinError 32" in (inst.seed_cleanup_error or "")
        assert seed_path.exists()
        fail_audit = db.query(AuditLogRecord).filter_by(action="SEED_ISO_CLEANUP", vm_id=vm_id).first()
        assert fail_audit is not None and fail_audit.status == "failed"

        # Simulate worker restart recovery once VM is stopped and lock is released
        driver.get_vm_status = AsyncMock(return_value=VMStatus.STOPPED)
        monkeypatch.setattr(installation_worker, "_orchestrator", orch)
        await installation_worker.recover_pending_installations()

        db.expire_all()
        inst_after = db.query(VMInstallationRecord).filter_by(vm_id=vm_id).first()
        assert inst_after.seed_cleanup_pending is False
        assert inst_after.seed_iso_path is None
        assert not seed_path.exists()
        db.close()

    @pytest.mark.asyncio
    async def test_vmware_driver_disconnect_device_calls_vmrun_disconnectNamedDevice(self, tmp_path):
        from app.drivers.vmware_workstation import VMwareWorkstationDriver

        vmrun = tmp_path / "vmrun.exe"
        vmrun.write_text("", encoding="utf-8")
        vmx = tmp_path / "test.vmx"
        vmx.write_text("", encoding="utf-8")

        driver = VMwareWorkstationDriver(vmrun_path=vmrun)
        driver._execute_vmrun = AsyncMock(return_value="")

        await driver.disconnect_device(str(vmx), "ide1:0")
        driver._execute_vmrun.assert_awaited_once_with(
            ["disconnectNamedDevice", str(vmx.resolve()), "ide1:0"],
            timeout=30,
        )

        with pytest.raises(ValueError, match="Unsupported virtual device"):
            await driver.disconnect_device(str(vmx), "baddev0")

    @pytest.mark.asyncio
    async def test_running_vm_does_not_retry_repeatedly_and_startup_recovery_skips_running_vm(
        self, tmp_path, monkeypatch
    ):
        TestSession, db, vm_root, _, _, img = _setup_env(tmp_path, monkeypatch)
        monkeypatch.setattr("app.services.installation_orchestrator.SessionLocal", TestSession)
        monkeypatch.setattr("app.services.installation_worker.SessionLocal", TestSession)

        driver = _make_mock_driver()
        driver.disconnect_device = AsyncMock()
        driver.get_vm_status = AsyncMock(return_value=VMStatus.RUNNING)
        driver.get_vm_status = AsyncMock(return_value=VMStatus.RUNNING)
        svc = VMProvisioningService(driver=driver)
        req = ProvisionVMRequest(
            name="running-defer-vm",
            guest_os="ubuntu-64",
            storage_directory=str(vm_root),
            cpus=2,
            memory_mb=2048,
            disk_gb=20,
            source_image_id=img.id,
            start_after_creation=False,
            cloud_init=CloudInitProvisionConfig(hostname="running-defer", username="ubuntu", password="StrongPassword123!"),
        )
        res = await svc.provision_vm(db=db, req=req, user_id="1")
        vm_id = res.vm.id
        seed_path = vm_root / "running-defer-vm" / "seed.iso"
        assert seed_path.exists()

        orch = InstallationOrchestrator(driver=driver)
        inst = db.query(VMInstallationRecord).filter_by(vm_id=vm_id).first()
        inst.status = InstallationStatus.READY
        db.commit()

        # While VM is running, only 1 attempt is made (no repeated retry loop)
        with patch(
            "app.services.installation_orchestrator.SeedISOBuilder.cleanup_seed_iso",
            side_effect=PermissionError("[WinError 32] locked"),
        ) as mock_clean:
            await orch._cleanup_seed_iso_safe(str(seed_path), db, inst, vmx_path=res.vm.vmx_path)
            assert mock_clean.call_count == 1

        assert inst.seed_cleanup_pending is True
        assert inst.seed_iso_path == str(seed_path)

        # Startup recovery must NOT attempt deletion while VM is running
        monkeypatch.setattr(installation_worker, "_orchestrator", orch)
        with patch("app.services.installation_orchestrator.SeedISOBuilder.cleanup_seed_iso") as mock_rec_clean:
            await installation_worker.recover_pending_installations()
            assert mock_rec_clean.call_count == 0

        db.expire_all()
        inst_still = db.query(VMInstallationRecord).filter_by(vm_id=vm_id).first()
        assert inst_still.seed_cleanup_pending is True
        assert seed_path.exists()
        db.close()

    @pytest.mark.asyncio
    async def test_stop_vm_cleans_up_pending_seed_iso_with_lock_retry_and_never_blocks_stop(
        self, tmp_path, monkeypatch
    ):
        from app.models.domain import PowerMode, StopVMRequest
        from app.services.vm_service import VMService

        TestSession, db, vm_root, _, _, img = _setup_env(tmp_path, monkeypatch)
        monkeypatch.setattr("app.services.installation_orchestrator.SessionLocal", TestSession)

        driver = _make_mock_driver()
        svc = VMProvisioningService(driver=driver)
        req = ProvisionVMRequest(
            name="stop-clean-vm",
            guest_os="ubuntu-64",
            storage_directory=str(vm_root),
            cpus=2,
            memory_mb=2048,
            disk_gb=20,
            source_image_id=img.id,
            start_after_creation=False,
            cloud_init=CloudInitProvisionConfig(hostname="stop-clean", username="ubuntu", password="StrongPassword123!"),
        )
        res = await svc.provision_vm(db=db, req=req, user_id="1")
        vm_id = res.vm.id
        seed_path = vm_root / "stop-clean-vm" / "seed.iso"

        vm_rec = db.query(VMRecord).filter_by(id=vm_id).first()
        vm_rec.status = VMStatus.RUNNING.value
        inst = db.query(VMInstallationRecord).filter_by(vm_id=vm_id).first()
        inst.status = InstallationStatus.READY
        inst.seed_cleanup_pending = True
        db.commit()

        # First call to get_vm_status (pre-stop) returns RUNNING; subsequent calls return STOPPED
        driver.get_vm_status = AsyncMock(side_effect=[VMStatus.RUNNING, VMStatus.STOPPED, VMStatus.STOPPED, VMStatus.STOPPED])
        driver.list_running_vms = AsyncMock(return_value=[])

        attempts = {"n": 0}
        orig_cleanup = __import__("app.services.seed_iso_builder", fromlist=["SeedISOBuilder"]).SeedISOBuilder.cleanup_seed_iso

        def flaky_cleanup(self_builder, p):
            attempts["n"] += 1
            if attempts["n"] == 1:
                raise PermissionError("[WinError 32] handle still closing")
            return orig_cleanup(self_builder, p)

        vm_svc = VMService(driver=driver)
        with patch("app.services.installation_orchestrator.SeedISOBuilder.cleanup_seed_iso", new=flaky_cleanup):
            stop_resp = await vm_svc.stop_vm(db, vm_id, StopVMRequest(mode=PowerMode.SOFT, confirm=False))

        assert stop_resp.status == VMStatus.STOPPED
        assert attempts["n"] == 2
        db.expire_all()
        inst_after = db.query(VMInstallationRecord).filter_by(vm_id=vm_id).first()
        assert inst_after.seed_cleanup_pending is False
        assert inst_after.seed_iso_path is None
        assert not seed_path.exists()
        audit = db.query(AuditLogRecord).filter_by(action="SEED_ISO_CLEANUP", vm_id=vm_id, status="success").first()
        assert audit is not None
        db.close()

    @pytest.mark.asyncio
    async def test_unregister_vm_handles_pending_seed_iso_safely(self, tmp_path, monkeypatch):
        from app.core.exceptions import SecurityValidationError
        from app.services.vm_service import VMService

        TestSession, db, vm_root, _, _, img = _setup_env(tmp_path, monkeypatch)
        driver = _make_mock_driver()
        svc = VMProvisioningService(driver=driver)
        req = ProvisionVMRequest(
            name="del-seed-vm",
            guest_os="ubuntu-64",
            storage_directory=str(vm_root),
            cpus=2,
            memory_mb=2048,
            disk_gb=20,
            source_image_id=img.id,
            start_after_creation=False,
            cloud_init=CloudInitProvisionConfig(hostname="del-seed", username="ubuntu", password="StrongPassword123!"),
        )
        res = await svc.provision_vm(db=db, req=req, user_id="1")
        vm_id = res.vm.id

        # Reject if seed_iso_path points outside VM directory
        inst = db.query(VMInstallationRecord).filter_by(vm_id=vm_id).first()
        outside = vm_root / "outside.iso"
        outside.write_bytes(b"KEEP")
        inst.seed_cleanup_pending = True
        inst.seed_iso_path = str(outside)
        db.commit()

        vm_svc = VMService(driver=driver)
        with pytest.raises(SecurityValidationError, match="outside the VM's validated storage directory"):
            await vm_svc.unregister_vm(db, vm_id, delete_files=True)
        assert outside.exists()

        # Restore valid seed_iso_path inside VM directory and delete cleanly
        inst.seed_iso_path = str(vm_root / "del-seed-vm" / "seed.iso")
        db.commit()
        deleted = await vm_svc.unregister_vm(db, vm_id, delete_files=True)
        assert deleted is True
        assert not (vm_root / "del-seed-vm").exists()
        assert outside.exists()
        db.close()

    @pytest.mark.asyncio
    async def test_password_only_generates_ephemeral_ed25519_key_and_disables_ssh_password(self, tmp_path, monkeypatch):
        import io
        import pycdlib
        from app.models.domain import SSHAuthType
        from app.services.credential_service import CredentialService

        TestSession, db, vm_root, _, _, img = _setup_env(tmp_path, monkeypatch)
        driver = _make_mock_driver()
        svc = VMProvisioningService(driver=driver)
        req = ProvisionVMRequest(
            name="ephemeral-key-vm",
            guest_os="ubuntu-64",
            storage_directory=str(vm_root),
            cpus=2,
            memory_mb=2048,
            disk_gb=20,
            source_image_id=img.id,
            start_after_creation=False,
            cloud_init=CloudInitProvisionConfig(
                hostname="ephemeral-key",
                username="ubuntu",
                password="StrongPassword123!",
            ),
        )
        res = await svc.provision_vm(db=db, req=req, user_id="1")
        creds = CredentialService(db).get_decrypted_credentials(res.vm.id)
        assert creds["auth_type"] == SSHAuthType.PRIVATE_KEY
        assert "BEGIN OPENSSH PRIVATE KEY" in creds["secret"]

        iso = pycdlib.PyCdlib()
        iso.open(str(vm_root / "ephemeral-key-vm" / "seed.iso"))
        buf = io.BytesIO()
        iso.get_file_from_iso_fp(buf, joliet_path="/user-data")
        iso.close()
        user_data = buf.getvalue().decode("utf-8")
        assert "ssh_pwauth: false" in user_data
        assert "ssh_authorized_keys:" in user_data
        assert "ssh-ed25519 " in user_data
        assert "BEGIN OPENSSH PRIVATE KEY" not in user_data
        db.close()

    @pytest.mark.asyncio
    async def test_public_key_without_verification_credential_is_rejected(self, tmp_path, monkeypatch):
        from app.core.exceptions import ValidationError

        TestSession, db, vm_root, _, _, img = _setup_env(tmp_path, monkeypatch)
        driver = _make_mock_driver()
        svc = VMProvisioningService(driver=driver)
        req = ProvisionVMRequest(
            name="pubkey-only-vm",
            guest_os="ubuntu-64",
            storage_directory=str(vm_root),
            cpus=2,
            memory_mb=2048,
            disk_gb=20,
            source_image_id=img.id,
            start_after_creation=False,
            cloud_init=CloudInitProvisionConfig(
                hostname="pubkey-only",
                username="ubuntu",
                ssh_authorized_keys=["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockTestKey user@host"],
            ),
        )
        with pytest.raises(ValidationError, match="requires either private_key or allow_ssh_password=True"):
            await svc.provision_vm(db=db, req=req, user_id="1")
        db.close()

    @pytest.mark.asyncio
    async def test_public_key_with_private_key_stores_private_key_credential(self, tmp_path, monkeypatch):
        import asyncssh
        from app.models.domain import SSHAuthType
        from app.services.credential_service import CredentialService

        key = asyncssh.generate_private_key("ssh-ed25519")
        pub_key = key.export_public_key().decode("utf-8").strip()
        priv_key = key.export_private_key().decode("utf-8")

        TestSession, db, vm_root, _, _, img = _setup_env(tmp_path, monkeypatch)
        driver = _make_mock_driver()
        svc = VMProvisioningService(driver=driver)
        req = ProvisionVMRequest(
            name="pubkey-priv-vm",
            guest_os="ubuntu-64",
            storage_directory=str(vm_root),
            cpus=2,
            memory_mb=2048,
            disk_gb=20,
            source_image_id=img.id,
            start_after_creation=False,
            cloud_init=CloudInitProvisionConfig(
                hostname="pubkey-priv",
                username="ubuntu",
                ssh_authorized_keys=[pub_key],
                private_key=priv_key,
            ),
        )
        res = await svc.provision_vm(db=db, req=req, user_id="1")
        creds = CredentialService(db).get_decrypted_credentials(res.vm.id)
        assert creds["auth_type"] == SSHAuthType.PRIVATE_KEY
        assert creds["secret"].strip() == priv_key.strip()
        db.close()

    @pytest.mark.asyncio
    async def test_explicit_allow_ssh_password_stores_password_credential(self, tmp_path, monkeypatch):
        import io
        import pycdlib
        from app.models.domain import SSHAuthType
        from app.services.credential_service import CredentialService

        TestSession, db, vm_root, _, _, img = _setup_env(tmp_path, monkeypatch)
        driver = _make_mock_driver()
        svc = VMProvisioningService(driver=driver)
        req = ProvisionVMRequest(
            name="pw-explicit-vm",
            guest_os="ubuntu-64",
            storage_directory=str(vm_root),
            cpus=2,
            memory_mb=2048,
            disk_gb=20,
            source_image_id=img.id,
            start_after_creation=False,
            cloud_init=CloudInitProvisionConfig(
                hostname="pw-explicit",
                username="ubuntu",
                password="StrongPassword123!",
                allow_ssh_password=True,
            ),
        )
        res = await svc.provision_vm(db=db, req=req, user_id="1")
        creds = CredentialService(db).get_decrypted_credentials(res.vm.id)
        assert creds["auth_type"] == SSHAuthType.PASSWORD

        iso = pycdlib.PyCdlib()
        iso.open(str(vm_root / "pw-explicit-vm" / "seed.iso"))
        buf = io.BytesIO()
        iso.get_file_from_iso_fp(buf, joliet_path="/user-data")
        iso.close()
        assert "ssh_pwauth: true" in buf.getvalue().decode("utf-8")
        db.close()

    @pytest.mark.asyncio
    async def test_verify_ssh_auth_distinguishes_missing_creds_timeout_and_auth_failure(self, tmp_path, monkeypatch):
        from app.models.domain import SSHTestConnectionResponse
        from app.services.installation_orchestrator import InstallationOrchestrator

        TestSession, db, vm_root, _, _, img = _setup_env(tmp_path, monkeypatch)
        driver = _make_mock_driver()
        orch = InstallationOrchestrator(driver=driver)

        # 1. Missing credentials
        with pytest.raises(RuntimeError, match="SSH credentials missing or unreadable"):
            await orch._verify_ssh_auth(999, "192.168.10.50", 22, db)

        # Provision a VM with credentials
        svc = VMProvisioningService(driver=driver)
        res = await svc.provision_vm(
            db=db,
            req=ProvisionVMRequest(
                name="ssh-err-vm",
                guest_os="ubuntu-64",
                storage_directory=str(vm_root),
                cpus=2,
                memory_mb=2048,
                disk_gb=20,
                source_image_id=img.id,
                start_after_creation=False,
                cloud_init=CloudInitProvisionConfig(hostname="ssh-err", username="ubuntu", password="StrongPassword123!"),
            ),
            user_id="1",
        )

        # 2. Auth failure fails fast (1 attempt) with SSH_AUTHENTICATION_FAILED
        auth_fail_mock = AsyncMock(
            return_value=SSHTestConnectionResponse(
                success=False, message="Authentication failed (Permission denied)", host="192.168.10.50", port=22
            )
        )
        monkeypatch.setattr("app.providers.asyncssh_provider.AsyncSSHProvider.test_connection", auth_fail_mock)
        with pytest.raises(RuntimeError, match=r"\[SSH_AUTHENTICATION_FAILED\]"):
            await orch._verify_ssh_auth(res.vm.id, "192.168.10.50", 22, db, max_attempts=3, retry_delay=0.01)
        assert auth_fail_mock.await_count == 1

        # 3. Host key mismatch fails fast with SSH_HOST_KEY_MISMATCH
        hostkey_mock = AsyncMock(
            return_value=SSHTestConnectionResponse(
                success=False, message="Host key is not verifiable in known_hosts", host="192.168.10.50", port=22
            )
        )
        monkeypatch.setattr("app.providers.asyncssh_provider.AsyncSSHProvider.test_connection", hostkey_mock)
        with pytest.raises(RuntimeError, match=r"\[SSH_HOST_KEY_MISMATCH\]"):
            await orch._verify_ssh_auth(res.vm.id, "192.168.10.50", 22, db, max_attempts=3, retry_delay=0.01)
        assert hostkey_mock.await_count == 1

        # 4. Connection timeout retries boundedly (3 attempts) and reports SSH_PORT_UNREACHABLE
        timeout_mock = AsyncMock(
            return_value=SSHTestConnectionResponse(
                success=False, message="SSH connection timed out after 10s", host="192.168.10.50", port=22
            )
        )
        monkeypatch.setattr("app.providers.asyncssh_provider.AsyncSSHProvider.test_connection", timeout_mock)
        with pytest.raises(RuntimeError, match=r"\[SSH_PORT_UNREACHABLE\]"):
            await orch._verify_ssh_auth(res.vm.id, "192.168.10.50", 22, db, max_attempts=3, retry_delay=0.01)
        assert timeout_mock.await_count == 3

        # 5. _wait_for_guest_ssh_port surfaces BRIDGED_GUEST_IP_UNAVAILABLE when IP was never resolved
        from app.services.installation_orchestrator import ProvisioningDiagnosticError
        monkeypatch.setattr(
            orch,
            "_resolve_guest_host",
            AsyncMock(
                side_effect=ProvisioningDiagnosticError(
                    "BRIDGED_GUEST_IP_UNAVAILABLE",
                    "VM 2 (bridged): cannot determine guest IP address within 1s.",
                )
            ),
        )
        with pytest.raises(RuntimeError, match=r"\[BRIDGED_GUEST_IP_UNAVAILABLE\]"):
            await orch._wait_for_guest_ssh_port(res.vm.id, db, timeout=0.05, poll_interval=0.01)

        # 6. _wait_for_guest_ssh_port reports SSH_PORT_UNREACHABLE when IP resolved but port 22 closed
        monkeypatch.setattr(orch, "_resolve_guest_host", AsyncMock(return_value=("192.168.10.50", 22)))
        monkeypatch.setattr("asyncio.open_connection", AsyncMock(side_effect=ConnectionRefusedError("refused")))
        with pytest.raises(RuntimeError, match=r"\[SSH_PORT_UNREACHABLE\]"):
            await orch._wait_for_guest_ssh_port(res.vm.id, db, timeout=0.05, poll_interval=0.01)

        # 7. _verify_cloud_init_guest reports CLOUD_INIT_TIMEOUT on timeout
        monkeypatch.setattr("asyncssh.connect", MagicMock(side_effect=TimeoutError("timed out")))
        inst = db.query(VMInstallationRecord).filter_by(vm_id=res.vm.id).first()
        with pytest.raises(RuntimeError, match=r"\[CLOUD_INIT_TIMEOUT\]"):
            await orch._verify_cloud_init_guest(res.vm.id, "192.168.10.50", 22, db, inst)
        db.close()

    @pytest.mark.asyncio
    async def test_network_modes_preserved_and_bridged_vs_nat_ip_discovery_diagnostics(self, tmp_path, monkeypatch):
        from app.services.installation_orchestrator import (
            InstallationOrchestrator,
            _get_vmx_mac_address,
            _get_vmx_network_mode,
        )

        TestSession, db, vm_root, _, _, img = _setup_env(tmp_path, monkeypatch)
        driver = _make_mock_driver()
        driver.get_guest_ip = AsyncMock(return_value=None)
        svc = VMProvisioningService(driver=driver)
        orch = InstallationOrchestrator(driver=driver)

        for mode in (NetworkMode.BRIDGED, NetworkMode.NAT, NetworkMode.HOSTONLY):
            res = await svc.provision_vm(
                db=db,
                req=ProvisionVMRequest(
                    name=f"net-{mode.value}-vm",
                    guest_os="ubuntu-64",
                    storage_directory=str(vm_root),
                    cpus=2,
                    memory_mb=2048,
                    disk_gb=20,
                    network_mode=mode,
                    source_image_id=img.id,
                    start_after_creation=False,
                    cloud_init=CloudInitProvisionConfig(
                        hostname=f"net-{mode.value}",
                        username="ubuntu",
                        password="StrongPassword123!",
                    ),
                ),
                user_id="1",
            )
            assert _get_vmx_network_mode(res.vm.vmx_path) == mode.value
            # Inject a generated MAC into VMX to verify MAC extraction & mode-specific timeout classification
            vmx_p = Path(res.vm.vmx_path)
            vmx_p.write_text(
                vmx_p.read_text(encoding="utf-8") + '\nethernet0.generatedAddress = "00:0c:29:aa:bb:cc"\n',
                encoding="utf-8",
            )
            assert _get_vmx_mac_address(res.vm.vmx_path) == "00:0c:29:aa:bb:cc"

            monkeypatch.setattr(
                "app.services.installation_orchestrator._lookup_ip_from_vmware_dhcp_leases",
                lambda *a, **kw: None,
            )
            monkeypatch.setattr(
                "app.services.installation_orchestrator._lookup_ip_from_arp_table",
                AsyncMock(return_value=None),
            )
            monkeypatch.setattr(
                "app.services.installation_orchestrator._populate_bridged_arp_cache",
                AsyncMock(),
            )

            expected_code = (
                r"\[BRIDGED_GUEST_IP_UNAVAILABLE\]"
                if mode == NetworkMode.BRIDGED
                else r"\[GUEST_IP_DISCOVERY_TIMEOUT\]"
            )
            with pytest.raises(RuntimeError, match=expected_code):
                await orch._resolve_guest_host(res.vm.id, db, timeout=0.05, poll_interval=0.01)

            # Verify Bridged mode populates ARP cache and succeeds when MAC appears after sweep
            if mode == NetworkMode.BRIDGED:
                arp_seq = AsyncMock(side_effect=[None, "10.12.61.153"])
                sweep_mock = AsyncMock()
                monkeypatch.setattr("app.services.installation_orchestrator._lookup_ip_from_arp_table", arp_seq)
                monkeypatch.setattr("app.services.installation_orchestrator._populate_bridged_arp_cache", sweep_mock)
                found_ip, found_port = await orch._resolve_guest_host(res.vm.id, db, timeout=1.0, poll_interval=0.01)
                assert found_ip == "10.12.61.153"
                assert found_port == 22
                sweep_mock.assert_awaited_once()
        db.close()
