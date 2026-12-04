"""
Unit & Integration Tests for P6.3 — Ubuntu Machine Image Builder & Capture Orchestration.
"""

from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
import yaml

from app.core.config import settings
from app.core.database import init_db
from app.core.exceptions import ValidationError
from app.models.domain import (
    ImageBuildStatus,
    ImageStatus,
    ImageValidationStatus,
    InstallationStatus,
    MachineImageBuildRequest,
    NetworkMode,
)
from app.models.orm import (
    MachineImageBuildRecord,
    MachineImageRecord,
    VMInstallationRecord,
    VMRecord,
)
from app.services.cloud_init_config import CloudInitConfigService, CloudInitInput
from app.services.image_builder_service import ImageBuilderService, _compute_sha256_file
from app.services.image_builder_worker import ImageBuilderWorkerRegistry
from app.services.image_storage import ImageStorageManager
from app.services.seed_iso_builder import SeedISOBuilder


def _make_sparse_vmdk_header(sectors: int = 41943040) -> bytes:
    descriptor = (
        "# Disk DescriptorFile\n"
        "version=1\n"
        'encoding="windows-1252"\n'
        "CID=12345678\n"
        "parentCID=ffffffff\n"
        'createType="monolithicSparse"\n'
        f'RW {sectors} SPARSE "disk.vmdk"\n'
    ).encode("latin-1")
    return b"KDMV" + b"\x00" * 508 + descriptor.ljust(1024, b"\x00")


class TestCloudInitConfig:
    def test_generates_nocloud_user_data_and_unique_instance_ids(self):
        svc = CloudInitConfigService()
        cfg = CloudInitInput(
            vm_id=10,
            hostname="vws-node-10",
            username="ubuntu",
            real_name="Ubuntu User",
            password="Str0ng!Password",
        )
        b1 = svc.generate_bundle(cfg)
        b2 = svc.generate_bundle(cfg)

        assert b1.user_data.startswith("#cloud-config\n")
        assert b1.instance_id != b2.instance_id
        assert b1.instance_id.startswith("vws-ci-10-")

        parsed = yaml.safe_load(b1.user_data)
        assert "autoinstall" not in parsed
        assert parsed["hostname"] == "vws-node-10"
        assert parsed["ssh_deletekeys"] is True
        assert parsed["ssh_pwauth"] is True
        assert parsed["users"][0]["name"] == "ubuntu"
        assert parsed["users"][0]["passwd"].startswith("$6$")
        assert "Str0ng!Password" not in b1.user_data

        meta = yaml.safe_load(b1.meta_data)
        assert meta["instance-id"] == b1.instance_id
        assert meta["local-hostname"] == "vws-node-10"

    def test_validates_hostname_username_and_auth_method(self):
        svc = CloudInitConfigService()
        with pytest.raises(ValidationError):
            svc.validate_input(CloudInitInput(vm_id=1, hostname="INVALID_HOST", username="ubuntu", password="pw"))
        with pytest.raises(ValidationError):
            svc.validate_input(CloudInitInput(vm_id=1, hostname="valid-host", username="root", password="pw"))
        with pytest.raises(ValidationError):
            svc.validate_input(CloudInitInput(vm_id=1, hostname="valid-host", username="ubuntu"))

    def test_seed_iso_creation_and_cleanup(self, tmp_path):
        vm_dir = tmp_path / "vms" / "vm1"
        vm_dir.mkdir(parents=True)
        bundle = CloudInitConfigService().generate_bundle(
            CloudInitInput(vm_id=1, hostname="val-1", username="vwsval", password="ValPassword123!")
        )
        builder = SeedISOBuilder(allowed_directories=[tmp_path / "vms"])
        res = builder.build_seed_iso(vm_dir=vm_dir, bundle=bundle)
        assert res.iso_path.exists()
        assert res.size_bytes > 0
        assert builder.cleanup_seed_iso(res.iso_path) is True
        assert not res.iso_path.exists()


class TestImageBuilderOrchestration:
    @pytest.mark.asyncio
    async def test_full_builder_capture_and_validation_success(self, tmp_path, monkeypatch):
        db_file = tmp_path / "builder_ok.db"
        engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
        init_db(target_engine=engine)
        TestSession = sessionmaker(autocommit=False, autoflush=False, bind=engine)

        vm_root = tmp_path / "vms_storage"
        img_root = tmp_path / "images_storage"
        iso_root = tmp_path / "isos"
        vm_root.mkdir()
        img_root.mkdir()
        iso_root.mkdir()
        fake_iso = iso_root / "ubuntu-24.04.4-live-server-amd64.iso"
        fake_iso.write_bytes(b"ISO9660")

        monkeypatch.setattr(settings, "ALLOWED_VM_DIRECTORIES", [vm_root])
        monkeypatch.setattr(settings, "ALLOWED_IMAGE_DIRECTORIES", [img_root])
        monkeypatch.setattr(settings, "IMAGE_STORAGE_DIR", img_root)
        monkeypatch.setattr(settings, "ALLOWED_ISO_DIRECTORIES", [iso_root])
        monkeypatch.setattr("app.services.image_builder_service.SessionLocal", TestSession)

        db = TestSession()
        build = MachineImageBuildRecord(
            image_name="ubuntu-24.04-minimal",
            image_version="1.0.0",
            description="Minimal Ubuntu 24.04",
            source_iso_path=str(fake_iso),
            status=ImageBuildStatus.BUILD_PENDING.value,
        )
        db.add(build)
        db.commit()
        db.refresh(build)
        build_id = build.id
        db.close()

        mock_driver = MagicMock()
        mock_driver.get_vm_status = AsyncMock(return_value="stopped")
        mock_driver.start = AsyncMock()
        mock_driver.stop = AsyncMock()

        async def fake_clone(source_vmdk: Path, dest_vmdk: Path, timeout=None):
            dest_vmdk.parent.mkdir(parents=True, exist_ok=True)
            dest_vmdk.write_bytes(_make_sparse_vmdk_header())
            return {
                "dest_path": str(dest_vmdk),
                "disk_format": "monolithicSparse",
                "virtual_size_gb": 20,
                "physical_size_bytes": dest_vmdk.stat().st_size,
                "independent": True,
            }

        mock_driver.clone_disk_independent = AsyncMock(side_effect=fake_clone)

        async def fake_provision_vm(self, db, req, user_id=None, client_ip=None):
            assert req.autoinstall is not None and req.autoinstall.enabled is True
            vm_dir = vm_root / req.name
            vm_dir.mkdir(parents=True, exist_ok=True)
            vmdk = vm_dir / f"{req.name}.vmdk"
            vmdk.write_bytes(_make_sparse_vmdk_header())
            vmx = vm_dir / f"{req.name}.vmx"
            vmx.write_text(f'scsi0:0.fileName = "{req.name}.vmdk"\n', encoding="utf-8")
            vm = VMRecord(name=req.name, vmx_path=str(vmx), status="running", cpus=2, memory_mb=2048, guest_os="ubuntu-64")
            db.add(vm)
            db.flush()
            inst = VMInstallationRecord(
                vm_id=vm.id,
                status=InstallationStatus.READY.value,
                guest_os="ubuntu-64",
                real_name="VWS Builder",
                hostname=req.autoinstall.hostname,
                username=req.autoinstall.username,
                instance_id="vws-inst-1",
            )
            db.add(inst)
            from app.models.domain import SSHAuthType, VMCredentialCreateRequest, VMInstallationSummary, VMResponse, ProvisionVMResponse
            from app.services.credential_service import CredentialService
            CredentialService(db).save_credentials(
                vm.id,
                VMCredentialCreateRequest(
                    auth_type=SSHAuthType.PASSWORD,
                    username=req.autoinstall.username,
                    port=22,
                    secret=req.autoinstall.password,
                ),
            )
            db.commit()
            db.refresh(vm)
            db.refresh(inst)
            return ProvisionVMResponse(
                vm=VMResponse.model_validate(vm),
                started=True,
                installation=VMInstallationSummary.model_validate(inst),
            )

        ssh_commands = []

        async def fake_ssh_exec(self, *, host, port, username, password, command, timeout=120):
            ssh_commands.append(command)
            if "dpkg-query" in command:
                return 0, "openssh-server=9.6;open-vm-tools=12.3;cloud-init=24.1;", ""
            if command == "cat /etc/machine-id":
                return 0, "a" * 32, ""
            if command == "cat /etc/ssh/ssh_host_ed25519_key.pub":
                return 0, "ssh-ed25519 AAAABUILDERKEY", ""
            if "cloud-init status --wait" in command:
                return 0, f"HOST=vws-val-{build_id}\nMID={'b' * 32}\nKEY=ssh-ed25519 AAAAVALKEY", ""
            return 0, "", ""

        svc = ImageBuilderService(
            driver=mock_driver,
            storage_manager=ImageStorageManager(storage_dir=img_root, allowed_directories=[img_root]),
        )

        with (
            patch.object(
                __import__("app.services.provisioning_service", fromlist=["VMProvisioningService"]).VMProvisioningService,
                "provision_vm",
                new=fake_provision_vm,
            ),
            patch.object(ImageBuilderService, "_ssh_exec", new=fake_ssh_exec),
            patch.object(ImageBuilderService, "_trust_host_key_for_host", new=AsyncMock()),
            patch("app.services.image_builder_service.InstallationOrchestrator._resolve_guest_host", new=AsyncMock(return_value=("192.168.1.50", 22))),
            patch.object(ImageBuilderService, "_resolve_ip_by_vmx", new=AsyncMock(return_value="192.168.1.50")),
            patch("app.services.image_builder_service.InstallationOrchestrator._trust_host_key_safe", new=AsyncMock()),
            patch("app.services.image_builder_service.InstallationOrchestrator._wait_for_vmx_unlocked", new=AsyncMock()),
            patch("app.services.image_builder_service._wait_tcp_port", new=AsyncMock()),
            patch("app.services.image_builder_service._wait_for_vm_in_vmrun_list", new=AsyncMock(return_value=True)),
        ):
            await svc.run_build(
                build_id,
                MachineImageBuildRequest(
                    name="ubuntu-24.04-minimal",
                    image_version="1.0.0",
                    iso_path=str(fake_iso),
                    network_mode=NetworkMode.NAT,
                ),
                user_id="1",
            )

        verify_db = TestSession()
        final_build = verify_db.query(MachineImageBuildRecord).filter_by(id=build_id).first()
        assert final_build.status == ImageBuildStatus.COMPLETED.value
        assert final_build.checksum_sha256 is not None and len(final_build.checksum_sha256) == 64
        assert final_build.virtual_disk_size == 20
        assert final_build.physical_disk_size > 0

        img = verify_db.query(MachineImageRecord).filter_by(id=final_build.image_id).first()
        assert img.status == ImageStatus.AVAILABLE.value
        assert img.validation_status == ImageValidationStatus.PASSED.value
        assert img.checksum_sha256 == _compute_sha256_file(Path(img.disk_path))

        # Verify guest cleanup sequence ran before capture
        joined = "\n".join(ssh_commands)
        assert "cloud-init clean --logs --seed" in joined
        assert "truncate -s 0 /etc/machine-id" in joined
        assert "rm -f /etc/ssh/ssh_host_*" in joined
        assert "systemctl poweroff" in joined

        # Verify temporary builder VM record and validation VM directory were cleaned up
        assert verify_db.query(VMRecord).filter_by(id=final_build.builder_vm_id).first() is None
        assert not Path(final_build.validation_vmx_path).parent.exists()
        verify_db.close()

    @pytest.mark.asyncio
    async def test_validation_failure_marks_image_failed_and_cleans_resources(self, tmp_path, monkeypatch):
        db_file = tmp_path / "builder_fail.db"
        engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
        init_db(target_engine=engine)
        TestSession = sessionmaker(autocommit=False, autoflush=False, bind=engine)

        vm_root = tmp_path / "vms_storage"
        img_root = tmp_path / "images_storage"
        iso_root = tmp_path / "isos"
        vm_root.mkdir()
        img_root.mkdir()
        iso_root.mkdir()
        fake_iso = iso_root / "ubuntu.iso"
        fake_iso.write_bytes(b"ISO9660")

        monkeypatch.setattr(settings, "ALLOWED_VM_DIRECTORIES", [vm_root])
        monkeypatch.setattr(settings, "ALLOWED_IMAGE_DIRECTORIES", [img_root])
        monkeypatch.setattr(settings, "IMAGE_STORAGE_DIR", img_root)
        monkeypatch.setattr(settings, "ALLOWED_ISO_DIRECTORIES", [iso_root])
        monkeypatch.setattr("app.services.image_builder_service.SessionLocal", TestSession)

        db = TestSession()
        build = MachineImageBuildRecord(
            image_name="ubuntu-fail",
            image_version="1.0.0",
            source_iso_path=str(fake_iso),
            status=ImageBuildStatus.BUILD_PENDING.value,
        )
        db.add(build)
        db.commit()
        db.refresh(build)
        build_id = build.id
        db.close()

        mock_driver = MagicMock()
        mock_driver.get_vm_status = AsyncMock(return_value="stopped")
        mock_driver.start = AsyncMock()
        mock_driver.stop = AsyncMock()

        async def fake_clone(source_vmdk: Path, dest_vmdk: Path, timeout=None):
            dest_vmdk.parent.mkdir(parents=True, exist_ok=True)
            dest_vmdk.write_bytes(_make_sparse_vmdk_header())
            return {"dest_path": str(dest_vmdk), "disk_format": "monolithicSparse", "virtual_size_gb": 20, "physical_size_bytes": 1536, "independent": True}

        mock_driver.clone_disk_independent = AsyncMock(side_effect=fake_clone)

        async def fake_provision_vm(self, db, req, user_id=None, client_ip=None):
            vm_dir = vm_root / req.name
            vm_dir.mkdir(parents=True, exist_ok=True)
            (vm_dir / f"{req.name}.vmdk").write_bytes(_make_sparse_vmdk_header())
            vmx = vm_dir / f"{req.name}.vmx"
            vmx.write_text(f'scsi0:0.fileName = "{req.name}.vmdk"\n', encoding="utf-8")
            vm = VMRecord(name=req.name, vmx_path=str(vmx), status="running", cpus=2, memory_mb=2048, guest_os="ubuntu-64")
            db.add(vm)
            db.flush()
            inst = VMInstallationRecord(vm_id=vm.id, status=InstallationStatus.READY.value, guest_os="ubuntu-64", real_name="B", hostname="b", username="vwsbuilder", instance_id="i1")
            db.add(inst)
            from app.models.domain import SSHAuthType, VMCredentialCreateRequest, VMInstallationSummary, VMResponse, ProvisionVMResponse
            from app.services.credential_service import CredentialService
            CredentialService(db).save_credentials(vm.id, VMCredentialCreateRequest(auth_type=SSHAuthType.PASSWORD, username="vwsbuilder", port=22, secret="Secret123!"))
            db.commit()
            db.refresh(vm)
            db.refresh(inst)
            return ProvisionVMResponse(vm=VMResponse.model_validate(vm), started=True, installation=VMInstallationSummary.model_validate(inst))

        async def fake_ssh_bad_mid(self, *, host, port, username, password, command, timeout=120):
            if "dpkg-query" in command:
                return 0, "openssh-server=9.6;open-vm-tools=12.3;cloud-init=24.1;", ""
            if command == "cat /etc/machine-id":
                return 0, "a" * 32, ""
            if command == "cat /etc/ssh/ssh_host_ed25519_key.pub":
                return 0, "ssh-ed25519 AAAABUILDERKEY", ""
            if "cloud-init status --wait" in command:
                # Duplicate machine-id -> must fail validation!
                return 0, f"HOST=vws-val-{build_id}\nMID={'a' * 32}\nKEY=ssh-ed25519 AAAAVALKEY", ""
            return 0, "", ""

        svc = ImageBuilderService(
            driver=mock_driver,
            storage_manager=ImageStorageManager(storage_dir=img_root, allowed_directories=[img_root]),
        )
        with (
            patch.object(__import__("app.services.provisioning_service", fromlist=["VMProvisioningService"]).VMProvisioningService, "provision_vm", new=fake_provision_vm),
            patch.object(ImageBuilderService, "_ssh_exec", new=fake_ssh_bad_mid),
            patch.object(ImageBuilderService, "_trust_host_key_for_host", new=AsyncMock()),
            patch("app.services.image_builder_service.InstallationOrchestrator._resolve_guest_host", new=AsyncMock(return_value=("192.168.1.51", 22))),
            patch.object(ImageBuilderService, "_resolve_ip_by_vmx", new=AsyncMock(return_value="192.168.1.51")),
            patch("app.services.image_builder_service.InstallationOrchestrator._trust_host_key_safe", new=AsyncMock()),
            patch("app.services.image_builder_service.InstallationOrchestrator._wait_for_vmx_unlocked", new=AsyncMock()),
            patch("app.services.image_builder_service._wait_tcp_port", new=AsyncMock()),
            patch("app.services.image_builder_service._wait_for_vm_in_vmrun_list", new=AsyncMock(return_value=True)),
        ):
            await svc.run_build(
                build_id,
                MachineImageBuildRequest(name="ubuntu-fail", image_version="1.0.0", iso_path=str(fake_iso)),
            )

        verify_db = TestSession()
        b = verify_db.query(MachineImageBuildRecord).filter_by(id=build_id).first()
        assert b.status == ImageBuildStatus.FAILED.value
        assert "machine-id" in (b.error_message or "")
        img = verify_db.query(MachineImageRecord).filter_by(id=b.image_id).first()
        assert img.status == ImageStatus.FAILED.value
        assert img.status != ImageStatus.AVAILABLE.value
        assert not Path(b.validation_vmx_path).parent.exists()
        verify_db.close()

    @pytest.mark.asyncio
    async def test_startup_recovery_cleans_only_owned_builds_not_unknown_vms(self, tmp_path, monkeypatch):
        db_file = tmp_path / "recovery.db"
        engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
        init_db(target_engine=engine)
        TestSession = sessionmaker(autocommit=False, autoflush=False, bind=engine)

        vm_root = tmp_path / "vms_storage"
        vm_root.mkdir()
        monkeypatch.setattr(settings, "ALLOWED_VM_DIRECTORIES", [vm_root])
        monkeypatch.setattr("app.services.image_builder_worker.SessionLocal", TestSession)

        # User's unrelated VM (must NEVER be touched)
        user_vm_dir = vm_root / "vws-img-builder-unrelated"
        user_vm_dir.mkdir()
        user_vmx = user_vm_dir / "vm.vmx"
        user_vmx.write_text("displayName = \"user\"", encoding="utf-8")

        # Persisted interrupted builder VM
        owned_dir = vm_root / "owned-builder"
        owned_dir.mkdir()
        owned_vmx = owned_dir / "owned-builder.vmx"
        owned_vmx.write_text("displayName = \"owned\"", encoding="utf-8")

        db = TestSession()
        owned_vm = VMRecord(name="owned-builder", vmx_path=str(owned_vmx), status="stopped")
        db.add(owned_vm)
        db.flush()
        build = MachineImageBuildRecord(
            image_name="ubuntu-rec",
            image_version="1.0.0",
            source_iso_path=str(tmp_path / "u.iso"),
            status=ImageBuildStatus.PREPARING_GUEST.value,
            builder_vm_id=owned_vm.id,
            builder_vmx_path=str(owned_vmx),
        )
        db.add(build)
        db.commit()
        build_id = build.id
        db.close()

        mock_driver = MagicMock()
        mock_driver.get_vm_status = AsyncMock(return_value="stopped")
        registry = ImageBuilderWorkerRegistry()
        registry.set_driver(mock_driver)
        await registry.recover_pending_builds()

        verify_db = TestSession()
        rec = verify_db.query(MachineImageBuildRecord).filter_by(id=build_id).first()
        assert rec.status == ImageBuildStatus.FAILED.value
        assert "backend restart" in (rec.error_message or "").lower()
        assert not owned_dir.exists()
        assert user_vmx.exists()  # Unknown VM untouched even with similar name
        verify_db.close()


class TestImageBuildAPIRBAC:
    def test_admin_only_build_endpoints_and_audit(self, client, admin_auth, operator_auth, viewer_auth, tmp_path, monkeypatch):
        admin_headers = admin_auth["headers"]
        operator_headers = operator_auth["headers"]
        viewer_headers = viewer_auth["headers"]

        iso_root = tmp_path / "isos"
        iso_root.mkdir()
        fake_iso = iso_root / "ubuntu-24.04.4-live-server-amd64.iso"
        fake_iso.write_bytes(b"ISO")
        monkeypatch.setattr(settings, "ALLOWED_ISO_DIRECTORIES", [iso_root])

        payload = {
            "name": "ubuntu-24.04-minimal",
            "image_version": "1.0.0",
            "iso_path": str(fake_iso),
        }

        assert client.post("/api/v1/images/builds", json=payload, headers=operator_headers).status_code == 403
        assert client.post("/api/v1/images/builds", json=payload, headers=viewer_headers).status_code == 403
        assert client.get("/api/v1/images/builds", headers=operator_headers).status_code == 403

        with patch("app.api.v1.images.image_builder_worker.submit_build", return_value=True) as mock_sub:
            res = client.post("/api/v1/images/builds", json=payload, headers=admin_headers)
            assert res.status_code == 202
            assert mock_sub.called
            build_id = res.json()["id"]

        list_res = client.get("/api/v1/images/builds", headers=admin_headers)
        assert list_res.status_code == 200
        assert list_res.json()["total"] >= 1

        get_res = client.get(f"/api/v1/images/builds/{build_id}", headers=admin_headers)
        assert get_res.status_code == 200
        assert get_res.json()["status"] == "BUILD_PENDING"
