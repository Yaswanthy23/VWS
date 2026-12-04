"""
Unit & Integration Tests for P6.2 — Machine Image Storage, Driver & Schema Foundation.
"""

import asyncio
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch
import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from app.core.config import settings
from app.core.database import Base, init_db, migrate_db
from app.core.exceptions import (
    ConflictError,
    HypervisorExecutionError,
    PathNotAllowedError,
    SecurityValidationError,
    ValidationError,
    VMOperationTimeoutError,
)
from app.drivers.vmware_workstation import VMwareWorkstationDriver
from app.models.domain import (
    ImageStatus,
    ImageValidationStatus,
    MachineImageCreateRequest,
    MachineImageStateUpdateRequest,
)
from app.models.orm import AuditLogRecord, MachineImageRecord, VMRecord
from app.services.image_service import ImageService
from app.services.image_storage import ImageStorageManager


def _make_sparse_vmdk_header(
    *,
    parent_cid: str = "ffffffff",
    create_type: str = "monolithicSparse",
    sectors: int = 41943040,
) -> bytes:
    descriptor = (
        "# Disk DescriptorFile\n"
        "version=1\n"
        'encoding="windows-1252"\n'
        "CID=12345678\n"
        f"parentCID={parent_cid}\n"
        f'createType="{create_type}"\n'
        f'RW {sectors} SPARSE "disk.vmdk"\n'
    ).encode("latin-1")
    return b"KDMV" + b"\x00" * 508 + descriptor.ljust(1024, b"\x00")


def _make_test_db(tmp_path: Path):
    db_file = tmp_path / "test_p62.db"
    engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
    init_db(target_engine=engine)
    SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    return engine, SessionLocal()


class TestImageStorageAndPaths:
    def test_versioned_path_and_traversal_prevention(self, tmp_path):
        img_root = tmp_path / "images_storage"
        img_root.mkdir()
        mgr = ImageStorageManager(storage_dir=img_root, allowed_directories=[img_root])

        valid_path = mgr.build_versioned_disk_path("ubuntu-24.04-minimal", "1.0.0")
        assert valid_path.is_relative_to(img_root.resolve())
        assert valid_path.name == "ubuntu-24.04-minimal-v1.0.0.vmdk"

        with pytest.raises(SecurityValidationError):
            mgr.build_versioned_disk_path("../escape", "1.0.0")

        with pytest.raises(SecurityValidationError):
            mgr.validate_image_path(img_root / ".." / "outside.vmdk")

        with pytest.raises(PathNotAllowedError):
            mgr.validate_image_path(tmp_path / "other_dir" / "bad.vmdk")

        with pytest.raises(SecurityValidationError):
            mgr.validate_image_path(img_root / "not_a_disk.raw")


class TestDatabaseMigrations:
    def test_idempotent_migration_adds_source_image_id_without_data_loss(self, tmp_path):
        db_file = tmp_path / "legacy.db"
        engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})

        # Simulate pre-P6.2 'vms' table without source_image_id
        with engine.connect() as conn:
            conn.execute(text("""
                CREATE TABLE vms (
                    id INTEGER PRIMARY KEY,
                    name VARCHAR(255) NOT NULL,
                    vmx_path VARCHAR(1024) UNIQUE NOT NULL,
                    status VARCHAR(50) NOT NULL DEFAULT 'stopped',
                    description TEXT,
                    cpus INTEGER DEFAULT 1,
                    memory_mb INTEGER DEFAULT 1024,
                    guest_os VARCHAR(100) DEFAULT 'other',
                    created_at DATETIME,
                    updated_at DATETIME
                );
            """))
            conn.execute(
                text("INSERT INTO vms (id, name, vmx_path, status) VALUES (1, 'existing-vm', :vmx_path, 'stopped');"),
                {"vmx_path": r"C:\vms\existing.vmx"},
            )
            conn.commit()

        # Run init_db (creates machine_images and runs migrate_db)
        init_db(target_engine=engine)
        # Second run must be idempotent
        migrate_db(target_engine=engine)

        with engine.connect() as conn:
            fk_status = conn.execute(text("PRAGMA foreign_keys;")).scalar()
            assert fk_status == 1

            cols = {r[1] for r in conn.execute(text("PRAGMA table_info(vms);")).fetchall()}
            assert "source_image_id" in cols
            row = conn.execute(text("SELECT name, vmx_path FROM vms WHERE id = 1;")).fetchone()
            assert row == ("existing-vm", "C:\\vms\\existing.vmx")
            tables = {r[0] for r in conn.execute(text("SELECT name FROM sqlite_master WHERE type='table';")).fetchall()}
            assert "machine_images" in tables

            # Inspect actual SQLite indexes on machine_images
            indexes = {
                r[1]: r[2]
                for r in conn.execute(text("PRAGMA index_list(machine_images);")).fetchall()
            }
            assert indexes.get("uq_machine_images_disk_path_nocase") == 1
            assert indexes.get("uq_machine_images_name_version_nocase") == 1

            # Verify case-insensitive uniqueness and direct SQLite ON DELETE RESTRICT
            conn.execute(
                text(
                    "INSERT INTO machine_images "
                    "(id, name, os_type, os_version, image_version, disk_path, disk_format, disk_controller, firmware_type, virtual_disk_size, physical_disk_size, status, validation_status) "
                    "VALUES (10, 'ImgA', 'ubuntu-64', '24.04', '1.0.0', 'C:\\images\\imga.vmdk', 'monolithicSparse', 'lsilogic', 'bios', 20, 0, 'AVAILABLE', 'PASSED');"
                )
            )
            conn.commit()
            with pytest.raises(Exception):
                conn.execute(
                    text(
                        "INSERT INTO machine_images "
                        "(id, name, os_type, os_version, image_version, disk_path, disk_format, disk_controller, firmware_type, virtual_disk_size, physical_disk_size, status, validation_status) "
                        "VALUES (11, 'imga', 'ubuntu-64', '24.04', '1.0.0', 'C:\\images\\other.vmdk', 'monolithicSparse', 'lsilogic', 'bios', 20, 0, 'CREATING', 'PENDING');"
                    )
                )
            with pytest.raises(Exception):
                conn.execute(
                    text(
                        "INSERT INTO machine_images "
                        "(id, name, os_type, os_version, image_version, disk_path, disk_format, disk_controller, firmware_type, virtual_disk_size, physical_disk_size, status, validation_status) "
                        "VALUES (12, 'ImgB', 'ubuntu-64', '24.04', '1.0.0', 'C:\\IMAGES\\IMGA.VMDK', 'monolithicSparse', 'lsilogic', 'bios', 20, 0, 'CREATING', 'PENDING');"
                    )
                )

            conn.execute(
                text(
                    "INSERT INTO vms (id, name, vmx_path, status, source_image_id) "
                    "VALUES (2, 'dep-vm', 'C:\\vms\\dep.vmx', 'stopped', 10);"
                )
            )
            conn.commit()
            with pytest.raises(Exception):
                conn.execute(text("DELETE FROM machine_images WHERE id = 10;"))
                conn.commit()


class TestDriverIndependentClone:
    @pytest.mark.asyncio
    async def test_clone_disk_independent_args_and_verification(self, tmp_path):
        dummy_vdisk = tmp_path / "vmware-vdiskmanager.exe"
        dummy_vmrun = tmp_path / "vmrun.exe"
        dummy_vdisk.touch()
        dummy_vmrun.touch()

        driver = VMwareWorkstationDriver(vmrun_path=dummy_vmrun, vdiskmanager_path=dummy_vdisk)
        src = tmp_path / "images" / "base.vmdk"
        src.parent.mkdir(parents=True)
        src.write_bytes(_make_sparse_vmdk_header())
        dst = tmp_path / "vms" / "clone1" / "clone1.vmdk"

        async def fake_exec(*args, **kwargs):
            # Simulate vmware-vdiskmanager -r <src> -t 0 <dst> writing valid independent VMDK
            Path(args[-1]).write_bytes(_make_sparse_vmdk_header())
            proc = MagicMock()
            proc.returncode = 0
            proc.communicate = AsyncMock(return_value=(b"Virtual disk conversion complete", b""))
            return proc

        with patch("asyncio.create_subprocess_exec", side_effect=fake_exec) as mock_exec:
            result = await driver.clone_disk_independent(src, dst)

        call_args = mock_exec.call_args[0]
        assert call_args == (
            str(dummy_vdisk),
            "-r",
            str(src.resolve()),
            "-t",
            "0",
            str(dst.resolve()),
        )
        assert result["independent"] is True
        assert result["disk_format"] == "monolithicSparse"
        assert result["virtual_size_gb"] == 20

    @pytest.mark.asyncio
    async def test_clone_disk_rejects_linked_or_existing_dest_and_handles_failures(self, tmp_path):
        dummy_vdisk = tmp_path / "vmware-vdiskmanager.exe"
        dummy_vmrun = tmp_path / "vmrun.exe"
        dummy_vdisk.touch()
        dummy_vmrun.touch()
        driver = VMwareWorkstationDriver(vmrun_path=dummy_vmrun, vdiskmanager_path=dummy_vdisk)

        src = tmp_path / "base.vmdk"
        src.write_bytes(_make_sparse_vmdk_header())
        dst = tmp_path / "existing.vmdk"
        dst.write_bytes(b"already-here")

        # Never overwrite existing destination
        with pytest.raises(FileExistsError):
            await driver.clone_disk_independent(src, dst)

        # Reject non-independent descriptor (parentCID != ffffffff)
        dst2 = tmp_path / "linked.vmdk"

        async def fake_linked(*args, **kwargs):
            Path(args[-1]).write_bytes(_make_sparse_vmdk_header(parent_cid="deadbeef"))
            proc = MagicMock()
            proc.returncode = 0
            proc.communicate = AsyncMock(return_value=(b"", b""))
            return proc

        with patch("asyncio.create_subprocess_exec", side_effect=fake_linked):
            with pytest.raises(HypervisorExecutionError, match="not independent"):
                await driver.clone_disk_independent(src, dst2)
        assert not dst2.exists()  # cleaned up partial file

        # Command failure & timeout handling
        dst3 = tmp_path / "fail.vmdk"
        proc_fail = MagicMock()
        proc_fail.returncode = 1
        proc_fail.communicate = AsyncMock(return_value=(b"", b"Disk error"))
        with patch("asyncio.create_subprocess_exec", return_value=proc_fail):
            with pytest.raises(HypervisorExecutionError, match="Disk error"):
                await driver.clone_disk_independent(src, dst3)

        proc_timeout = MagicMock()
        proc_timeout.kill = MagicMock()
        proc_timeout.wait = AsyncMock()
        proc_timeout.communicate = AsyncMock(side_effect=asyncio.TimeoutError())
        with patch("asyncio.create_subprocess_exec", return_value=proc_timeout):
            with pytest.raises(VMOperationTimeoutError):
                await driver.clone_disk_independent(src, dst3, timeout=1)


class TestImageLifecycleAndDependencies:
    def test_metadata_duplicate_protection_state_transitions_and_immutability(self, tmp_path):
        _, db = _make_test_db(tmp_path)
        img_root = tmp_path / "images_storage"
        img_root.mkdir()
        storage = ImageStorageManager(storage_dir=img_root, allowed_directories=[img_root])
        svc = ImageService(db=db, storage_manager=storage)

        created = svc.register_image_metadata(
            MachineImageCreateRequest(
                name="ubuntu-24.04-minimal",
                description="Minimal Ubuntu 24.04",
                os_type="ubuntu-64",
                os_version="24.04",
                image_version="1.0.0",
                virtual_disk_size=20,
            ),
            user_id="1",
        )
        assert created.status == ImageStatus.CREATING
        assert created.validation_status == ImageValidationStatus.PENDING

        # Duplicate name + version rejected (case-insensitive)
        with pytest.raises(ConflictError):
            svc.register_image_metadata(
                MachineImageCreateRequest(
                    name="UBUNTU-24.04-MINIMAL",
                    image_version="1.0.0",
                    virtual_disk_size=20,
                )
            )

        # Invalid transition CREATING -> AVAILABLE directly
        with pytest.raises(ValidationError):
            svc.transition_state(created.id, MachineImageStateUpdateRequest(status=ImageStatus.AVAILABLE))

        # CREATING -> VALIDATING
        svc.transition_state(created.id, MachineImageStateUpdateRequest(status=ImageStatus.VALIDATING))

        # VALIDATING -> AVAILABLE requires validation_status=PASSED
        with pytest.raises(ValidationError):
            svc.transition_state(created.id, MachineImageStateUpdateRequest(status=ImageStatus.AVAILABLE))

        # Write dummy VMDK file so read-only protection can be verified
        vmdk_file = Path(created.disk_path)
        vmdk_file.write_bytes(_make_sparse_vmdk_header())

        available = svc.transition_state(
            created.id,
            MachineImageStateUpdateRequest(
                status=ImageStatus.AVAILABLE,
                validation_status=ImageValidationStatus.PASSED,
                physical_disk_size=vmdk_file.stat().st_size,
            ),
        )
        assert available.status == ImageStatus.AVAILABLE

        # AVAILABLE image is immutable
        with pytest.raises(ConflictError, match="immutable"):
            svc.transition_state(created.id, MachineImageStateUpdateRequest(status=ImageStatus.FAILED))

        # Dependent VM blocks deletion
        vm = VMRecord(
            name="vm-from-img",
            vmx_path=str(tmp_path / "vms" / "vm1.vmx"),
            status="stopped",
            source_image_id=created.id,
        )
        db.add(vm)
        db.commit()

        with pytest.raises(ConflictError, match="reference this image"):
            svc.delete_image(created.id)

        # Removing dependency allows deletion
        db.delete(vm)
        db.commit()
        svc.delete_image(created.id)
        assert db.query(MachineImageRecord).filter_by(id=created.id).first() is None

        # Verify audit logs were recorded
        actions = [a.action for a in db.query(AuditLogRecord).all()]
        assert "image_register" in actions
        assert "image_transition" in actions
        assert "image_delete" in actions


class TestImageAPIRBAC:
    def test_rbac_and_path_redaction(self, client, admin_auth, operator_auth, viewer_auth, tmp_path, monkeypatch):
        admin_headers = admin_auth["headers"]
        operator_headers = operator_auth["headers"]
        viewer_headers = viewer_auth["headers"]

        img_root = tmp_path / "images_storage"
        img_root.mkdir()
        monkeypatch.setattr(settings, "IMAGE_STORAGE_DIR", img_root)
        monkeypatch.setattr(settings, "ALLOWED_IMAGE_DIRECTORIES", [img_root])

        payload = {
            "name": "ubuntu-minimal",
            "os_type": "ubuntu-64",
            "os_version": "24.04",
            "image_version": "1.0.0",
            "virtual_disk_size": 20,
        }

        # Operator & Viewer cannot register images
        assert client.post("/api/v1/images", json=payload, headers=operator_headers).status_code == 403
        assert client.post("/api/v1/images", json=payload, headers=viewer_headers).status_code == 403

        # Admin can register and sees disk_path
        res = client.post("/api/v1/images", json=payload, headers=admin_headers)
        assert res.status_code == 201
        data = res.json()
        assert data["disk_path"] is not None
        image_id = data["id"]

        # Operator/Viewer can list/read but disk_path is redacted (None)
        op_list = client.get("/api/v1/images", headers=operator_headers)
        assert op_list.status_code == 200
        assert op_list.json()["images"][0]["disk_path"] is None

        vw_get = client.get(f"/api/v1/images/{image_id}", headers=viewer_headers)
        assert vw_get.status_code == 200
        assert vw_get.json()["disk_path"] is None

        # Operator cannot transition or delete
        assert client.patch(
            f"/api/v1/images/{image_id}/state",
            json={"status": "VALIDATING"},
            headers=operator_headers,
        ).status_code == 403
        assert client.delete(f"/api/v1/images/{image_id}", headers=operator_headers).status_code == 403

        # Admin can delete
        assert client.delete(f"/api/v1/images/{image_id}", headers=admin_headers).status_code == 204


class TestImageRBACAndPathRedactionSync:
    def test_role_permissions_and_disk_path_visibility(self, tmp_path):
        from app.api.v1.images import get_image, list_images
        from app.core.auth_context import SessionAuthContext, get_role_permissions
        from app.models.orm import SessionRecord, UserRecord

        _, db = _make_test_db(tmp_path)
        img_root = tmp_path / "images_storage"
        img_root.mkdir()
        storage = ImageStorageManager(storage_dir=img_root, allowed_directories=[img_root])
        svc = ImageService(db=db, storage_manager=storage)

        created = svc.register_image_metadata(
            MachineImageCreateRequest(name="ubuntu-sync", image_version="1.0.0", virtual_disk_size=20)
        )

        admin_ctx = SessionAuthContext(
            user=UserRecord(id=1, username="admin", password_hash="x", role="admin", is_active=True),
            session=SessionRecord(id=1, user_id=1, token_id="t1"),
            token_claims={},
            permissions=get_role_permissions("admin"),
        )
        operator_ctx = SessionAuthContext(
            user=UserRecord(id=2, username="op", password_hash="x", role="operator", is_active=True),
            session=SessionRecord(id=2, user_id=2, token_id="t2"),
            token_claims={},
            permissions=get_role_permissions("operator"),
        )
        viewer_ctx = SessionAuthContext(
            user=UserRecord(id=3, username="vw", password_hash="x", role="viewer", is_active=True),
            session=SessionRecord(id=3, user_id=3, token_id="t3"),
            token_claims={},
            permissions=get_role_permissions("viewer"),
        )

        assert admin_ctx.has_permission("image:write") is True
        assert admin_ctx.has_permission("image:delete") is True
        assert operator_ctx.has_permission("image:read") is True
        assert operator_ctx.has_permission("image:write") is False
        assert viewer_ctx.has_permission("image:read") is True
        assert viewer_ctx.has_permission("image:delete") is False

        admin_list = list_images(current_user=admin_ctx, service=svc)
        assert admin_list.images[0].disk_path is not None

        op_list = list_images(current_user=operator_ctx, service=svc)
        assert op_list.images[0].disk_path is None

        vw_item = get_image(created.id, current_user=viewer_ctx, service=svc)
        assert vw_item.disk_path is None
