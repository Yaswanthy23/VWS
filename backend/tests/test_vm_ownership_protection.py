"""
Task 5 — Production VM Ownership Protection Tests (Mocked VMware, Isolated DB).
"""

import sqlite3
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from app.api.deps import get_current_session_user, get_db, get_hypervisor_driver
from app.core.auth_context import SessionAuthContext
from app.core.config import settings
from app.core.database import init_db, migrate_db
from app.core.exceptions import OwnershipProtectionError
from app.main import app
from app.models.domain import (
    CloudInitProvisionConfig,
    ImageStatus,
    ImageValidationStatus,
    NetworkMode,
    ProvisionVMRequest,
    RegisterVMRequest,
    VMOwnershipStatus,
    VMStatus,
)
from app.models.orm import AuditLogRecord, MachineImageRecord, VMRecord
from app.services.discovery_service import DiscoveryService
from app.services.provisioning_service import VMProvisioningService
from app.services.vm_service import VMService


def _make_db(tmp_path):
    db_file = tmp_path / "ownership.db"
    engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
    init_db(target_engine=engine)
    return engine, sessionmaker(bind=engine)


def _mock_driver():
    d = MagicMock()
    d.get_vm_status = AsyncMock(return_value=VMStatus.STOPPED)
    d.start = AsyncMock()
    d.stop = AsyncMock()
    d.graceful_restart = AsyncMock()
    d.hard_reset = AsyncMock()
    d.suspend = AsyncMock()
    d.create_disk = AsyncMock()
    d.expand_disk = AsyncMock()
    d.clone_disk_independent = AsyncMock()
    return d


def _create_vmx(tmp_path, name: str):
    vm_dir = tmp_path / "vms" / name
    vm_dir.mkdir(parents=True, exist_ok=True)
    vmx = vm_dir / f"{name}.vmx"
    vmx.write_text(
        f'.encoding = "windows-1252"\ndisplayName = "{name}"\nguestOS = "ubuntu-64"\nnumvcpus = "2"\nmemsize = "2048"\n',
        encoding="utf-8",
    )
    vmdk = vm_dir / f"{name}.vmdk"
    vmdk.write_bytes(b"KDMV" + b"\x00" * 512)
    return vmx


@pytest.mark.asyncio
async def test_discovery_readonly_and_manual_register_defaults_to_unclassified(tmp_path, monkeypatch):
    _, Sess = _make_db(tmp_path)
    db = Sess()
    vm_root = tmp_path / "vms"
    vmx = _create_vmx(tmp_path, "prod-legacy")
    monkeypatch.setattr(settings, "ALLOWED_VM_DIRECTORIES", [vm_root])
    monkeypatch.setattr(settings, "VM_SEARCH_PATHS", [vm_root])

    driver = _mock_driver()
    disc = await DiscoveryService(driver=driver).scan_directories(db)
    assert disc.total_found == 1
    assert disc.vms[0].is_registered is False
    assert disc.vms[0].ownership_status == VMOwnershipStatus.UNCLASSIFIED
    assert db.query(VMRecord).count() == 0

    reg = await VMService(driver=driver).register_vm(db, RegisterVMRequest(vmx_path=str(vmx)))
    assert reg.ownership_status == VMOwnershipStatus.UNCLASSIFIED
    db.close()


@pytest.mark.asyncio
async def test_provisioning_assigns_vws_managed(tmp_path, monkeypatch):
    import hashlib
    _, Sess = _make_db(tmp_path)
    db = Sess()
    vm_root = tmp_path / "vms"
    img_root = tmp_path / "imgs"
    vm_root.mkdir()
    img_root.mkdir()
    monkeypatch.setattr(settings, "ALLOWED_VM_DIRECTORIES", [vm_root])
    monkeypatch.setattr(settings, "ALLOWED_IMAGE_DIRECTORIES", [img_root])
    monkeypatch.setattr(settings, "IMAGE_STORAGE_DIR", img_root)
    monkeypatch.setattr("app.services.provisioning_service.get_disk_usage_gb", lambda _: (100.0, 80.0, True))

    src = img_root / "u.vmdk"
    raw = (
        b"KDMV" + b"\x00" * 508 +
        b'# Disk DescriptorFile\nversion=1\nCID=0e0bac0e\nparentCID=ffffffff\ncreateType="monolithicSparse"\n'
    ).ljust(2048, b"\x00")
    src.write_bytes(raw)
    img = MachineImageRecord(
        name="ubuntu-24.04-minimal", image_version="1.0.0", disk_path=str(src),
        virtual_disk_size=20, physical_disk_size=len(raw), checksum_sha256=hashlib.sha256(raw).hexdigest(),
        status=ImageStatus.AVAILABLE.value, validation_status=ImageValidationStatus.PASSED.value,
    )
    db.add(img)
    db.commit()

    driver = _mock_driver()

    async def _clone(source_vmdk, dest_vmdk, timeout=300):
        dest_vmdk.write_bytes(raw)

    driver.clone_disk_independent = AsyncMock(side_effect=_clone)
    res = await VMProvisioningService(driver=driver).provision_vm(
        db=db,
        req=ProvisionVMRequest(
            name="vws-owned",
            guest_os="ubuntu-64",
            storage_directory=str(vm_root),
            cpus=2,
            memory_mb=2048,
            disk_gb=20,
            network_mode=NetworkMode.NAT,
            source_image_id=img.id,
            start_after_creation=False,
            cloud_init=CloudInitProvisionConfig(hostname="vws-owned", username="ubuntu", password="Password123!"),
        ),
        user_id="1",
    )
    assert res.vm.ownership_status == VMOwnershipStatus.VWS_MANAGED
    db.close()


def test_api_enforces_ownership_across_all_8_operations_and_reclassification_rbac(tmp_path, monkeypatch):
    _, Sess = _make_db(tmp_path)
    db = Sess()
    vm_root = tmp_path / "vms"
    monkeypatch.setattr(settings, "ALLOWED_VM_DIRECTORIES", [vm_root])

    driver = _mock_driver()
    admin_ctx = SessionAuthContext(
        user=MagicMock(id=1, username="admin", role="admin", is_active=True),
        session=MagicMock(), token_claims={}, permissions={"*"},
    )
    op_ctx = SessionAuthContext(
        user=MagicMock(id=2, username="op", role="operator", is_active=True),
        session=MagicMock(), token_claims={}, permissions={"vm:read", "vm:control"},
    )

    def _override_db():
        yield db

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_hypervisor_driver] = lambda: driver
    app.dependency_overrides[get_current_session_user] = lambda: admin_ctx
    client = TestClient(app)

    try:
        for status_val in (VMOwnershipStatus.PROTECTED_EXTERNAL, VMOwnershipStatus.UNCLASSIFIED, VMOwnershipStatus.VWS_MANAGED):
            vmx = _create_vmx(tmp_path, f"vm-{status_val.value.lower()}")
            rec = VMRecord(
                name=f"vm-{status_val.value.lower()}",
                vmx_path=str(vmx.resolve()),
                status="stopped",
                cpus=2,
                memory_mb=2048,
                guest_os="ubuntu-64",
                ownership_status=status_val.value,
            )
            db.add(rec)
            db.commit()
            db.refresh(rec)

            ops = [
                ("post", f"/api/v1/vms/{rec.id}/start", {"gui": False}),
                ("post", f"/api/v1/vms/{rec.id}/stop", {"mode": "soft", "confirm": False}),
                ("post", f"/api/v1/vms/{rec.id}/restart", {}),
                ("post", f"/api/v1/vms/{rec.id}/reset", {"confirm": True}),
                ("post", f"/api/v1/vms/{rec.id}/suspend", {"mode": "soft"}),
                ("patch", f"/api/v1/vms/{rec.id}/hardware", {"cpus": 4}),
                ("delete", f"/api/v1/vms/{rec.id}?delete_files=false", None),
            ]
            if status_val in (VMOwnershipStatus.PROTECTED_EXTERNAL, VMOwnershipStatus.UNCLASSIFIED):
                for method, url, body in ops:
                    r = getattr(client, method)(url, json=body) if body is not None else getattr(client, method)(url)
                    assert r.status_code == 403, f"Expected 403 for {status_val} on {url}, got {r.status_code}"
                # Also verify delete_files=true is blocked
                assert client.delete(f"/api/v1/vms/{rec.id}?delete_files=true").status_code == 403
                driver.start.assert_not_called()
                driver.stop.assert_not_called()
                driver.graceful_restart.assert_not_called()
                driver.hard_reset.assert_not_called()
                driver.suspend.assert_not_called()
            else:
                # VWS_MANAGED: all operations allowed (mock status appropriately per op)
                driver.get_vm_status = AsyncMock(return_value=VMStatus.STOPPED)
                assert client.post(f"/api/v1/vms/{rec.id}/start", json={"gui": False}).status_code == 200
                driver.get_vm_status = AsyncMock(return_value=VMStatus.RUNNING)
                assert client.post(f"/api/v1/vms/{rec.id}/stop", json={"mode": "soft", "confirm": False}).status_code == 200
                assert client.post(f"/api/v1/vms/{rec.id}/restart", json={}).status_code == 200
                assert client.post(f"/api/v1/vms/{rec.id}/reset", json={"confirm": True}).status_code == 200
                assert client.post(f"/api/v1/vms/{rec.id}/suspend", json={"mode": "soft"}).status_code == 200
                driver.get_vm_status = AsyncMock(return_value=VMStatus.STOPPED)
                assert client.patch(f"/api/v1/vms/{rec.id}/hardware", json={"cpus": 4}).status_code == 200
                assert client.delete(f"/api/v1/vms/{rec.id}?delete_files=true").status_code == 204
                # Create another VWS_MANAGED VM to verify unregister (delete_files=false)
                vmx2 = _create_vmx(tmp_path, "vm-unreg")
                rec2 = VMRecord(
                    name="vm-unreg", vmx_path=str(vmx2.resolve()), status="stopped",
                    cpus=2, memory_mb=2048, guest_os="ubuntu-64", ownership_status=VMOwnershipStatus.VWS_MANAGED.value,
                )
                db.add(rec2)
                db.commit()
                assert client.delete(f"/api/v1/vms/{rec2.id}?delete_files=false").status_code == 204

        # Non-admin operator cannot reclassify ownership -> 403
        prot_vm = db.query(VMRecord).filter_by(name="vm-protected_external").first()
        app.dependency_overrides[get_current_session_user] = lambda: op_ctx
        assert client.patch(
            f"/api/v1/vms/{prot_vm.id}/ownership",
            json={"ownership_status": "VWS_MANAGED", "reason": "unauthorized"},
        ).status_code == 403

        # Admin reclassifies PROTECTED_EXTERNAL -> VWS_MANAGED and writes audit log
        app.dependency_overrides[get_current_session_user] = lambda: admin_ctx
        r_reclass = client.patch(
            f"/api/v1/vms/{prot_vm.id}/ownership",
            json={"ownership_status": "VWS_MANAGED", "reason": "Approved migration"},
        )
        assert r_reclass.status_code == 200
        assert r_reclass.json()["ownership_status"] == "VWS_MANAGED"

        audit = db.query(AuditLogRecord).filter_by(action="OWNERSHIP_RECLASSIFY", vm_id=prot_vm.id).first()
        assert audit is not None
        assert "PROTECTED_EXTERNAL" in audit.details
        assert "VWS_MANAGED" in audit.details
        assert "admin" in audit.details
    finally:
        app.dependency_overrides.clear()
        db.close()


def test_existing_vm_migration_provenance_classification_and_idempotency(tmp_path):
    db_file = tmp_path / "legacy_pre_task5.db"
    conn = sqlite3.connect(db_file)
    conn.executescript(
        """
        CREATE TABLE machine_images (id INTEGER PRIMARY KEY, name TEXT, image_version TEXT, disk_path TEXT);
        INSERT INTO machine_images VALUES (1, 'ubuntu', '1.0.0', 'C:\\\\img.vmdk');
        CREATE TABLE vms (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            vmx_path TEXT NOT NULL UNIQUE,
            status TEXT NOT NULL,
            description TEXT,
            cpus INTEGER,
            memory_mb INTEGER,
            guest_os TEXT,
            source_image_id INTEGER REFERENCES machine_images(id) ON DELETE RESTRICT,
            created_at TEXT,
            updated_at TEXT
        );
        CREATE TABLE vm_installations (id INTEGER PRIMARY KEY, vm_id INTEGER UNIQUE);
        CREATE TABLE audit_logs (id INTEGER PRIMARY KEY, vm_id INTEGER, action TEXT, status TEXT);
        INSERT INTO vms (id, name, vmx_path, status, source_image_id) VALUES (1, 'golden-vm', 'C:\\\\vms\\\\1.vmx', 'stopped', 1);
        INSERT INTO vms (id, name, vmx_path, status, source_image_id) VALUES (2, 'iso-provisioned', 'C:\\\\vms\\\\2.vmx', 'stopped', NULL);
        INSERT INTO vm_installations VALUES (1, 2);
        INSERT INTO vms (id, name, vmx_path, status, source_image_id) VALUES (3, 'legacy-prod', 'C:\\\\vms\\\\3.vmx', 'running', NULL);
        """
    )
    conn.commit()
    conn.close()

    engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
    migrate_db(target_engine=engine)

    with engine.connect() as c:
        rows = dict(c.execute(text("SELECT id, ownership_status FROM vms ORDER BY id")).fetchall())
        assert rows == {1: "VWS_MANAGED", 2: "VWS_MANAGED", 3: "UNCLASSIFIED"}

        # Admin marks VM 3 as PROTECTED_EXTERNAL; re-running migrate_db must preserve it
        c.execute(text("UPDATE vms SET ownership_status = 'PROTECTED_EXTERNAL' WHERE id = 3"))
        c.commit()

    migrate_db(target_engine=engine)
    with engine.connect() as c:
        rows_after = dict(c.execute(text("SELECT id, ownership_status FROM vms ORDER BY id")).fetchall())
        assert rows_after == {1: "VWS_MANAGED", 2: "VWS_MANAGED", 3: "PROTECTED_EXTERNAL"}


def test_sqlite_vm_id_reuse_does_not_false_classify_as_vws_managed(tmp_path):
    """
    Reusing a deleted VM's SQLite ID for a different external VM must NOT match
    historical PROVISION audit logs by vm_id alone when vmx_path differs.
    """
    db_file = tmp_path / "id_reuse.db"
    conn = sqlite3.connect(db_file)
    conn.executescript(
        """
        CREATE TABLE machine_images (id INTEGER PRIMARY KEY, name TEXT, image_version TEXT, disk_path TEXT);
        CREATE TABLE vms (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            vmx_path TEXT NOT NULL UNIQUE,
            status TEXT NOT NULL,
            description TEXT,
            cpus INTEGER,
            memory_mb INTEGER,
            guest_os TEXT,
            source_image_id INTEGER,
            created_at TEXT,
            updated_at TEXT
        );
        CREATE TABLE vm_installations (id INTEGER PRIMARY KEY, vm_id INTEGER UNIQUE);
        CREATE TABLE audit_logs (
            id INTEGER PRIMARY KEY,
            vm_id INTEGER,
            vm_name TEXT,
            vmx_path TEXT,
            action TEXT,
            status TEXT
        );
        -- Old provisioned VM (ID=5) was deleted, leaving its PROVISION audit entry behind
        INSERT INTO audit_logs (id, vm_id, vm_name, vmx_path, action, status)
        VALUES (1, 5, 'old-vws-vm', 'C:\\vms\\old-vws\\old-vws.vmx', 'PROVISION', 'success');

        -- Different external VM registered later reusing ID=5
        INSERT INTO vms (id, name, vmx_path, status, source_image_id)
        VALUES (5, 'external-prod', 'D:\\external\\prod.vmx', 'running', NULL);

        -- Matching-path provisioned VM (ID=6) with Windows/slash normalization difference
        INSERT INTO audit_logs (id, vm_id, vm_name, vmx_path, action, status)
        VALUES (2, 6, 'vws-vm-6', 'c:/vms/vws6/vws6.vmx', 'PROVISION', 'success');
        INSERT INTO vms (id, name, vmx_path, status, source_image_id)
        VALUES (6, 'vws-vm-6', 'C:\\vms\\vws6\\vws6.vmx', 'stopped', NULL);
        """
    )
    conn.commit()
    conn.close()

    engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
    migrate_db(target_engine=engine)

    with engine.connect() as c:
        rows = dict(c.execute(text("SELECT id, ownership_status FROM vms ORDER BY id")).fetchall())
        assert rows == {5: "UNCLASSIFIED", 6: "VWS_MANAGED"}


def test_installation_retry_and_power_hard_ops_ownership_enforcement(tmp_path, monkeypatch):
    from app.models.domain import InstallationStatus
    from app.models.orm import VMInstallationRecord
    from app.services.installation_worker import installation_worker

    _, Sess = _make_db(tmp_path)
    db = Sess()
    vm_root = tmp_path / "vms"
    monkeypatch.setattr(settings, "ALLOWED_VM_DIRECTORIES", [vm_root])

    driver = _mock_driver()
    admin_ctx = SessionAuthContext(
        user=MagicMock(id=1, username="admin", role="admin", is_active=True),
        session=MagicMock(), token_claims={}, permissions={"*"},
    )
    viewer_ctx = SessionAuthContext(
        user=MagicMock(id=3, username="viewer", role="viewer", is_active=True),
        session=MagicMock(), token_claims={}, permissions={"vm:read", "image:read", "audit:read"},
    )

    def _override_db():
        yield db

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_hypervisor_driver] = lambda: driver
    app.dependency_overrides[get_current_session_user] = lambda: admin_ctx
    client = TestClient(app)

    submit_mock = MagicMock(return_value=True)
    monkeypatch.setattr(installation_worker, "submit_installation", submit_mock)
    monkeypatch.setattr(installation_worker, "is_running", lambda vm_id: False)

    try:
        for idx, status_val in enumerate(
            (VMOwnershipStatus.PROTECTED_EXTERNAL, VMOwnershipStatus.UNCLASSIFIED, VMOwnershipStatus.VWS_MANAGED),
            start=1,
        ):
            vmx = _create_vmx(tmp_path, f"retry-vm-{idx}")
            rec = VMRecord(
                name=f"retry-vm-{idx}",
                vmx_path=str(vmx.resolve()),
                status="stopped",
                cpus=2,
                memory_mb=2048,
                guest_os="ubuntu-64",
                ownership_status=status_val.value,
            )
            db.add(rec)
            db.commit()
            db.refresh(rec)

            inst = VMInstallationRecord(
                vm_id=rec.id,
                status=InstallationStatus.FAILED,
                guest_os="ubuntu-64",
                real_name="ubuntu",
                hostname=f"host-{idx}",
                username="ubuntu",
                instance_id=f"iid-{idx}",
                seed_iso_path=str(vmx.parent / "seed.iso"),
                boot_iso_path=str(vmx.parent / "boot.iso"),
            )
            db.add(inst)
            db.commit()

            if status_val in (VMOwnershipStatus.PROTECTED_EXTERNAL, VMOwnershipStatus.UNCLASSIFIED):
                assert client.post(f"/api/v1/vms/{rec.id}/installation/retry").status_code == 403
                # Direct worker call also blocked
                with pytest.raises(OwnershipProtectionError):
                    installation_worker.retry_installation(rec.id, db=db)

                # Unified /power endpoint blocked
                for payload in (
                    {"action": "start"},
                    {"action": "stop", "mode": "hard", "confirm": True},
                    {"action": "reset", "mode": "hard", "confirm": True},
                    {"action": "suspend", "mode": "hard"},
                ):
                    assert client.post(f"/api/v1/vms/{rec.id}/power", json=payload).status_code == 403

                # Explicit hard stop, hard reset, hard suspend blocked
                assert client.post(f"/api/v1/vms/{rec.id}/stop", json={"mode": "hard", "confirm": True}).status_code == 403
                assert client.post(f"/api/v1/vms/{rec.id}/reset", json={"confirm": True}).status_code == 403
                assert client.post(f"/api/v1/vms/{rec.id}/suspend", json={"mode": "hard"}).status_code == 403
            else:
                # Viewer denied retry via RBAC (403) even when VWS_MANAGED
                app.dependency_overrides[get_current_session_user] = lambda: viewer_ctx
                assert client.post(f"/api/v1/vms/{rec.id}/installation/retry").status_code == 403

                # Admin allowed retry on VWS_MANAGED
                app.dependency_overrides[get_current_session_user] = lambda: admin_ctx
                r_ok = client.post(f"/api/v1/vms/{rec.id}/installation/retry")
                assert r_ok.status_code == 200
                assert submit_mock.call_count == 1
    finally:
        app.dependency_overrides.clear()
        db.close()


def test_reclassification_validation_viewer_rbac_and_audit_rollback(tmp_path, monkeypatch):
    from app.repositories.audit_repo import AuditRepository

    _, Sess = _make_db(tmp_path)
    db = Sess()
    vm_root = tmp_path / "vms"
    monkeypatch.setattr(settings, "ALLOWED_VM_DIRECTORIES", [vm_root])

    driver = _mock_driver()
    admin_ctx = SessionAuthContext(
        user=MagicMock(id=1, username="admin", role="admin", is_active=True),
        session=MagicMock(), token_claims={}, permissions={"*"},
    )
    viewer_ctx = SessionAuthContext(
        user=MagicMock(id=3, username="viewer", role="viewer", is_active=True),
        session=MagicMock(), token_claims={}, permissions={"vm:read"},
    )

    def _override_db():
        yield db

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_hypervisor_driver] = lambda: driver
    client = TestClient(app)

    try:
        vmx = _create_vmx(tmp_path, "reclass-vm")
        rec = VMRecord(
            name="reclass-vm",
            vmx_path=str(vmx.resolve()),
            status="stopped",
            cpus=2,
            memory_mb=2048,
            guest_os="ubuntu-64",
            ownership_status=VMOwnershipStatus.PROTECTED_EXTERNAL.value,
        )
        db.add(rec)
        db.commit()
        db.refresh(rec)

        # Viewer cannot reclassify -> 403
        app.dependency_overrides[get_current_session_user] = lambda: viewer_ctx
        assert client.patch(
            f"/api/v1/vms/{rec.id}/ownership",
            json={"ownership_status": "VWS_MANAGED", "reason": "viewer attempt"},
        ).status_code == 403

        # Admin: invalid enum -> 422
        app.dependency_overrides[get_current_session_user] = lambda: admin_ctx
        assert client.patch(
            f"/api/v1/vms/{rec.id}/ownership",
            json={"ownership_status": "INVALID_STATE", "reason": "bad"},
        ).status_code == 422

        # Admin: promoting to VWS_MANAGED without reason -> 400
        assert client.patch(
            f"/api/v1/vms/{rec.id}/ownership",
            json={"ownership_status": "VWS_MANAGED", "reason": "   "},
        ).status_code == 400
        assert client.patch(
            f"/api/v1/vms/{rec.id}/ownership",
            json={"ownership_status": "VWS_MANAGED"},
        ).status_code == 400

        # Audit failure rolls back ownership change atomically
        def _fail_audit(*args, **kwargs):
            raise RuntimeError("Simulated audit DB failure")

        monkeypatch.setattr(AuditRepository, "create_entry", _fail_audit)
        with pytest.raises(RuntimeError, match="Simulated audit DB failure"):
            client.patch(
                f"/api/v1/vms/{rec.id}/ownership",
                json={"ownership_status": "VWS_MANAGED", "reason": "Should rollback"},
            )
        db.expire_all()
        refreshed = db.query(VMRecord).filter_by(id=rec.id).first()
        assert refreshed.ownership_status == VMOwnershipStatus.PROTECTED_EXTERNAL.value
    finally:
        app.dependency_overrides.clear()
        db.close()


@pytest.mark.asyncio
async def test_concurrent_reclassification_and_lifecycle_share_vm_lock(tmp_path, monkeypatch):
    from app.core.exceptions import VMOperationInProgressError
    from app.core.lock_manager import vm_lock_manager
    from app.models.domain import StartVMRequest

    _, Sess = _make_db(tmp_path)
    db = Sess()
    vm_root = tmp_path / "vms"
    monkeypatch.setattr(settings, "ALLOWED_VM_DIRECTORIES", [vm_root])

    vmx = _create_vmx(tmp_path, "lock-vm")
    rec = VMRecord(
        name="lock-vm",
        vmx_path=str(vmx.resolve()),
        status="stopped",
        cpus=2,
        memory_mb=2048,
        guest_os="ubuntu-64",
        ownership_status=VMOwnershipStatus.PROTECTED_EXTERNAL.value,
    )
    db.add(rec)
    db.commit()
    db.refresh(rec)

    driver = _mock_driver()
    service = VMService(driver=driver)

    # While per-VM lock is held, both reclassify_ownership and start_vm are rejected with VMOperationInProgressError
    async with vm_lock_manager.acquire(rec.id):
        with pytest.raises(VMOperationInProgressError):
            await service.reclassify_ownership(
                db=db,
                vm_id=rec.id,
                new_status=VMOwnershipStatus.VWS_MANAGED,
                actor_username="admin",
                reason="Concurrent test",
            )
        with pytest.raises(VMOperationInProgressError):
            await service.start_vm(db=db, vm_id=rec.id, req=StartVMRequest(gui=False))

    # Once lock is released, reclassification and subsequent start succeed
    reclass_res = await service.reclassify_ownership(
        db=db,
        vm_id=rec.id,
        new_status=VMOwnershipStatus.VWS_MANAGED,
        actor_username="admin",
        reason="Lock released",
    )
    assert reclass_res.ownership_status == VMOwnershipStatus.VWS_MANAGED
    start_res = await service.start_vm(db=db, vm_id=rec.id, req=StartVMRequest(gui=False))
    assert start_res.ownership_status == VMOwnershipStatus.VWS_MANAGED
    driver.start.assert_awaited_once()
    db.close()


@pytest.mark.asyncio
async def test_safe_inventory_reconciliation_preserves_all_categories_and_recovers(tmp_path, monkeypatch):
    """
    Task 5.2: Safe VM inventory reconciliation:
    - Preserves DB records for PROTECTED_EXTERNAL, UNCLASSIFIED, and VWS_MANAGED when VMX is missing or storage is unavailable.
    - Distinguishes vmx_missing, storage_unavailable, permission_denied, and hypervisor_unavailable.
    - Never alters ownership_status during runtime reconciliation.
    - Restores normal visibility when storage/VMX recovers.
    """
    import shutil
    from app.models.domain import VMInventoryStatus

    _, Sess = _make_db(tmp_path)
    db = Sess()
    vm_root = tmp_path / "vms"
    offline_root = tmp_path / "offline_vol"
    offline_root.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(settings, "ALLOWED_VM_DIRECTORIES", [vm_root, offline_root])

    vmx_prot = _create_vmx(tmp_path, "prot-storage")
    vmx_unclass = _create_vmx(tmp_path, "unclass-storage")
    vmx_managed = _create_vmx(tmp_path, "managed-missing")

    # Put prot & unclass in offline_root so we can simulate storage volume unavailability
    prot_dir = offline_root / "prot-storage"
    unclass_dir = offline_root / "unclass-storage"
    shutil.move(str(vmx_prot.parent), str(prot_dir))
    shutil.move(str(vmx_unclass.parent), str(unclass_dir))
    prot_vmx = prot_dir / "prot-storage.vmx"
    unclass_vmx = unclass_dir / "unclass-storage.vmx"

    prot_rec = VMRecord(
        name="prot-storage",
        vmx_path=str(prot_vmx.resolve()),
        status="running",
        cpus=2,
        memory_mb=2048,
        guest_os="ubuntu-64",
        ownership_status=VMOwnershipStatus.PROTECTED_EXTERNAL.value,
    )
    unclass_rec = VMRecord(
        name="unclass-storage",
        vmx_path=str(unclass_vmx.resolve()),
        status="stopped",
        cpus=2,
        memory_mb=2048,
        guest_os="ubuntu-64",
        ownership_status=VMOwnershipStatus.UNCLASSIFIED.value,
    )
    managed_rec = VMRecord(
        name="managed-missing",
        vmx_path=str(vmx_managed.resolve()),
        status="stopped",
        cpus=2,
        memory_mb=2048,
        guest_os="ubuntu-64",
        ownership_status=VMOwnershipStatus.VWS_MANAGED.value,
    )
    db.add_all([prot_rec, unclass_rec, managed_rec])
    db.commit()

    # 1. Simulate offline storage volume (rename offline_root) + genuinely missing VMX (unlink vmx_managed)
    offline_backup = tmp_path / "offline_vol_backup"
    offline_root.rename(offline_backup)
    vmx_managed_content = vmx_managed.read_text(encoding="utf-8")
    vmx_managed.unlink()

    driver = _mock_driver()
    service = VMService(driver=driver)
    vms = await service.list_vms(db, sync_runtime=True)
    by_name = {v.name: v for v in vms}

    assert set(by_name.keys()) == {"prot-storage", "unclass-storage", "managed-missing"}
    assert by_name["prot-storage"].inventory_status == VMInventoryStatus.STORAGE_UNAVAILABLE
    assert by_name["prot-storage"].status == VMStatus.UNKNOWN
    assert by_name["prot-storage"].ownership_status == VMOwnershipStatus.PROTECTED_EXTERNAL

    assert by_name["unclass-storage"].inventory_status == VMInventoryStatus.STORAGE_UNAVAILABLE
    assert by_name["unclass-storage"].status == VMStatus.UNKNOWN
    assert by_name["unclass-storage"].ownership_status == VMOwnershipStatus.UNCLASSIFIED

    assert by_name["managed-missing"].inventory_status == VMInventoryStatus.VMX_MISSING
    assert by_name["managed-missing"].status == VMStatus.UNKNOWN
    assert by_name["managed-missing"].ownership_status == VMOwnershipStatus.VWS_MANAGED

    # All 3 records remain in DB
    assert db.query(VMRecord).count() == 3

    # 2. Simulate recovery of storage and VMX
    offline_backup.rename(offline_root)
    vmx_managed.write_text(vmx_managed_content, encoding="utf-8")
    driver.get_vm_status = AsyncMock(return_value=VMStatus.RUNNING)

    recovered = await service.list_vms(db, sync_runtime=True)
    rec_by_name = {v.name: v for v in recovered}
    for name, expected_own in (
        ("prot-storage", VMOwnershipStatus.PROTECTED_EXTERNAL),
        ("unclass-storage", VMOwnershipStatus.UNCLASSIFIED),
        ("managed-missing", VMOwnershipStatus.VWS_MANAGED),
    ):
        assert rec_by_name[name].inventory_status == VMInventoryStatus.AVAILABLE
        assert rec_by_name[name].status == VMStatus.RUNNING
        assert rec_by_name[name].ownership_status == expected_own

    # 3. Simulate permission denied and hypervisor inventory unavailable
    monkeypatch.setattr(
        service,
        "_inspect_vmx_accessibility",
        lambda p: (VMInventoryStatus.PERMISSION_DENIED, "Access denied") if "prot-storage" in p else (VMInventoryStatus.AVAILABLE, None),
    )
    driver.get_vm_status = AsyncMock(side_effect=RuntimeError("vmrun inventory unavailable"))
    err_vms = await service.list_vms(db, sync_runtime=True)
    err_by_name = {v.name: v for v in err_vms}
    assert err_by_name["prot-storage"].inventory_status == VMInventoryStatus.PERMISSION_DENIED
    assert err_by_name["unclass-storage"].inventory_status == VMInventoryStatus.HYPERVISOR_UNAVAILABLE
    assert err_by_name["managed-missing"].inventory_status == VMInventoryStatus.HYPERVISOR_UNAVAILABLE
    assert db.query(VMRecord).count() == 3
    db.close()


def test_explicit_admin_unregister_respects_ownership_and_rbac(tmp_path, monkeypatch):
    _, Sess = _make_db(tmp_path)
    db = Sess()
    vm_root = tmp_path / "vms"
    monkeypatch.setattr(settings, "ALLOWED_VM_DIRECTORIES", [vm_root])

    driver = _mock_driver()
    admin_ctx = SessionAuthContext(
        user=MagicMock(id=1, username="admin", role="admin", is_active=True),
        session=MagicMock(), token_claims={}, permissions={"*"},
    )
    op_ctx = SessionAuthContext(
        user=MagicMock(id=2, username="op", role="operator", is_active=True),
        session=MagicMock(), token_claims={}, permissions={"vm:read", "vm:control"},
    )

    def _override_db():
        yield db

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_hypervisor_driver] = lambda: driver
    client = TestClient(app)

    try:
        vmx = _create_vmx(tmp_path, "explicit-unreg")
        rec = VMRecord(
            name="explicit-unreg",
            vmx_path=str(vmx.resolve()),
            status="stopped",
            cpus=2,
            memory_mb=2048,
            guest_os="ubuntu-64",
            ownership_status=VMOwnershipStatus.PROTECTED_EXTERNAL.value,
        )
        db.add(rec)
        db.commit()
        db.refresh(rec)

        # Operator lacks vm:unregister -> 403
        app.dependency_overrides[get_current_session_user] = lambda: op_ctx
        assert client.delete(f"/api/v1/vms/{rec.id}").status_code == 403

        # Admin cannot unregister PROTECTED_EXTERNAL without reclassifying -> 403
        app.dependency_overrides[get_current_session_user] = lambda: admin_ctx
        assert client.delete(f"/api/v1/vms/{rec.id}").status_code == 403

        # Admin reclassifies to VWS_MANAGED with reason, then unregisters -> 204
        assert client.patch(
            f"/api/v1/vms/{rec.id}/ownership",
            json={"ownership_status": "VWS_MANAGED", "reason": "Decommissioning VM"},
        ).status_code == 200
        assert client.delete(f"/api/v1/vms/{rec.id}?delete_files=false").status_code == 204
        assert db.query(VMRecord).filter_by(id=rec.id).first() is None
        assert vmx.exists()
    finally:
        app.dependency_overrides.clear()
        db.close()
