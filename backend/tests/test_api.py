from pathlib import Path


def test_health_check(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_discovery_scan_read_only(client, sample_storage):
    """
    Discovery must find available VMs and reflect unregistered state
    without modifying the database.
    """
    response = client.get("/api/v1/discovery/scan")
    assert response.status_code == 200
    data = response.json()

    assert data["total_found"] == 2
    paths = [vm["vmx_path"] for vm in data["vms"]]
    assert str(sample_storage / "Ubuntu22" / "Ubuntu22.vmx") in paths
    assert str(sample_storage / "Debian12" / "Debian12.vmx") in paths

    # All should be unregistered initially
    for vm in data["vms"]:
        assert vm["is_registered"] is False
        assert vm["registered_vm_id"] is None

    # Verify database remains empty
    vms_list = client.get("/api/v1/vms").json()
    assert len(vms_list) == 0


def test_register_vm_success(client, sample_storage):
    """
    Verifies successful explicit registration, specs parsing, and database persistence.
    """
    vmx_path = str(sample_storage / "Ubuntu22" / "Ubuntu22.vmx")

    reg_response = client.post(
        "/api/v1/vms/register",
        json={"vmx_path": vmx_path, "description": "Primary test server"},
    )
    assert reg_response.status_code == 201
    vm_data = reg_response.json()
    assert vm_data["name"] == "Ubuntu 22.04 LTS"
    assert vm_data["cpus"] == 4
    assert vm_data["memory_mb"] == 4096
    assert vm_data["guest_os"] == "ubuntu-64"
    assert vm_data["status"] == "stopped"

    # Verify present in list API
    list_res = client.get("/api/v1/vms")
    assert list_res.status_code == 200
    assert len(list_res.json()) == 1


def test_register_vm_duplicate_exact(client, sample_storage):
    """
    Attempting to register the exact same VMX path twice returns 409 Conflict.
    """
    vmx_path = str(sample_storage / "Ubuntu22" / "Ubuntu22.vmx")

    res1 = client.post("/api/v1/vms/register", json={"vmx_path": vmx_path})
    assert res1.status_code == 201

    res2 = client.post("/api/v1/vms/register", json={"vmx_path": vmx_path})
    assert res2.status_code == 409
    assert res2.json()["error"] == "VMAlreadyRegistered"


def test_register_vm_duplicate_windows_casing(client, sample_storage):
    """
    Verifies that Windows path casing variations (e.g. lowercase drive/folder)
    are recognized as duplicate registrations at both application and database levels.
    """
    canonical_vmx = str(sample_storage / "Ubuntu22" / "Ubuntu22.vmx")
    res1 = client.post("/api/v1/vms/register", json={"vmx_path": canonical_vmx})
    assert res1.status_code == 201

    # Vary casing: drive letter, folder name, and file casing
    lower_cased_path = canonical_vmx.lower()
    res2 = client.post("/api/v1/vms/register", json={"vmx_path": lower_cased_path})
    assert res2.status_code == 409
    assert res2.json()["error"] == "VMAlreadyRegistered"

    # Mixed casing variation
    mixed_cased_path = canonical_vmx.swapcase()
    res3 = client.post("/api/v1/vms/register", json={"vmx_path": mixed_cased_path})
    assert res3.status_code == 409
    assert res3.json()["error"] == "VMAlreadyRegistered"

    # Only one VM should be registered
    vms_list = client.get("/api/v1/vms").json()
    assert len(vms_list) == 1


def test_sqlite_migration_aborts_and_reports_case_insensitive_duplicates(tmp_path):
    """
    Verification Check 1:
    Ensures that if existing database records contain case-insensitive duplicates
    (e.g. 'C:\\vms\\server.vmx' and 'c:\\VMS\\SERVER.vmx'), migrate_db():
    1. Detects the conflict before applying the unique index.
    2. Aborts the migration and raises MigrationError.
    3. Leaves existing records completely intact without deleting or modifying them.
    """
    from sqlalchemy import create_engine, text
    from app.core.database import Base, migrate_db
    from app.core.exceptions import MigrationError

    db_file = tmp_path / "migration_dup_test.db"
    test_eng = create_engine(f"sqlite:///{db_file}")

    # Simulate an existing legacy database table created without COLLATE NOCASE
    with test_eng.connect() as conn:
        conn.execute(
            text(
                """
                CREATE TABLE vms (
                    id INTEGER PRIMARY KEY,
                    name VARCHAR(255) NOT NULL,
                    vmx_path VARCHAR(1024) NOT NULL,
                    status VARCHAR(50) NOT NULL
                );
                """
            )
        )
        # In a legacy table without NOCASE collation, case-varying duplicates could exist:
        conn.execute(
            text("INSERT INTO vms (id, name, vmx_path, status) VALUES (1, 'Server A', 'C:\\VMs\\server.vmx', 'stopped');")
        )
        conn.execute(
            text("INSERT INTO vms (id, name, vmx_path, status) VALUES (2, 'Server B', 'c:\\vms\\SERVER.vmx', 'stopped');")
        )
        conn.commit()

    # Attempt migration: must detect duplicates and raise MigrationError
    import pytest
    with pytest.raises(MigrationError) as exc_info:
        migrate_db(target_engine=test_eng)

    assert "duplicate VMX path" in str(exc_info.value)
    assert "Existing records were not modified" in str(exc_info.value)

    # Verify both records remain untouched in the database
    with test_eng.connect() as conn:
        rows = conn.execute(text("SELECT id, name, vmx_path FROM vms ORDER BY id;")).fetchall()
        assert len(rows) == 2
        assert rows[0][2] == "C:\\VMs\\server.vmx"
        assert rows[1][2] == "c:\\vms\\SERVER.vmx"


def test_audit_transaction_safety_after_integrity_rollback(client, sample_storage, test_db_session):
    """
    Verification Check 2:
    Verifies that when registration triggers an IntegrityError at the SQLite level:
    1. The VM insert is rolled back (0 rows added to vms table).
    2. A persistent FAILED audit record remains in the database.
    3. The audit record contains:
       - Attempted VMX path
       - Error message describing the conflict
       - Valid timestamp
       - Execution duration (execution_time_ms > 0)
    """
    from unittest.mock import patch
    from sqlalchemy.exc import IntegrityError
    from app.repositories.vm_repo import VMRepository
    from app.models.orm import VMRecord, AuditLogRecord

    vmx_path = str(sample_storage / "Ubuntu22" / "Ubuntu22.vmx")

    with patch.object(
        VMRepository,
        "create",
        side_effect=IntegrityError("UNIQUE constraint failed: vms.vmx_path", params={}, orig=None),
    ):
        response = client.post("/api/v1/vms/register", json={"vmx_path": vmx_path})
        assert response.status_code == 409
        assert response.json()["error"] == "VMAlreadyRegistered"

    # 1. Verify VM table has NO row (rollback succeeded)
    vm_count = test_db_session.query(VMRecord).filter(VMRecord.vmx_path == vmx_path).count()
    assert vm_count == 0

    # 2. Query the audit table directly using the database session
    failed_audit = (
        test_db_session.query(AuditLogRecord)
        .filter(AuditLogRecord.action == "REGISTER")
        .order_by(AuditLogRecord.id.desc())
        .first()
    )

    assert failed_audit is not None
    assert failed_audit.status == "failed"
    assert failed_audit.vmx_path == vmx_path
    assert "Concurrent registration conflict" in failed_audit.error_message
    assert failed_audit.timestamp is not None
    assert failed_audit.execution_time_ms is not None
    assert failed_audit.execution_time_ms > 0.0


def test_register_vm_concurrency_conflict_returns_409(client, sample_storage, monkeypatch):
    """
    Simulates a race condition where two requests pass the pre-check simultaneously
    and the second triggers an IntegrityError at the SQLite level.
    Verifies that the service catches IntegrityError, records the failure in audit,
    and returns HTTP 409 Conflict.
    """
    from unittest.mock import patch
    from sqlalchemy.exc import IntegrityError
    from app.repositories.vm_repo import VMRepository

    vmx_path = str(sample_storage / "Debian12" / "Debian12.vmx")

    with patch.object(
        VMRepository,
        "create",
        side_effect=IntegrityError("UNIQUE constraint failed: vms.vmx_path", params={}, orig=None),
    ):
        response = client.post("/api/v1/vms/register", json={"vmx_path": vmx_path})
        assert response.status_code == 409
        assert response.json()["error"] == "VMAlreadyRegistered"

    # Verify audit log recorded the concurrency conflict failure
    audit_res = client.get("/api/v1/audit/logs")
    assert audit_res.status_code == 200
    recent = audit_res.json()[0]
    assert recent["action"] == "REGISTER"
    assert recent["status"] == "failed"
    assert "Concurrent registration conflict" in recent["error_message"]


def test_register_vm_outside_allowed_rejected(client, tmp_path):
    """
    Paths outside approved storage directories must be rejected with 403 Forbidden.
    """
    outside_vmx = tmp_path / "outside.vmx"
    outside_vmx.write_text('displayName = "Outside"\n')

    response = client.post(
        "/api/v1/vms/register",
        json={"vmx_path": str(outside_vmx)},
    )
    assert response.status_code == 403
    assert response.json()["error"] == "PathNotAllowed"


def test_register_vm_nonexistent_file_rejected(client, sample_storage):
    """
    Non-existent .vmx paths return 400 Bad Request.
    """
    ghost_vmx = str(sample_storage / "Ubuntu22" / "nonexistent.vmx")
    response = client.post(
        "/api/v1/vms/register",
        json={"vmx_path": ghost_vmx},
    )
    assert response.status_code == 400
    assert response.json()["error"] == "SecurityValidationError"


def test_register_vm_audit_failure_recorded(client, tmp_path, sample_storage):
    """
    Failed registration attempts must be recorded in the audit log
    with status 'failed', execution time, and error details.
    """
    # Trigger a validation failure (outside allowed directory)
    outside_vmx = str(tmp_path / "forbidden.vmx")
    client.post("/api/v1/vms/register", json={"vmx_path": outside_vmx})

    # Trigger another validation failure (non-existent file)
    missing_vmx = str(sample_storage / "missing.vmx")
    client.post("/api/v1/vms/register", json={"vmx_path": missing_vmx})

    # Query audit logs
    audit_res = client.get("/api/v1/audit/logs")
    assert audit_res.status_code == 200
    logs = audit_res.json()

    # The most recent entries should be the failed registrations
    failed_logs = [l for l in logs if l["action"] == "REGISTER" and l["status"] == "failed"]
    assert len(failed_logs) >= 2

    for log in failed_logs[:2]:
        assert log["error_message"] is not None
        assert len(log["error_message"]) > 0
        assert log["execution_time_ms"] is not None


def test_get_registered_vm_by_id_and_404(client, sample_storage):
    """
    Retrieves registered VM by ID, and verifies 404 for non-existent IDs.
    """
    vmx_path = str(sample_storage / "Ubuntu22" / "Ubuntu22.vmx")
    reg_res = client.post("/api/v1/vms/register", json={"vmx_path": vmx_path})
    vm_id = reg_res.json()["id"]

    # 1. Successful lookup
    get_res = client.get(f"/api/v1/vms/{vm_id}")
    assert get_res.status_code == 200
    assert get_res.json()["name"] == "Ubuntu 22.04 LTS"

    # 2. Non-existent ID lookup
    missing_res = client.get("/api/v1/vms/99999")
    assert missing_res.status_code == 404
    assert missing_res.json()["error"] == "VMNotFound"


def test_vm_lifecycle_power_operations(client, sample_storage):
    vmx_path = str(sample_storage / "Ubuntu22" / "Ubuntu22.vmx")
    reg_res = client.post("/api/v1/vms/register", json={"vmx_path": vmx_path})
    vm_id = reg_res.json()["id"]
    assert client.patch(
        f"/api/v1/vms/{vm_id}/ownership",
        json={"ownership_status": "VWS_MANAGED", "reason": "Test setup"},
    ).status_code == 200

    # 1. Start VM
    start_res = client.post(f"/api/v1/vms/{vm_id}/power", json={"action": "start"})
    assert start_res.status_code == 200
    assert start_res.json()["status"] == "running"

    # 2. Suspend VM
    suspend_res = client.post(f"/api/v1/vms/{vm_id}/power", json={"action": "suspend", "mode": "soft"})
    assert suspend_res.status_code == 200
    assert suspend_res.json()["status"] == "suspended"

    # 3. Resume / Start VM again
    resume_res = client.post(f"/api/v1/vms/{vm_id}/power", json={"action": "start"})
    assert resume_res.status_code == 200
    assert resume_res.json()["status"] == "running"

    # 4. Stop VM (graceful soft ACPI)
    stop_res = client.post(f"/api/v1/vms/{vm_id}/power", json={"action": "stop", "mode": "soft"})
    assert stop_res.status_code == 200
    assert stop_res.json()["status"] == "stopped"


def test_audit_logging_lifecycle(client, sample_storage):
    vmx_path = str(sample_storage / "Ubuntu22" / "Ubuntu22.vmx")
    reg_res = client.post("/api/v1/vms/register", json={"vmx_path": vmx_path})
    vm_id = reg_res.json()["id"]
    assert client.patch(
        f"/api/v1/vms/{vm_id}/ownership",
        json={"ownership_status": "VWS_MANAGED", "reason": "Test setup"},
    ).status_code == 200

    # Trigger action
    client.post(f"/api/v1/vms/{vm_id}/power", json={"action": "start"})

    # Check audit logs
    audit_res = client.get("/api/v1/audit/logs")
    assert audit_res.status_code == 200
    logs = audit_res.json()
    assert len(logs) >= 2  # Register + Start

    actions = [log["action"] for log in logs]
    assert "START" in actions
    assert "REGISTER" in actions

    for log in logs:
        assert log["status"] == "success"
        assert log["execution_time_ms"] is not None
        assert log["execution_time_ms"] >= 0


def test_unregister_vm(client, sample_storage):
    vmx_path = str(sample_storage / "Ubuntu22" / "Ubuntu22.vmx")
    reg_res = client.post("/api/v1/vms/register", json={"vmx_path": vmx_path})
    vm_id = reg_res.json()["id"]
    assert client.patch(
        f"/api/v1/vms/{vm_id}/ownership",
        json={"ownership_status": "VWS_MANAGED", "reason": "Test setup"},
    ).status_code == 200

    # Delete (unregister)
    del_res = client.delete(f"/api/v1/vms/{vm_id}")
    assert del_res.status_code == 204

    # Verify no longer in list
    get_res = client.get(f"/api/v1/vms/{vm_id}")
    assert get_res.status_code == 404

    # Underlying file must still exist!
    assert Path(vmx_path).exists()


def test_auto_prune_missing_vm_on_disk(client, sample_storage):
    """When a registered VM's .vmx is missing on disk, safe reconciliation preserves the DB record and marks inventory_status=vmx_missing."""
    vmx_path = sample_storage / "Ubuntu22" / "Ubuntu22.vmx"
    reg_res = client.post("/api/v1/vms/register", json={"vmx_path": str(vmx_path)})
    assert reg_res.status_code == 201
    vm_id = reg_res.json()["id"]
    assert client.patch(
        f"/api/v1/vms/{vm_id}/ownership",
        json={"ownership_status": "VWS_MANAGED", "reason": "Test setup"},
    ).status_code == 200

    # Delete the .vmx file from disk
    vmx_path.unlink()

    # Listing VMs with sync=true preserves the VM record with unknown/vmx_missing status
    list_res = client.get("/api/v1/vms")
    assert list_res.status_code == 200
    matching = [vm for vm in list_res.json() if vm["id"] == vm_id]
    assert len(matching) == 1
    assert matching[0]["status"] == "unknown"
    assert matching[0]["inventory_status"] == "vmx_missing"
    assert matching[0]["ownership_status"] == "VWS_MANAGED"

    # Direct GET also returns 200 with vmx_missing
    get_res = client.get(f"/api/v1/vms/{vm_id}")
    assert get_res.status_code == 200
    assert get_res.json()["inventory_status"] == "vmx_missing"


def test_update_vm_hardware_and_disk_expand(client, sample_storage, mock_driver):
    """Updating CPU, RAM, and expanding disk works when stopped, and rejects running/shrink."""
    vm_dir = sample_storage / "Ubuntu22"
    vmx_path = vm_dir / "Ubuntu22.vmx"
    vmdk_path = vm_dir / "Ubuntu22.vmdk"
    # Write a minimal VMDK descriptor with 20 GB capacity (20 * 1024^3 / 512 = 41943040 sectors)
    vmdk_path.write_text('# Disk DescriptorFile\nRW 41943040 SPARSE "Ubuntu22-s001.vmdk"\n', encoding="utf-8")
    vmx_text = vmx_path.read_text(encoding="utf-8")
    vmx_path.write_text(vmx_text + 'scsi0:0.fileName = "Ubuntu22.vmdk"\n', encoding="utf-8")

    reg_res = client.post("/api/v1/vms/register", json={"vmx_path": str(vmx_path)})
    assert reg_res.status_code == 201
    vm_id = reg_res.json()["id"]
    assert client.patch(
        f"/api/v1/vms/{vm_id}/ownership",
        json={"ownership_status": "VWS_MANAGED", "reason": "Test setup"},
    ).status_code == 200

    # Update CPU, RAM, and expand disk from 20 GB -> 30 GB
    patch_res = client.patch(
        f"/api/v1/vms/{vm_id}/hardware",
        json={"cpus": 4, "memory_mb": 4096, "disk_gb": 30},
    )
    assert patch_res.status_code == 200
    body = patch_res.json()
    assert body["cpus"] == 4
    assert body["memory_mb"] == 4096
    assert body["disk_gb"] == 30

    updated_vmx = vmx_path.read_text(encoding="utf-8")
    assert 'numvcpus = "4"' in updated_vmx
    assert 'memsize = "4096"' in updated_vmx
    assert len(mock_driver.expanded_disks) == 1
    assert mock_driver.expanded_disks[0]["new_size_gb"] == 30

    # Shrinking disk must be rejected
    shrink_res = client.patch(f"/api/v1/vms/{vm_id}/hardware", json={"disk_gb": 10})
    assert shrink_res.status_code == 400

    # Modifying hardware while VM is running must be rejected
    client.post(f"/api/v1/vms/{vm_id}/power", json={"action": "start"})
    running_res = client.patch(f"/api/v1/vms/{vm_id}/hardware", json={"cpus": 2})
    assert running_res.status_code == 400


def test_delete_vm_files_from_disk(client, sample_storage):
    """DELETE ?delete_files=true deletes files when stopped and refuses when running."""
    vm_dir = sample_storage / "Ubuntu22"
    vmx_path = vm_dir / "Ubuntu22.vmx"
    reg_res = client.post("/api/v1/vms/register", json={"vmx_path": str(vmx_path)})
    vm_id = reg_res.json()["id"]
    assert client.patch(
        f"/api/v1/vms/{vm_id}/ownership",
        json={"ownership_status": "VWS_MANAGED", "reason": "Test setup"},
    ).status_code == 200

    # Refuse permanent deletion while running
    client.post(f"/api/v1/vms/{vm_id}/power", json={"action": "start"})
    running_del = client.delete(f"/api/v1/vms/{vm_id}?delete_files=true")
    assert running_del.status_code == 400
    assert vm_dir.exists()

    # Stop VM, then delete permanently
    client.post(f"/api/v1/vms/{vm_id}/power", json={"action": "stop", "mode": "hard", "confirm": True})
    del_res = client.delete(f"/api/v1/vms/{vm_id}?delete_files=true")
    assert del_res.status_code == 204
    assert not vm_dir.exists()
    assert client.get(f"/api/v1/vms/{vm_id}").status_code == 404
