import asyncio
from pathlib import Path
from unittest.mock import patch
import pytest

from app.models.domain import VMStatus, PowerMode
from app.core.exceptions import VMOperationTimeoutError


def _register_test_vm(client, sample_storage, vm_folder="Ubuntu22", vm_name="Ubuntu22.vmx"):
    vmx_path = str(sample_storage / vm_folder / vm_name)
    res = client.post("/api/v1/vms/register", json={"vmx_path": vmx_path})
    assert res.status_code == 201
    vm_id = res.json()["id"]
    own_res = client.patch(
        f"/api/v1/vms/{vm_id}/ownership",
        json={"ownership_status": "VWS_MANAGED", "reason": "Test lifecycle setup"},
    )
    assert own_res.status_code == 200
    return vm_id, vmx_path


# ==============================================================================
# 1. START SCENARIOS
# ==============================================================================

def test_start_stopped_vm_success(client, sample_storage):
    vm_id, _ = _register_test_vm(client, sample_storage)

    # 1. Start VM
    res = client.post(f"/api/v1/vms/{vm_id}/start", json={"gui": False})
    assert res.status_code == 200
    assert res.json()["status"] == "running"

    # 2. Verify audit log
    audit_res = client.get("/api/v1/audit/logs")
    recent = audit_res.json()[0]
    assert recent["action"] == "START"
    assert recent["status"] == "success"
    assert recent["execution_time_ms"] is not None


def test_start_already_running_vm_rejected(client, sample_storage):
    vm_id, _ = _register_test_vm(client, sample_storage)

    # Start first time
    client.post(f"/api/v1/vms/{vm_id}/start")

    # Attempt start again -> should return 409 Conflict
    res2 = client.post(f"/api/v1/vms/{vm_id}/start")
    assert res2.status_code == 409
    assert res2.json()["error"] == "VMAlreadyRunning"


# ==============================================================================
# 2. STOP & HARD CONFIRMATION SCENARIOS
# ==============================================================================

def test_graceful_stop_running_vm_success(client, sample_storage):
    vm_id, _ = _register_test_vm(client, sample_storage)

    # Start then stop softly
    client.post(f"/api/v1/vms/{vm_id}/start")
    stop_res = client.post(f"/api/v1/vms/{vm_id}/stop", json={"mode": "soft"})
    assert stop_res.status_code == 200
    assert stop_res.json()["status"] == "stopped"

    # Verify audit log recorded STOP_SOFT
    audit_res = client.get("/api/v1/audit/logs")
    recent = audit_res.json()[0]
    assert recent["action"] == "STOP_SOFT"
    assert recent["status"] == "success"


def test_stop_already_stopped_vm_rejected(client, sample_storage):
    vm_id, _ = _register_test_vm(client, sample_storage)

    # VM is initially stopped; attempting to stop raises 409 Conflict
    res = client.post(f"/api/v1/vms/{vm_id}/stop", json={"mode": "soft"})
    assert res.status_code == 409
    assert res.json()["error"] == "VMNotRunning"


def test_hard_stop_without_confirmation_rejected(client, sample_storage):
    vm_id, _ = _register_test_vm(client, sample_storage)
    client.post(f"/api/v1/vms/{vm_id}/start")

    # Hard stop without confirm=true must be rejected
    res = client.post(f"/api/v1/vms/{vm_id}/stop", json={"mode": "hard", "confirm": False})
    assert res.status_code == 400
    assert res.json()["error"] == "ConfirmationRequired"
    assert "confirm=true" in res.json()["message"]


def test_hard_stop_with_confirmation_success(client, sample_storage):
    vm_id, _ = _register_test_vm(client, sample_storage)
    client.post(f"/api/v1/vms/{vm_id}/start")

    # Hard stop with confirm=true
    res = client.post(f"/api/v1/vms/{vm_id}/stop", json={"mode": "hard", "confirm": True})
    assert res.status_code == 200
    assert res.json()["status"] == "stopped"

    # Verify audit recorded STOP_HARD
    audit_res = client.get("/api/v1/audit/logs")
    recent = audit_res.json()[0]
    assert recent["action"] == "STOP_HARD"
    assert recent["status"] == "success"


# ==============================================================================
# 3. REBOOT & RESET SCENARIOS
# ==============================================================================

def test_graceful_restart_success(client, sample_storage):
    vm_id, _ = _register_test_vm(client, sample_storage)
    client.post(f"/api/v1/vms/{vm_id}/start")

    res = client.post(f"/api/v1/vms/{vm_id}/restart")
    assert res.status_code == 200
    assert res.json()["status"] == "running"

    # Verify audit recorded RESTART_GRACEFUL
    audit_res = client.get("/api/v1/audit/logs")
    recent = audit_res.json()[0]
    assert recent["action"] == "RESTART_GRACEFUL"
    assert recent["status"] == "success"


def test_hard_reset_without_confirmation_rejected(client, sample_storage):
    vm_id, _ = _register_test_vm(client, sample_storage)
    client.post(f"/api/v1/vms/{vm_id}/start")

    res = client.post(f"/api/v1/vms/{vm_id}/reset", json={"confirm": False})
    assert res.status_code == 400
    assert res.json()["error"] == "ConfirmationRequired"


def test_hard_reset_with_confirmation_success(client, sample_storage):
    vm_id, _ = _register_test_vm(client, sample_storage)
    client.post(f"/api/v1/vms/{vm_id}/start")

    res = client.post(f"/api/v1/vms/{vm_id}/reset", json={"confirm": True})
    assert res.status_code == 200
    assert res.json()["status"] == "running"

    audit_res = client.get("/api/v1/audit/logs")
    recent = audit_res.json()[0]
    assert recent["action"] == "RESET_HARD"
    assert recent["status"] == "success"


# ==============================================================================
# 4. SUSPEND SCENARIOS
# ==============================================================================

def test_suspend_running_vm_success(client, sample_storage):
    vm_id, _ = _register_test_vm(client, sample_storage)
    client.post(f"/api/v1/vms/{vm_id}/start")

    res = client.post(f"/api/v1/vms/{vm_id}/suspend", json={"mode": "soft"})
    assert res.status_code == 200
    assert res.json()["status"] == "suspended"

    audit_res = client.get("/api/v1/audit/logs")
    recent = audit_res.json()[0]
    assert recent["action"] == "SUSPEND_SOFT"
    assert recent["status"] == "success"


def test_suspend_stopped_vm_rejected(client, sample_storage):
    vm_id, _ = _register_test_vm(client, sample_storage)

    res = client.post(f"/api/v1/vms/{vm_id}/suspend")
    assert res.status_code == 409
    assert res.json()["error"] == "VMNotRunning"


# ==============================================================================
# 5. CONCURRENCY & LOCK SCENARIOS
# ==============================================================================

@pytest.mark.asyncio
async def test_vm_lock_manager_atomicity():
    """
    Verifies that VMOperationLockManager guarantees mutual exclusion on the same VM ID,
    raises VMOperationInProgressError on concurrent acquire, and cleanly releases locks.
    """
    from app.core.lock_manager import VMOperationLockManager
    from app.core.exceptions import VMOperationInProgressError

    mgr = VMOperationLockManager()
    async with mgr.acquire(100):
        with pytest.raises(VMOperationInProgressError):
            async with mgr.acquire(100):
                pass
    # After exit, lock is released and can be acquired again
    async with mgr.acquire(100):
        pass


@pytest.mark.asyncio
async def test_concurrent_lifecycle_operations_on_same_vm_rejected(client, sample_storage):
    """
    Verifies that when a VM operation is in progress (lock held),
    subsequent lifecycle requests on the exact same VM receive HTTP 409 Conflict.
    """
    from app.core.lock_manager import vm_lock_manager

    vm_id, _ = _register_test_vm(client, sample_storage)

    # Acquire lock for target VM to simulate an active operation
    async with vm_lock_manager.acquire(vm_id):
        second_res = client.post(f"/api/v1/vms/{vm_id}/start")
        assert second_res.status_code == 409
        assert second_res.json()["error"] == "VMOperationInProgress"


def test_concurrent_operations_on_different_vms_allowed(client, sample_storage):
    """
    Simultaneous operations on distinct VMs (VM 1 and VM 2) must not block each other.
    """
    vm_id_1, _ = _register_test_vm(client, sample_storage, "Ubuntu22", "Ubuntu22.vmx")
    vm_id_2, _ = _register_test_vm(client, sample_storage, "Debian12", "Debian12.vmx")

    res1 = client.post(f"/api/v1/vms/{vm_id_1}/start")
    res2 = client.post(f"/api/v1/vms/{vm_id_2}/start")

    assert res1.status_code == 200
    assert res2.status_code == 200
    assert res1.json()["status"] == "running"
    assert res2.json()["status"] == "running"


# ==============================================================================
# 6. TIMEOUT & STATE RECONCILIATION SCENARIOS
# ==============================================================================

def test_operation_timeout_reconciles_state_and_records_audit(client, sample_storage, mock_driver):
    """
    When an operation times out:
    1. Returns 504 Gateway Timeout.
    2. Re-queries VMware runtime status.
    3. Finalizes audit record with status 'timeout' and error message.
    """
    vm_id, _ = _register_test_vm(client, sample_storage)

    async def timeout_start(vmx_path, gui=False):
        raise VMOperationTimeoutError("Operation timed out after 30 seconds")

    mock_driver.start = timeout_start
    res = client.post(f"/api/v1/vms/{vm_id}/start")
    assert res.status_code == 504
    assert res.json()["error"] == "VMOperationTimeout"

    # Verify audit log recorded TIMEOUT
    audit_res = client.get("/api/v1/audit/logs")
    recent = audit_res.json()[0]
    assert recent["action"] == "START"
    assert recent["status"] == "timeout"
    assert "timed out" in recent["error_message"]

    # Verify state was reconciled (still stopped)
    status_res = client.get(f"/api/v1/vms/{vm_id}")
    assert status_res.json()["status"] == "stopped"


def test_timeout_reconciliation_sets_unknown_if_status_fails(client, sample_storage, mock_driver):
    """
    If post-timeout status query fails, VM status is set to UNKNOWN.
    """
    vm_id, _ = _register_test_vm(client, sample_storage)

    call_count = 0

    async def status_sequence(vmx_path):
        nonlocal call_count
        call_count += 1
        # Call 1 is pre-check (returns STOPPED)
        # Call 2 is post-timeout reconciliation query (raises failure)
        if call_count > 1:
            raise RuntimeError("Hypervisor query unreachable")
        return VMStatus.STOPPED

    async def timeout_start(vmx_path, gui=False):
        raise VMOperationTimeoutError("Operation timed out")

    mock_driver.start = timeout_start
    mock_driver.get_vm_status = status_sequence

    res = client.post(f"/api/v1/vms/{vm_id}/start")
    assert res.status_code == 504

    # Verify database state was set to 'unknown'
    status_res = client.get(f"/api/v1/vms/{vm_id}", params={"sync": False})
    assert status_res.json()["status"] == "unknown"


# ==============================================================================
# 7. INVALID IDS & DELETED VMX FILES
# ==============================================================================

def test_lifecycle_on_nonexistent_vm_id(client):
    res = client.post("/api/v1/vms/99999/start")
    assert res.status_code == 404
    assert res.json()["error"] == "VMNotFound"


def test_lifecycle_on_deleted_vmx_file(client, sample_storage):
    vm_id, vmx_path = _register_test_vm(client, sample_storage)

    # Delete the underlying .vmx file on disk
    Path(vmx_path).unlink()

    res = client.post(f"/api/v1/vms/{vm_id}/start")
    assert res.status_code == 400
    assert res.json()["error"] == "SecurityValidationError"
    assert "does not exist" in res.json()["message"]
