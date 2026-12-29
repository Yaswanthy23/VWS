"""Tests for batch VMware runtime synchronization in VMService.list_vms and VMwareWorkstationDriver."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.core.config import settings
from app.core.database import init_db
from app.core.exceptions import HypervisorExecutionError
from app.drivers.vmware_workstation import VMwareWorkstationDriver
from app.models.domain import VMInventoryStatus, VMOwnershipStatus, VMStatus
from app.models.orm import VMRecord
from app.repositories.vm_repo import VMRepository
from app.services.vm_service import VMService


def _make_db(tmp_path: Path):
    db_file = tmp_path / "batch_sync.db"
    engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
    init_db(target_engine=engine)
    return engine, sessionmaker(bind=engine)


def _write_vmx(vm_dir: Path, name: str, *, suspended: bool = False) -> Path:
    vm_dir.mkdir(parents=True, exist_ok=True)
    vmx = vm_dir / f"{name}.vmx"
    lines = [
        '.encoding = "windows-1252"',
        'config.version = "8"',
        f'displayName = "{name}"',
        'numvcpus = "2"',
        'memsize = "2048"',
        'guestOS = "ubuntu-64"',
    ]
    if suspended:
        state_file = vm_dir / f"{name}.vmss"
        state_file.write_bytes(b"suspended-state")
        lines.append(f'checkpoint.vmState = "{state_file.name}"')
    vmx.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return vmx


@pytest.mark.asyncio
async def test_list_vms_12_vms_executes_vmrun_list_once_and_detects_all_states(tmp_path: Path, monkeypatch):
    _, SessionLocal = _make_db(tmp_path)
    vm_root = tmp_path / "vms"
    monkeypatch.setattr(settings, "ALLOWED_VM_DIRECTORIES", [vm_root])

    vmx_paths = []
    for i in range(12):
        # Mix running (0..3), suspended (4..7), stopped (8..11)
        vmx_paths.append(_write_vmx(vm_root / f"vm-{i:02d}", f"vm-{i:02d}", suspended=(4 <= i <= 7)))

    with SessionLocal() as db:
        for i, p in enumerate(vmx_paths):
            db.add(
                VMRecord(
                    name=f"vm-{i:02d}",
                    vmx_path=str(p),
                    status=VMStatus.STOPPED.value,
                    cpus=2,
                    memory_mb=2048,
                    guest_os="ubuntu-64",
                    ownership_status=VMOwnershipStatus.VWS_MANAGED.value,
                )
            )
        db.commit()

        driver = VMwareWorkstationDriver(vmrun_path=tmp_path / "vmrun.exe", vdiskmanager_path=tmp_path / "vdisk.exe")
        # Return running VMs 0..3 with mixed case and forward slashes to verify Windows path normalization
        running_output_lines = ["Total running VMs: 4"]
        for i in range(4):
            mixed = str(vmx_paths[i]).replace("\\", "/").upper()
            running_output_lines.append(mixed)
        vmrun_stdout = "\n".join(running_output_lines)

        with patch.object(driver, "_run_subprocess", new_callable=AsyncMock) as mock_sub:
            mock_sub.return_value = (0, vmrun_stdout, "")
            service = VMService(driver)
            results = await service.list_vms(db, sync_runtime=True)

            # Exactly ONE vmrun -T ws list invocation for all 12 VMs
            assert mock_sub.await_count == 1
            called_cmd = mock_sub.call_args.kwargs["cmd"]
            assert called_cmd[-1] == "list"

        assert len(results) == 12
        by_name = {r.name: r for r in results}
        for i in range(4):
            assert by_name[f"vm-{i:02d}"].status == VMStatus.RUNNING
            assert by_name[f"vm-{i:02d}"].inventory_status == VMInventoryStatus.AVAILABLE
        for i in range(4, 8):
            assert by_name[f"vm-{i:02d}"].status == VMStatus.SUSPENDED
        for i in range(8, 12):
            assert by_name[f"vm-{i:02d}"].status == VMStatus.STOPPED

        # Second sync with no changes must not call VMRepository.update_status
        with patch.object(driver, "_run_subprocess", new_callable=AsyncMock) as mock_sub2, \
             patch.object(VMRepository, "update_status", wraps=VMRepository.update_status) as spy_upd:
            mock_sub2.return_value = (0, vmrun_stdout, "")
            await service.list_vms(db, sync_runtime=True)
            assert mock_sub2.await_count == 1
            assert spy_upd.call_count == 0


@pytest.mark.asyncio
async def test_list_vms_handles_missing_vmx_and_vmrun_failure_safely(tmp_path: Path, monkeypatch):
    _, SessionLocal = _make_db(tmp_path)
    vm_root = tmp_path / "vms"
    monkeypatch.setattr(settings, "ALLOWED_VM_DIRECTORIES", [vm_root])

    valid_vmx = _write_vmx(vm_root / "valid-vm", "valid-vm")
    missing_vmx = vm_root / "missing-vm" / "missing-vm.vmx"

    with SessionLocal() as db:
        db.add_all([
            VMRecord(
                name="valid-vm",
                vmx_path=str(valid_vmx),
                status=VMStatus.RUNNING.value,
                cpus=2,
                memory_mb=2048,
                guest_os="ubuntu-64",
                ownership_status=VMOwnershipStatus.VWS_MANAGED.value,
            ),
            VMRecord(
                name="missing-vm",
                vmx_path=str(missing_vmx),
                status=VMStatus.STOPPED.value,
                cpus=1,
                memory_mb=1024,
                guest_os="ubuntu-64",
                ownership_status=VMOwnershipStatus.PROTECTED_EXTERNAL.value,
            ),
        ])
        db.commit()

        driver = VMwareWorkstationDriver(vmrun_path=tmp_path / "vmrun.exe", vdiskmanager_path=tmp_path / "vdisk.exe")
        service = VMService(driver)

        # vmrun failure must mark accessible VM as UNKNOWN + HYPERVISOR_UNAVAILABLE (never STOPPED)
        with patch.object(driver, "list_running_vms", side_effect=HypervisorExecutionError("vmrun failed")):
            results = await service.list_vms(db, sync_runtime=True)

        by_name = {r.name: r for r in results}
        assert by_name["missing-vm"].inventory_status == VMInventoryStatus.VMX_MISSING
        assert by_name["missing-vm"].status == VMStatus.UNKNOWN
        assert by_name["missing-vm"].ownership_status == VMOwnershipStatus.PROTECTED_EXTERNAL

        assert by_name["valid-vm"].inventory_status == VMInventoryStatus.HYPERVISOR_UNAVAILABLE
        assert by_name["valid-vm"].status == VMStatus.UNKNOWN
        assert by_name["valid-vm"].ownership_status == VMOwnershipStatus.VWS_MANAGED
