"""
Unit tests for hypervisor driver virtual disk creation (create_disk) (Stage P1).
"""

import asyncio
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch
import pytest

from app.core.exceptions import HypervisorExecutionError, VMOperationTimeoutError
from app.drivers.vmware_workstation import VMwareWorkstationDriver


class TestDriverDiskCreation:
    @pytest.mark.asyncio
    async def test_create_disk_arguments_vector_and_zero_shell(self, tmp_path):
        dummy_vdisk_bin = tmp_path / "vmware-vdiskmanager.exe"
        dummy_vdisk_bin.touch()
        dummy_vmrun_bin = tmp_path / "vmrun.exe"
        dummy_vmrun_bin.touch()

        driver = VMwareWorkstationDriver(
            vmrun_path=dummy_vmrun_bin,
            vdiskmanager_path=dummy_vdisk_bin,
        )

        target_disk = tmp_path / "vms" / "test_vm" / "test_vm.vmdk"

        mock_proc = MagicMock()
        mock_proc.returncode = 0
        mock_proc.communicate = AsyncMock(return_value=(b"Disk created successfully", b""))

        with patch("asyncio.create_subprocess_exec", return_value=mock_proc) as mock_exec:
            await driver.create_disk(
                disk_path=target_disk,
                size_gb=25,
                adapter_type="lsilogic",
                disk_type=0,
            )

            assert mock_exec.called
            call_args = mock_exec.call_args[0]
            # Verify command vector
            assert call_args[0] == str(dummy_vdisk_bin)
            assert call_args[1] == "-c"
            assert call_args[2] == "-s"
            assert call_args[3] == "25GB"
            assert call_args[4] == "-a"
            assert call_args[5] == "lsilogic"
            assert call_args[6] == "-t"
            assert call_args[7] == "0"
            assert call_args[8] == str(target_disk.resolve())

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "invalid_path",
        [
            "disk.raw",
            "disk.qcow2",
            "disk.iso",
            "disk",
        ],
    )
    async def test_create_disk_rejects_non_vmdk_extension(self, tmp_path, invalid_path):
        driver = VMwareWorkstationDriver(
            vmrun_path=tmp_path / "vmrun.exe",
            vdiskmanager_path=tmp_path / "vdisk.exe",
        )
        with pytest.raises(ValueError, match="must have a '.vmdk' extension"):
            await driver.create_disk(
                disk_path=tmp_path / invalid_path,
                size_gb=20,
            )

    @pytest.mark.asyncio
    @pytest.mark.parametrize("invalid_size", [0, -1, -50, 9000])
    async def test_create_disk_rejects_invalid_capacity(self, tmp_path, invalid_size):
        driver = VMwareWorkstationDriver(
            vmrun_path=tmp_path / "vmrun.exe",
            vdiskmanager_path=tmp_path / "vdisk.exe",
        )
        with pytest.raises(ValueError, match="Disk capacity must be an integer between 1 and 8192 GB"):
            await driver.create_disk(
                disk_path=tmp_path / "valid.vmdk",
                size_gb=invalid_size,
            )

    @pytest.mark.asyncio
    async def test_create_disk_rejects_invalid_adapter(self, tmp_path):
        driver = VMwareWorkstationDriver(
            vmrun_path=tmp_path / "vmrun.exe",
            vdiskmanager_path=tmp_path / "vdisk.exe",
        )
        with pytest.raises(ValueError, match="Invalid adapter type"):
            await driver.create_disk(
                disk_path=tmp_path / "valid.vmdk",
                size_gb=20,
                adapter_type="nvme_unsupported",
            )

    @pytest.mark.asyncio
    @pytest.mark.parametrize("invalid_type", [-1, 6, 10])
    async def test_create_disk_rejects_invalid_disk_type(self, tmp_path, invalid_type):
        driver = VMwareWorkstationDriver(
            vmrun_path=tmp_path / "vmrun.exe",
            vdiskmanager_path=tmp_path / "vdisk.exe",
        )
        with pytest.raises(ValueError, match="Invalid disk type"):
            await driver.create_disk(
                disk_path=tmp_path / "valid.vmdk",
                size_gb=20,
                disk_type=invalid_type,
            )

    @pytest.mark.asyncio
    async def test_create_disk_subprocess_failure_raises_hypervisor_error(self, tmp_path):
        driver = VMwareWorkstationDriver(
            vmrun_path=tmp_path / "vmrun.exe",
            vdiskmanager_path=tmp_path / "vdisk.exe",
        )

        mock_proc = MagicMock()
        mock_proc.returncode = 1
        mock_proc.communicate = AsyncMock(return_value=(b"", b"Error: Disk already exists"))

        with patch("asyncio.create_subprocess_exec", return_value=mock_proc):
            with pytest.raises(HypervisorExecutionError, match="Failed to create virtual disk"):
                await driver.create_disk(
                    disk_path=tmp_path / "test.vmdk",
                    size_gb=20,
                )

    @pytest.mark.asyncio
    async def test_create_disk_timeout_raises_timeout_error(self, tmp_path):
        driver = VMwareWorkstationDriver(
            vmrun_path=tmp_path / "vmrun.exe",
            vdiskmanager_path=tmp_path / "vdisk.exe",
        )

        mock_proc = MagicMock()
        mock_proc.communicate = AsyncMock(side_effect=asyncio.TimeoutError)
        mock_proc.kill = MagicMock()
        mock_proc.wait = AsyncMock()

        with patch("asyncio.create_subprocess_exec", return_value=mock_proc):
            with pytest.raises(VMOperationTimeoutError, match="vdiskmanager command timed out"):
                await driver.create_disk(
                    disk_path=tmp_path / "timeout.vmdk",
                    size_gb=20,
                    timeout=1,
                )

    @pytest.mark.asyncio
    async def test_mock_driver_create_disk_compatibility(self, mock_driver, tmp_path):
        target_disk = tmp_path / "mock_test" / "mock.vmdk"
        await mock_driver.create_disk(
            disk_path=target_disk,
            size_gb=30,
            adapter_type="lsilogic",
            disk_type=0,
        )
        assert target_disk.exists()
        assert len(mock_driver.created_disks) == 1
        assert mock_driver.created_disks[0]["size_gb"] == 30
        assert mock_driver.created_disks[0]["adapter_type"] == "lsilogic"
