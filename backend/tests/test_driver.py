import asyncio
from unittest.mock import AsyncMock, patch
import pytest

from app.drivers.vmware_workstation import VMwareWorkstationDriver
from app.drivers.detector import locate_vmrun
from app.models.domain import PowerMode, VMStatus
from app.core.exceptions import (
    VMAlreadyRunningError,
    VMNotRunningError,
    VMOperationTimeoutError,
    HypervisorNotFoundError,
)


def test_locate_vmrun_custom_success(tmp_path):
    fake_vmrun = tmp_path / "vmrun.exe"
    fake_vmrun.write_bytes(b"")
    # Mark executable on Windows/Linux
    fake_vmrun.chmod(0o755)

    located = locate_vmrun(str(fake_vmrun))
    assert located == fake_vmrun.resolve()


def test_locate_vmrun_invalid_custom():
    with pytest.raises(HypervisorNotFoundError):
        locate_vmrun("C:/nonexistent/path/to/vmrun.exe")


@pytest.mark.asyncio
async def test_driver_already_powered_on_mapping(tmp_path):
    driver = VMwareWorkstationDriver.__new__(VMwareWorkstationDriver)
    driver.vmrun_path = tmp_path / "fake_vmrun"

    error_msg = "Error: The virtual machine is already powered on: C:\\VMs\\test.vmx"

    with patch.object(
        driver,
        "_execute_vmrun",
        side_effect=VMAlreadyRunningError(error_msg),
    ):
        with pytest.raises(VMAlreadyRunningError):
            await driver.start("C:/VMs/test.vmx")


@pytest.mark.asyncio
async def test_driver_not_powered_on_mapping(tmp_path):
    driver = VMwareWorkstationDriver.__new__(VMwareWorkstationDriver)
    driver.vmrun_path = tmp_path / "fake_vmrun"

    with patch.object(
        driver,
        "_execute_vmrun",
        side_effect=VMNotRunningError("The virtual machine is not powered on."),
    ):
        with pytest.raises(VMNotRunningError):
            await driver.stop("C:/VMs/test.vmx", mode=PowerMode.SOFT)


@pytest.mark.asyncio
async def test_driver_timeout_mapping(tmp_path):
    driver = VMwareWorkstationDriver.__new__(VMwareWorkstationDriver)
    driver.vmrun_path = tmp_path / "fake_vmrun"

    with patch.object(
        driver,
        "_execute_vmrun",
        side_effect=VMOperationTimeoutError("vmrun command timed out"),
    ):
        with pytest.raises(VMOperationTimeoutError):
            await driver.stop("C:/VMs/test.vmx", mode=PowerMode.SOFT)


@pytest.mark.asyncio
async def test_driver_start_headless_nogui_arg(tmp_path):
    driver = VMwareWorkstationDriver.__new__(VMwareWorkstationDriver)
    driver.vmrun_path = tmp_path / "fake_vmrun"

    fake_vmx = tmp_path / "test.vmx"
    fake_vmx.write_text("config.version = \"8\"\n")

    executed_args = []

    async def mock_execute(args, timeout=None):
        executed_args.append(args)
        return ""

    with patch.object(driver, "_execute_vmrun", side_effect=mock_execute):
        with patch.object(driver, "list_running_vms", return_value=[str(fake_vmx.resolve())]):
            await driver.start(str(fake_vmx), gui=False)

    assert len(executed_args) >= 1
    start_cmd = executed_args[0]
    assert start_cmd[0] == "start"
    assert start_cmd[1] == str(fake_vmx.resolve())
    assert start_cmd[2] == "nogui", f"Expected nogui flag, got {start_cmd[2]}"


@pytest.mark.asyncio
async def test_driver_start_gui_arg(tmp_path):
    driver = VMwareWorkstationDriver.__new__(VMwareWorkstationDriver)
    driver.vmrun_path = tmp_path / "fake_vmrun"

    fake_vmx = tmp_path / "test.vmx"
    fake_vmx.write_text("config.version = \"8\"\n")

    executed_args = []

    async def mock_execute(args, timeout=None):
        executed_args.append(args)
        return ""

    with patch.object(driver, "_execute_vmrun", side_effect=mock_execute):
        with patch.object(driver, "list_running_vms", return_value=[str(fake_vmx.resolve())]):
            await driver.start(str(fake_vmx), gui=True)

    assert len(executed_args) >= 1
    start_cmd = executed_args[0]
    assert start_cmd[0] == "start"
    assert start_cmd[1] == str(fake_vmx.resolve())
    assert start_cmd[2] == "gui", f"Expected gui flag, got {start_cmd[2]}"


@pytest.mark.asyncio
async def test_driver_get_guest_ip_valid(tmp_path):
    driver = VMwareWorkstationDriver.__new__(VMwareWorkstationDriver)
    driver.vmrun_path = tmp_path / "fake_vmrun"
    fake_vmx = tmp_path / "test.vmx"
    fake_vmx.write_text("config.version = \"8\"\n")

    with patch.object(driver, "_execute_vmrun", return_value="192.168.50.12\n"):
        ip = await driver.get_guest_ip(str(fake_vmx))
        assert ip == "192.168.50.12"


@pytest.mark.asyncio
async def test_driver_get_guest_ip_unknown_returns_none(tmp_path):
    driver = VMwareWorkstationDriver.__new__(VMwareWorkstationDriver)
    driver.vmrun_path = tmp_path / "fake_vmrun"
    fake_vmx = tmp_path / "test.vmx"
    fake_vmx.write_text("config.version = \"8\"\n")

    # VMware Workstation outputs 'unknown' when Tools is absent or uninitialized
    with patch.object(driver, "_execute_vmrun", return_value="unknown\n"):
        ip = await driver.get_guest_ip(str(fake_vmx))
        assert ip is None


@pytest.mark.asyncio
async def test_driver_get_guest_ip_loopback_returns_none(tmp_path):
    driver = VMwareWorkstationDriver.__new__(VMwareWorkstationDriver)
    driver.vmrun_path = tmp_path / "fake_vmrun"
    fake_vmx = tmp_path / "test.vmx"
    fake_vmx.write_text("config.version = \"8\"\n")

    with patch.object(driver, "_execute_vmrun", return_value="127.0.0.1\n"):
        ip = await driver.get_guest_ip(str(fake_vmx))
        assert ip is None


