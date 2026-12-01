import pytest
from app.drivers.detector import locate_vmrun
from app.drivers.vmware_workstation import VMwareWorkstationDriver


@pytest.mark.asyncio
async def test_live_vmware_detection_and_list():
    """
    Safe, completely non-destructive verification against the local host.
    - Locates the genuine installed VMware Workstation binary.
    - Executes read-only 'vmrun -T ws list'.
    - Does NOT modify, power on, or power off any virtual machine.
    """
    vmrun_path = locate_vmrun()
    assert vmrun_path.exists()
    assert "vmrun" in vmrun_path.name.lower()

    driver = VMwareWorkstationDriver(vmrun_path=vmrun_path)
    running_vms = await driver.list_running_vms()

    # Must return a valid list (e.g. [] if none are currently running)
    assert isinstance(running_vms, list)
