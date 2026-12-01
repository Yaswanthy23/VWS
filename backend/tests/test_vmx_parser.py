from app.drivers.vmx_parser import parse_vmx_file
from app.core.exceptions import InvalidVMXError
import pytest


def test_parse_vmx_valid_attributes(sample_storage):
    vmx_path = sample_storage / "Ubuntu22" / "Ubuntu22.vmx"
    specs = parse_vmx_file(vmx_path)

    assert specs.display_name == "Ubuntu 22.04 LTS"
    assert specs.guest_os == "ubuntu-64"
    assert specs.memory_mb == 4096
    assert specs.cpus == 4
    assert specs.checkpoint_state is None


def test_parse_vmx_suspended_state(sample_storage):
    vmx_path = sample_storage / "Debian12" / "Debian12.vmx"
    specs = parse_vmx_file(vmx_path)

    assert specs.display_name == "Debian 12"
    assert specs.guest_os == "debian-64"
    assert specs.memory_mb == 2048
    assert specs.cpus == 2
    assert specs.checkpoint_state == "Debian12.vmss"


def test_parse_vmx_orphaned_state_ignored(sample_storage, tmp_path):
    """
    If checkpoint.vmState references a file that does not exist,
    checkpoint_state should be evaluated as None (not suspended).
    """
    orphaned_vmx = sample_storage / "Ubuntu22" / "orphaned.vmx"
    orphaned_vmx.write_text(
        'displayName = "Orphaned"\n'
        'checkpoint.vmState = "non_existent.vmss"\n'
    )
    specs = parse_vmx_file(orphaned_vmx)
    assert specs.checkpoint_state is None


def test_parse_vmx_nonexistent_file(tmp_path):
    missing_path = tmp_path / "ghost.vmx"
    with pytest.raises(InvalidVMXError):
        parse_vmx_file(missing_path)
