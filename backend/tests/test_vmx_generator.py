"""
Unit tests for deterministic VMware VMX configuration generation (Stage P1).
"""

import tempfile
from pathlib import Path
import pytest

from app.drivers.vmx_generator import (
    generate_vmx_content,
    escape_vmx_value,
    VMXValidationError,
    SUPPORTED_GUEST_OS,
    SUPPORTED_NETWORK_TYPES,
)
from app.drivers.vmx_parser import parse_vmx_file


class TestVMXGenerator:
    def test_valid_vmx_generation_default_values(self):
        content = generate_vmx_content(
            display_name="Test-Ubuntu-VM",
            guest_os="ubuntu-64",
        )
        assert 'displayName = "Test-Ubuntu-VM"' in content
        assert 'guestOS = "ubuntu-64"' in content
        assert 'numvcpus = "1"' in content
        assert 'memsize = "1024"' in content
        assert 'scsi0:0.fileName = "disk.vmdk"' in content
        assert 'ethernet0.connectionType = "nat"' in content
        assert 'virtualHW.version = "21"' in content
        assert 'ide1:0.present = "FALSE"' in content

    def test_valid_vmx_generation_with_iso_and_custom_specs(self):
        iso_file = r"C:\mini-cloud\isos\ubuntu-24.04.iso"
        content = generate_vmx_content(
            display_name="Production-Debian-12",
            guest_os="debian12-64",
            cpus=4,
            memory_mb=8192,
            disk_filename="debian12_root.vmdk",
            network_type="bridged",
            iso_path=iso_file,
        )
        assert 'displayName = "Production-Debian-12"' in content
        assert 'guestOS = "debian12-64"' in content
        assert 'numvcpus = "4"' in content
        assert 'memsize = "8192"' in content
        assert 'scsi0:0.fileName = "debian12_root.vmdk"' in content
        assert 'ethernet0.connectionType = "bridged"' in content
        assert 'ide1:0.present = "TRUE"' in content
        assert f'ide1:0.fileName = "{iso_file}"' in content
        assert 'ide1:0.deviceType = "cdrom-image"' in content
        assert 'bios.bootOrder = "cdrom,hdd"' in content

    def test_deterministic_output(self):
        content1 = generate_vmx_content("Deterministic-VM", "rhel9-64", cpus=2, memory_mb=2048)
        content2 = generate_vmx_content("Deterministic-VM", "rhel9-64", cpus=2, memory_mb=2048)
        assert content1 == content2

    def test_round_trip_compatibility_with_vmx_parser(self):
        content = generate_vmx_content(
            display_name="Roundtrip-VM",
            guest_os="rhel9-64",
            cpus=2,
            memory_mb=4096,
        )
        with tempfile.NamedTemporaryFile("w", suffix=".vmx", delete=False) as f:
            f.write(content)
            temp_path = Path(f.name)

        try:
            specs = parse_vmx_file(temp_path)
            assert specs.display_name == "Roundtrip-VM"
            assert specs.guest_os == "rhel9-64"
            assert specs.cpus == 2
            assert specs.memory_mb == 4096
        finally:
            if temp_path.exists():
                temp_path.unlink()

    @pytest.mark.parametrize("network_type", ["nat", "bridged", "hostonly"])
    def test_supported_network_types(self, network_type):
        content = generate_vmx_content(
            display_name="Net-Test",
            guest_os="ubuntu-64",
            network_type=network_type,
        )
        assert f'ethernet0.connectionType = "{network_type}"' in content

    def test_invalid_network_type_rejected(self):
        with pytest.raises(VMXValidationError, match="Invalid network type"):
            generate_vmx_content("Net-Test", "ubuntu-64", network_type="custom_vpn")

    @pytest.mark.parametrize(
        "invalid_name",
        [
            "",
            "   ",
            "VM/With/Slashes",
            "VM\\With\\Backslashes",
            "VM\nWithNewline",
            "VM\x00NullByte",
            "VM;cmd",
            "a" * 65,  # Exceeds max length
        ],
    )
    def test_invalid_display_names_rejected(self, invalid_name):
        with pytest.raises(VMXValidationError):
            generate_vmx_content(display_name=invalid_name, guest_os="ubuntu-64")

    def test_windows11_explicitly_rejected_until_tpm_support(self):
        with pytest.raises(VMXValidationError, match="Windows 11 is not supported yet"):
            generate_vmx_content("Win11-VM", "windows11-64")

    def test_unsupported_guest_os_rejected(self):
        with pytest.raises(VMXValidationError, match="Unsupported guest OS"):
            generate_vmx_content("MacOS-VM", "darwin20-64")

    @pytest.mark.parametrize("cpus", [0, -1, 65, 128])
    def test_invalid_cpus_rejected(self, cpus):
        with pytest.raises(VMXValidationError, match="CPU count must be an integer"):
            generate_vmx_content("CPU-Test", "ubuntu-64", cpus=cpus)

    @pytest.mark.parametrize("ram", [64, 100, 70000])
    def test_invalid_memory_range_rejected(self, ram):
        with pytest.raises(VMXValidationError, match="Memory must be an integer between"):
            generate_vmx_content("RAM-Test", "ubuntu-64", memory_mb=ram)

    def test_memory_must_be_multiple_of_4(self):
        with pytest.raises(VMXValidationError, match="must be a multiple of 4 MB"):
            generate_vmx_content("RAM-Test", "ubuntu-64", memory_mb=1025)

    def test_disk_filename_must_end_with_vmdk(self):
        with pytest.raises(VMXValidationError, match="must end with '.vmdk'"):
            generate_vmx_content("Disk-Test", "ubuntu-64", disk_filename="disk.raw")

    def test_iso_must_end_with_iso(self):
        with pytest.raises(VMXValidationError, match="must end with '.iso'"):
            generate_vmx_content("ISO-Test", "ubuntu-64", iso_path="installer.img")

    def test_escape_vmx_value_rejects_newlines_and_null_bytes(self):
        with pytest.raises(VMXValidationError, match="forbidden newline"):
            escape_vmx_value("val\ninjection")

        with pytest.raises(VMXValidationError, match="forbidden newline"):
            escape_vmx_value("val\rinjection")

        with pytest.raises(VMXValidationError, match="forbidden newline"):
            escape_vmx_value("val\x00null")

    def test_escape_vmx_value_escapes_quotes(self):
        escaped = escape_vmx_value('value "with" quotes')
        assert escaped == 'value \\"with\\" quotes'

    def test_seed_iso_without_install_iso_uses_ide1_0_master(self):
        seed_file = r"C:\mini-cloud\vms_storage\val\seed.iso"
        content = generate_vmx_content(
            display_name="vws-val-8",
            guest_os="ubuntu-64",
            cpus=2,
            memory_mb=2048,
            disk_filename="validate.vmdk",
            network_type="nat",
            iso_path=None,
            seed_iso_path=seed_file,
            boot_order="hdd,cdrom",
        )
        assert 'ide1:0.present = "TRUE"' in content
        assert f'ide1:0.fileName = "{seed_file}"' in content
        assert 'ide1:0.deviceType = "cdrom-image"' in content
        assert 'ide1:0.startConnected = "TRUE"' in content
        assert "ide1:1" not in content
        assert 'bios.bootOrder = "hdd,cdrom"' in content
