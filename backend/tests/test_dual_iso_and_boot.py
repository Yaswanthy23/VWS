from io import BytesIO
import hashlib
from pathlib import Path
import pytest
import pycdlib

from app.core.exceptions import PathNotAllowedError, SecurityValidationError, ValidationError
from app.drivers.vmx_generator import (
    VMXValidationError,
    generate_vmx_content,
    update_vmx_boot_and_media,
)
from app.services.autoinstall_boot_iso import (
    AutoinstallBootISOPreparer,
    patch_ubuntu_grub_cfg,
)


def _create_synthetic_ubuntu_iso(target_path: Path, include_uefi: bool = True) -> None:
    """Creates a minimal BIOS+UEFI El Torito ISO matching Ubuntu 24.04.4 structure."""
    iso = pycdlib.PyCdlib()
    iso.new(interchange_level=3, rock_ridge="1.09", joliet=3)
    iso.add_directory("/BOOT", rr_name="boot", joliet_path="/boot")
    iso.add_directory("/BOOT/GRUB", rr_name="grub", joliet_path="/boot/grub")
    iso.add_directory("/CASPER", rr_name="casper", joliet_path="/casper")

    grub_cfg = (
        "set timeout=30\n\n"
        "menuentry \"Try or Install Ubuntu Server\" {\n"
        "\tset gfxpayload=keep\n"
        "\tlinux\t/casper/vmlinuz  ---\n"
        "\tinitrd\t/casper/initrd\n"
        "}\n"
    ).encode("utf-8")

    iso.add_fp(
        BytesIO(grub_cfg),
        len(grub_cfg),
        iso_path="/BOOT/GRUB/GRUB.CFG;1",
        rr_name="grub.cfg",
        joliet_path="/boot/grub/grub.cfg",
    )
    kernel_bytes = b"MOCK_VMLINUZ"
    initrd_bytes = b"MOCK_INITRD"
    iso.add_fp(
        BytesIO(kernel_bytes),
        len(kernel_bytes),
        iso_path="/CASPER/VMLINUZ.;1",
        rr_name="vmlinuz",
        joliet_path="/casper/vmlinuz",
    )
    iso.add_fp(
        BytesIO(initrd_bytes),
        len(initrd_bytes),
        iso_path="/CASPER/INITRD.;1",
        rr_name="initrd",
        joliet_path="/casper/initrd",
    )

    bios_boot = b"\x00" * 2048
    iso.add_fp(
        BytesIO(bios_boot),
        len(bios_boot),
        iso_path="/BOOT/ELTORITO.IMG;1",
        rr_name="eltorito.img",
        joliet_path="/boot/eltorito.img",
    )
    iso.add_eltorito("/BOOT/ELTORITO.IMG;1", bootcatfile="/BOOT/BOOT.CAT;1", media_name="noemul")

    if include_uefi:
        efi_boot = b"\x00" * 4096
        iso.add_fp(
            BytesIO(efi_boot),
            len(efi_boot),
            iso_path="/BOOT/EFIBOOT.IMG;1",
            rr_name="efiboot.img",
            joliet_path="/boot/efiboot.img",
        )
        iso.add_eltorito("/BOOT/EFIBOOT.IMG;1", media_name="noemul", efi=True)

    iso.write(str(target_path))
    iso.close()


def test_dual_iso_vmx_generation_and_boot_order():
    ubuntu_iso = r"C:\mini-cloud\isos\ubuntu-24.04.4-autoinstall.iso"
    seed_iso = r"C:\mini-cloud\vms_storage\ubuntu-01\seed.iso"

    content = generate_vmx_content(
        display_name="ubuntu-01",
        guest_os="ubuntu-64",
        cpus=2,
        memory_mb=2048,
        disk_filename="ubuntu-01.vmdk",
        network_type="bridged",
        iso_path=ubuntu_iso,
        seed_iso_path=seed_iso,
    )

    assert 'ide1:0.present = "TRUE"' in content
    assert f'ide1:0.fileName = "{ubuntu_iso}"' in content
    assert 'ide1:0.deviceType = "cdrom-image"' in content
    assert 'ide1:0.startConnected = "TRUE"' in content

    assert 'ide1:1.present = "TRUE"' in content
    assert f'ide1:1.fileName = "{seed_iso}"' in content
    assert 'ide1:1.deviceType = "cdrom-image"' in content
    assert 'ide1:1.startConnected = "TRUE"' in content

    assert 'bios.bootOrder = "cdrom,hdd"' in content
    assert 'ethernet0.connectionType = "bridged"' in content


def test_non_autoinstall_vmx_compatibility_unchanged():
    content = generate_vmx_content(
        display_name="Standard-VM",
        guest_os="ubuntu-64",
        iso_path=r"C:\mini-cloud\isos\ubuntu.iso",
    )
    assert "ide1:1" not in content
    assert 'ide1:0.present = "TRUE"' in content
    assert 'bios.bootOrder = "cdrom,hdd"' in content


def test_vmx_validation_rejects_bad_seed_iso_and_boot_order():
    with pytest.raises(VMXValidationError, match="Seed ISO media"):
        generate_vmx_content(
            display_name="Bad-Seed",
            guest_os="ubuntu-64",
            iso_path=r"C:\isos\ubuntu.iso",
            seed_iso_path=r"C:\vms\seed.img",
        )

    with pytest.raises(VMXValidationError, match="Invalid boot order"):
        generate_vmx_content(
            display_name="Bad-Order",
            guest_os="ubuntu-64",
            iso_path=r"C:\isos\ubuntu.iso",
            boot_order="floppy,cdrom",
        )


def test_update_vmx_boot_and_media_preserves_vmware_generated_properties():
    existing_vmx = (
        '.encoding = "windows-1252"\n'
        'displayName = "sample"\n'
        'ethernet0.connectionType = "bridged"\n'
        'ethernet0.generatedAddress = "00:0c:29:de:66:29"\n'
        'uuid.bios = "56 4d 36 b8 18 65 61 a1-0e 60 38 c2 cf de 66 29"\n'
        'uuid.location = "56 4d 36 b8 18 65 61 a1-0e 60 38 c2 cf de 66 29"\n'
        'ide1:0.present = "TRUE"\n'
        'ide1:0.fileName = "C:\\isos\\ubuntu-autoinstall.iso"\n'
        'ide1:0.startConnected = "TRUE"\n'
        'ide1:1.present = "TRUE"\n'
        'ide1:1.fileName = "C:\\vms\\seed.iso"\n'
        'ide1:1.startConnected = "TRUE"\n'
        'bios.bootOrder = "cdrom,hdd"\n'
    )

    updated = update_vmx_boot_and_media(
        existing_vmx,
        iso_connected=False,
        seed_iso_path="",
        seed_connected=False,
        boot_order="hdd,cdrom",
    )

    assert 'ethernet0.generatedAddress = "00:0c:29:de:66:29"' in updated
    assert 'uuid.bios = "56 4d 36 b8 18 65 61 a1-0e 60 38 c2 cf de 66 29"' in updated
    assert 'uuid.location = "56 4d 36 b8 18 65 61 a1-0e 60 38 c2 cf de 66 29"' in updated
    assert 'ide1:0.startConnected = "FALSE"' in updated
    assert 'ide1:1.present = "FALSE"' in updated
    assert 'ide1:1.startConnected = "FALSE"' in updated
    assert 'bios.bootOrder = "hdd,cdrom"' in updated


def test_patch_ubuntu_grub_cfg_injects_autoinstall_and_timeout():
    raw = (
        "set timeout=30\n"
        'menuentry "Try or Install Ubuntu Server" {\n'
        "\tlinux\t/casper/vmlinuz  ---\n"
        "\tinitrd\t/casper/initrd\n"
        "}\n"
    )
    patched = patch_ubuntu_grub_cfg(raw)
    assert "set timeout=1" in patched
    assert "linux\t/casper/vmlinuz autoinstall  ---" in patched
    # Idempotent
    assert patch_ubuntu_grub_cfg(patched) == patched


def test_prepare_autoinstall_iso_preserves_bios_uefi_and_never_modifies_source(tmp_path):
    iso_root = tmp_path / "isos"
    cache_dir = iso_root / ".autoinstall_cache"
    iso_root.mkdir()
    src_iso = iso_root / "ubuntu-24.04.4-live-server-amd64.iso"
    _create_synthetic_ubuntu_iso(src_iso, include_uefi=True)

    orig_sha256 = hashlib.sha256(src_iso.read_bytes()).hexdigest()

    preparer = AutoinstallBootISOPreparer(
        cache_dir=cache_dir,
        allowed_iso_dirs=[iso_root],
    )
    cached_iso = preparer.prepare_autoinstall_iso(src_iso)

    assert cached_iso.exists()
    assert cached_iso.parent == cache_dir.resolve()
    # Original ISO untouched
    assert hashlib.sha256(src_iso.read_bytes()).hexdigest() == orig_sha256

    validation = preparer.validate_iso_structure(cached_iso, require_autoinstall=True)
    assert validation.has_bios_eltorito is True
    assert validation.has_uefi_eltorito is True
    assert validation.has_vmlinuz is True
    assert validation.has_initrd is True
    assert validation.has_autoinstall_param is True
    assert validation.timeout_seconds == 1

    # Second call hits cache cleanly
    assert preparer.prepare_autoinstall_iso(src_iso) == cached_iso


def test_prepare_autoinstall_iso_rejects_missing_uefi_and_unauthorized_paths(tmp_path):
    iso_root = tmp_path / "isos"
    outside_dir = tmp_path / "outside"
    iso_root.mkdir()
    outside_dir.mkdir()

    no_uefi_iso = iso_root / "bios_only.iso"
    _create_synthetic_ubuntu_iso(no_uefi_iso, include_uefi=False)

    preparer = AutoinstallBootISOPreparer(
        cache_dir=iso_root / ".cache",
        allowed_iso_dirs=[iso_root],
    )

    with pytest.raises(ValidationError, match="missing required El Torito boot entries"):
        preparer.prepare_autoinstall_iso(no_uefi_iso)

    outside_iso = outside_dir / "evil.iso"
    outside_iso.write_bytes(b"not_an_iso")
    with pytest.raises(PathNotAllowedError):
        preparer.prepare_autoinstall_iso(outside_iso)

    with pytest.raises(SecurityValidationError):
        preparer.prepare_autoinstall_iso(iso_root / ".." / "outside" / "evil.iso")
