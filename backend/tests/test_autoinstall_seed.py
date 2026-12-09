from io import BytesIO
from pathlib import Path
import pytest
import pycdlib
import yaml

from app.core.exceptions import PathNotAllowedError, SecurityValidationError, ValidationError
from app.services.autoinstall_config import (
    AutoinstallConfigError,
    AutoinstallConfigService,
    AutoinstallInput,
    generate_sha512_crypt_hash,
)
from app.services.seed_iso_builder import SeedISOBuilder


def _sample_input(**overrides) -> AutoinstallInput:
    defaults = {
        "vm_id": 42,
        "real_name": "Ubuntu Admin",
        "hostname": "ubuntu-node-01",
        "username": "ubuntu",
        "password": "S3cure!PassWord#2026",
    }
    defaults.update(overrides)
    return AutoinstallInput(**defaults)


def test_sha512_crypt_official_vector_and_format():
    # Official Ulrich Drepper SHA-512 crypt test vector (5000 rounds)
    expected = (
        "$6$saltstring$"
        "svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1"
    )
    assert generate_sha512_crypt_hash("Hello world!", salt="saltstring", rounds=5000) == expected

    # Random salt generation format check
    hashed = generate_sha512_crypt_hash("MySecretPass123!")
    assert hashed.startswith("$6$")
    parts = hashed.split("$")
    assert len(parts) == 4
    assert parts[1] == "6"
    assert len(parts[2]) == 16
    assert len(parts[3]) == 86


def test_valid_user_data_generation_and_structure():
    svc = AutoinstallConfigService()
    cfg = _sample_input()
    user_data = svc.generate_user_data(cfg)

    assert user_data.startswith("#cloud-config\n")
    parsed = yaml.safe_load(user_data)
    assert isinstance(parsed, dict)
    ai = parsed["autoinstall"]

    assert ai["version"] == 1
    assert ai["locale"] == "en_US.UTF-8"
    assert ai["keyboard"] == {"layout": "us", "variant": ""}
    assert ai["refresh-installer"] == {"update": False}
    assert ai["network"] == {
        "version": 2,
        "ethernets": {
            "all-en": {
                "match": {"name": "en*"},
                "dhcp4": True,
                "dhcp-identifier": "mac",
            }
        },
    }
    assert ai["proxy"] == ""
    assert ai["apt"]["fallback"] == "offline-install"
    assert ai["storage"] == {"layout": {"name": "lvm", "sizing-policy": "all"}}
    assert ai["identity"]["realname"] == "Ubuntu Admin"
    assert ai["identity"]["hostname"] == "ubuntu-node-01"
    assert ai["identity"]["username"] == "ubuntu"
    assert ai["identity"]["password"].startswith("$6$")
    assert ai["ssh"] == {"install-server": True, "allow-pw": True}
    assert ai["shutdown"] == "poweroff"

    # Preserves DHCP networking in installed OS and schedules open-vm-tools on first boot
    late_cmds_joined = "\n".join(ai["late-commands"])
    assert "/target/etc/netplan/99-vws-dhcp.yaml" in late_cmds_joined
    assert "dhcp4: true" in late_cmds_joined
    assert "vws-open-vm-tools.service" in late_cmds_joined


def test_plaintext_password_absent_from_generated_yaml_and_repr():
    svc = AutoinstallConfigService()
    secret = "UltraSecretPlaintext_9911!"
    cfg = _sample_input(password=secret)
    bundle = svc.generate_bundle(cfg)

    assert secret not in bundle.user_data
    assert secret not in bundle.meta_data
    assert secret not in repr(cfg)
    assert secret not in repr(bundle)


def test_valid_meta_data_generation_and_unique_instance_id():
    svc = AutoinstallConfigService()
    cfg = _sample_input()
    bundle1 = svc.generate_bundle(cfg)
    bundle2 = svc.generate_bundle(cfg)

    meta1 = yaml.safe_load(bundle1.meta_data)
    meta2 = yaml.safe_load(bundle2.meta_data)

    assert meta1["local-hostname"] == "ubuntu-node-01"
    assert meta1["instance-id"].startswith("vws-vm-42-")
    assert meta1["instance-id"] != meta2["instance-id"]


@pytest.mark.parametrize(
    "bad_hostname",
    ["", "   ", "-leading", "trailing-", "has.dot", "has space", "a" * 64, "bad\ninjection"],
)
def test_hostname_validation_rejects_invalid(bad_hostname):
    svc = AutoinstallConfigService()
    with pytest.raises(AutoinstallConfigError):
        svc.validate_input(_sample_input(hostname=bad_hostname))


@pytest.mark.parametrize(
    "bad_username",
    ["", "root", "daemon", "1startsdigit", "UPPER", "has space", "a" * 33, "bad:colon"],
)
def test_username_validation_rejects_invalid(bad_username):
    svc = AutoinstallConfigService()
    with pytest.raises(AutoinstallConfigError):
        svc.validate_input(_sample_input(username=bad_username))


def test_seed_iso_builder_creates_valid_cidata_iso(tmp_path):
    allowed_root = tmp_path / "vms"
    vm_dir = allowed_root / "ubuntu-node-01"
    vm_dir.mkdir(parents=True)

    svc = AutoinstallConfigService()
    bundle = svc.generate_bundle(_sample_input())
    builder = SeedISOBuilder(allowed_directories=[allowed_root])
    result = builder.build_seed_iso(vm_dir=vm_dir, bundle=bundle)

    assert result.iso_path == (vm_dir / "seed.iso").resolve()
    assert result.iso_path.exists()
    assert result.size_bytes > 0
    assert result.hostname == "ubuntu-node-01"
    assert result.instance_id == bundle.instance_id

    # Inspect ISO with pycdlib
    iso = pycdlib.PyCdlib()
    iso.open(str(result.iso_path))
    try:
        vol_id = iso.pvd.volume_identifier.decode("ascii", errors="ignore").strip()
        assert vol_id == "CIDATA"

        rr_entries = []
        for _, _, files in iso.walk(rr_path="/"):
            rr_entries.extend(files)
        assert "user-data" in rr_entries
        assert "meta-data" in rr_entries

        ud_buf = BytesIO()
        iso.get_file_from_iso_fp(ud_buf, rr_path="/user-data")
        assert ud_buf.getvalue().decode("utf-8") == bundle.user_data

        md_buf = BytesIO()
        iso.get_file_from_iso_fp(md_buf, rr_path="/meta-data")
        assert md_buf.getvalue().decode("utf-8") == bundle.meta_data
    finally:
        iso.close()

    # Secure cleanup removes seed.iso
    assert builder.cleanup_seed_iso(result.iso_path) is True
    assert not result.iso_path.exists()
    assert builder.cleanup_seed_iso(result.iso_path) is False


def test_seed_iso_builder_rejects_path_traversal_and_unauthorized_dirs(tmp_path):
    allowed_root = tmp_path / "approved_vms"
    allowed_root.mkdir()
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()
    vm_dir = allowed_root / "vm1"
    vm_dir.mkdir()

    svc = AutoinstallConfigService()
    bundle = svc.generate_bundle(_sample_input())
    builder = SeedISOBuilder(allowed_directories=[allowed_root])

    # Path traversal in vm_dir
    with pytest.raises(SecurityValidationError):
        builder.build_seed_iso(vm_dir=vm_dir / ".." / "outside", bundle=bundle)

    # Path traversal in filename
    with pytest.raises(SecurityValidationError):
        builder.build_seed_iso(vm_dir=vm_dir, bundle=bundle, filename="../escape.iso")

    # Unauthorized directory outside allowed_directories
    with pytest.raises(PathNotAllowedError):
        builder.build_seed_iso(vm_dir=outside_dir, bundle=bundle)

    # Non-existent directory inside allowed_directories
    with pytest.raises(ValidationError):
        builder.build_seed_iso(vm_dir=allowed_root / "does_not_exist", bundle=bundle)


def test_seed_iso_builder_cleans_up_temp_files_on_failure(tmp_path, monkeypatch):
    allowed_root = tmp_path / "approved_vms"
    vm_dir = allowed_root / "vm1"
    vm_dir.mkdir(parents=True)

    # Pre-existing file must never be touched
    existing_vmx = vm_dir / "vm1.vmx"
    existing_vmx.write_text('displayName = "vm1"\n', encoding="utf-8")

    svc = AutoinstallConfigService()
    bundle = svc.generate_bundle(_sample_input())
    builder = SeedISOBuilder(allowed_directories=[allowed_root])

    def broken_replace(src, dst):
        raise OSError("Simulated disk replace failure")

    monkeypatch.setattr("app.services.seed_iso_builder.os.replace", broken_replace)

    with pytest.raises(OSError, match="Simulated disk replace failure"):
        builder.build_seed_iso(vm_dir=vm_dir, bundle=bundle)

    remaining_files = [p.name for p in vm_dir.iterdir()]
    assert remaining_files == ["vm1.vmx"]


def test_seed_iso_permissions_handling(tmp_path, monkeypatch):
    allowed_root = tmp_path / "approved_vms"
    vm_dir = allowed_root / "vm1"
    vm_dir.mkdir(parents=True)

    svc = AutoinstallConfigService()
    bundle = svc.generate_bundle(_sample_input())
    builder = SeedISOBuilder(allowed_directories=[allowed_root])

    calls = []

    def spy_restrict(path: Path) -> bool:
        calls.append(Path(path).name)
        return True

    monkeypatch.setattr("app.services.seed_iso_builder._restrict_windows_file_permissions", spy_restrict)

    result = builder.build_seed_iso(vm_dir=vm_dir, bundle=bundle)
    assert result.iso_path.exists()
    assert len(calls) == 2
    assert calls[-1] == "seed.iso"
