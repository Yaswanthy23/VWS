from pathlib import Path
import pytest
from app.core.security import validate_vm_path
from app.core.exceptions import SecurityValidationError, PathNotAllowedError


def test_validate_vm_path_success(sample_storage):
    valid_vmx = sample_storage / "Ubuntu22" / "Ubuntu22.vmx"
    result = validate_vm_path(valid_vmx, [sample_storage])
    assert result == valid_vmx.resolve()


def test_validate_vm_path_outside_allowed_directory(sample_storage, tmp_path):
    outside_dir = tmp_path / "outside_storage"
    outside_dir.mkdir()
    outside_vmx = outside_dir / "forbidden.vmx"
    outside_vmx.write_text('displayName = "Forbidden"\n')

    with pytest.raises(PathNotAllowedError) as exc_info:
        validate_vm_path(outside_vmx, [sample_storage])
    assert "outside approved VM storage directories" in str(exc_info.value)


def test_validate_vm_path_nonexistent_file(sample_storage):
    missing_vmx = sample_storage / "Ubuntu22" / "does_not_exist.vmx"
    with pytest.raises(SecurityValidationError) as exc_info:
        validate_vm_path(missing_vmx, [sample_storage])
    assert "does not exist" in str(exc_info.value)


def test_validate_vm_path_invalid_extension(sample_storage):
    txt_file = sample_storage / "Ubuntu22" / "notes.txt"
    txt_file.write_text("not a vmx")
    with pytest.raises(SecurityValidationError) as exc_info:
        validate_vm_path(txt_file, [sample_storage])
    assert "Only '.vmx' files are permitted" in str(exc_info.value)


def test_validate_vm_path_null_bytes(sample_storage):
    malicious_path = str(sample_storage / "Ubuntu22" / "Ubuntu22.vmx\x00extra")
    with pytest.raises(SecurityValidationError) as exc_info:
        validate_vm_path(malicious_path, [sample_storage])
    assert "forbidden characters" in str(exc_info.value)


def test_validate_vm_path_traversal_attempt(sample_storage, tmp_path):
    outside_file = tmp_path / "target.vmx"
    outside_file.write_text('displayName = "Target"\n')
    
    # Attempting to use relative traversal from inside sample_storage to outside
    traversal_path = sample_storage / ".." / outside_file.name
    with pytest.raises(PathNotAllowedError):
        validate_vm_path(traversal_path, [sample_storage])
