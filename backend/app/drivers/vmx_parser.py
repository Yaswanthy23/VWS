from pathlib import Path
from typing import Dict, Optional
from app.core.exceptions import InvalidVMXError
from app.models.domain import VMSpecs
from app.core.logging import logger


def parse_vmx_file(vmx_path: Path) -> VMSpecs:
    """
    Parses a VMware .vmx file and extracts essential VM metadata.
    Does not execute any hypervisor commands; purely read-only text analysis.
    """
    if not vmx_path.exists() or not vmx_path.is_file():
        raise InvalidVMXError(f"VMX file does not exist: {vmx_path}")

    properties: Dict[str, str] = {}
    
    # Try UTF-8 first, fallback to latin-1
    content = ""
    for encoding in ("utf-8", "latin-1", "cp1252"):
        try:
            content = vmx_path.read_text(encoding=encoding)
            break
        except UnicodeDecodeError:
            continue

    if not content:
        raise InvalidVMXError(f"Unable to read .vmx file with supported encodings: {vmx_path}")

    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue

        if "=" in line:
            key, _, val = line.partition("=")
            clean_key = key.strip()
            clean_val = val.strip().strip('"').strip("'")
            properties[clean_key.lower()] = clean_val

    # Extract display name or fallback to file stem
    display_name = properties.get("displayname")
    if not display_name:
        display_name = vmx_path.stem

    guest_os = properties.get("guestos", "other")

    try:
        memory_mb = int(properties.get("memsize", "1024"))
    except ValueError:
        memory_mb = 1024

    try:
        cpus = int(properties.get("numvcpus", "1"))
    except ValueError:
        cpus = 1

    # Checkpoint state check:
    # VMware sets checkpoint.vmState = "name.vmss" when suspended.
    checkpoint_state = properties.get("checkpoint.vmstate", "").strip()
    valid_checkpoint: Optional[str] = None
    if checkpoint_state:
        checkpoint_file = vmx_path.parent / checkpoint_state
        if checkpoint_file.is_file() and checkpoint_file.stat().st_size > 0:
            valid_checkpoint = checkpoint_state

    return VMSpecs(
        display_name=display_name,
        guest_os=guest_os,
        cpus=cpus,
        memory_mb=memory_mb,
        checkpoint_state=valid_checkpoint,
    )
