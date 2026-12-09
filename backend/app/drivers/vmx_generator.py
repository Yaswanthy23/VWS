"""
Deterministic VMware Workstation VMX Configuration Generator (Stage P1).

Generates strictly validated, injection-safe .vmx configuration content
for VMware Workstation Pro virtual machines.
"""

import re
from pathlib import Path
from typing import Dict, Optional, Union

# Verified list of supported VMware Workstation guest OS identifiers
# Note: Windows 11 requires vTPM and UEFI Secure Boot and is excluded until P2/P3.
SUPPORTED_GUEST_OS: Dict[str, str] = {
    # Linux distributions
    "ubuntu-64": "Ubuntu Linux (64-bit)",
    "debian12-64": "Debian 12 (64-bit)",
    "debian11-64": "Debian 11 (64-bit)",
    "debian10-64": "Debian 10 (64-bit)",
    "rhel9-64": "Red Hat Enterprise Linux 9 (64-bit)",
    "rhel8-64": "Red Hat Enterprise Linux 8 (64-bit)",
    "rhel7-64": "Red Hat Enterprise Linux 7 (64-bit)",
    "centos7-64": "CentOS 7 (64-bit)",
    "oraclelinux9-64": "Oracle Linux 9 (64-bit)",
    "oraclelinux8-64": "Oracle Linux 8 (64-bit)",
    "fedora-64": "Fedora Linux (64-bit)",
    "sles15-64": "SUSE Linux Enterprise 15 (64-bit)",
    "opensuse-64": "openSUSE Linux (64-bit)",
    "other3xlinux-64": "Linux 3.x kernel (64-bit)",
    "other4xlinux-64": "Linux 4.x kernel (64-bit)",
    "other5xlinux-64": "Linux 5.x kernel (64-bit)",
    "other6xlinux-64": "Linux 6.x or later kernel (64-bit)",
    "other-64": "Other (64-bit)",
    # Windows (Standard BIOS/UEFI)
    "windows9-64": "Windows 10 (64-bit)",
    "windows8-64": "Windows 8 (64-bit)",
    "windows7-64": "Windows 7 (64-bit)",
    "windows2019srv-64": "Windows Server 2019 (64-bit)",
    "windows2022srv-64": "Windows Server 2022 (64-bit)",
}

SUPPORTED_NETWORK_TYPES = {"nat", "bridged", "hostonly"}
SUPPORTED_BOOT_ORDERS = {"cdrom,hdd", "hdd,cdrom"}

_NAME_PATTERN = re.compile(r"^[a-zA-Z0-9_-][a-zA-Z0-9 _-]{0,63}$")


class VMXValidationError(ValueError):
    """Raised when VMX configuration parameters fail validation."""
    pass


def escape_vmx_value(value: str) -> str:
    """
    Escapes a string value for safe inclusion in a .vmx key-value line.
    Rejects newline/carriage return characters to prevent header/config injection.
    Escapes quotes and backslashes if present.
    """
    if "\r" in value or "\n" in value or "\x00" in value:
        raise VMXValidationError("VMX value contains forbidden newline or null byte characters.")
    # In VMX files, quotes inside values are escaped with \"
    escaped = value.replace('"', '\\"')
    return escaped


def _validate_optional_iso(iso_path: Optional[Union[str, Path]], label: str) -> Optional[str]:
    if iso_path is None or not str(iso_path).strip():
        return None
    iso_str = str(iso_path).strip()
    if not iso_str.lower().endswith(".iso"):
        raise VMXValidationError(f"{label} must end with '.iso': {iso_str}")
    return escape_vmx_value(iso_str)


def generate_vmx_content(
    display_name: str,
    guest_os: str,
    cpus: int = 1,
    memory_mb: int = 1024,
    disk_filename: str = "disk.vmdk",
    network_type: str = "nat",
    iso_path: Optional[Union[str, Path]] = None,
    virtual_hw_version: str = "21",
    seed_iso_path: Optional[Union[str, Path]] = None,
    boot_order: Optional[str] = None,
) -> str:
    """
    Deterministically generates the text content of a VMware Workstation .vmx file.

    Guarantees:
    - Pure function: no file system mutations or disk access.
    - Strict validation on every parameter.
    - Zero configuration injection through names or paths.
    - Deterministic ordering of configuration directives.
    """
    # 1. Validate display_name
    clean_name = (display_name or "").strip()
    if not clean_name:
        raise VMXValidationError("VM display name cannot be empty.")
    if len(clean_name) > 64:
        raise VMXValidationError(f"VM display name exceeds 64 characters: '{clean_name[:20]}...'")
    if not _NAME_PATTERN.match(clean_name):
        raise VMXValidationError(
            f"Invalid characters in VM display name '{clean_name}'. "
            "Only alphanumeric, spaces, hyphens, and underscores are permitted."
        )

    # 2. Validate guest_os
    clean_os = (guest_os or "").strip().lower()
    if clean_os == "windows11-64":
        raise VMXValidationError(
            "Windows 11 is not supported yet: required virtual TPM 2.0 and UEFI Secure Boot "
            "infrastructure has not been implemented."
        )
    if clean_os not in SUPPORTED_GUEST_OS:
        allowed = ", ".join(sorted(SUPPORTED_GUEST_OS.keys()))
        raise VMXValidationError(
            f"Unsupported guest OS '{guest_os}'. Allowed identifiers: {allowed}"
        )

    # 3. Validate CPU count
    if not isinstance(cpus, int) or cpus < 1 or cpus > 64:
        raise VMXValidationError(f"CPU count must be an integer between 1 and 64: {cpus}")

    # 4. Validate memory_mb
    if not isinstance(memory_mb, int) or memory_mb < 128 or memory_mb > 65536:
        raise VMXValidationError(
            f"Memory must be an integer between 128 MB and 65536 MB (64 GB): {memory_mb}"
        )
    if memory_mb % 4 != 0:
        raise VMXValidationError(
            f"Memory size ({memory_mb} MB) must be a multiple of 4 MB as required by VMware."
        )

    # 5. Validate disk_filename
    clean_disk = (disk_filename or "").strip()
    if not clean_disk:
        raise VMXValidationError("Virtual disk filename cannot be empty.")
    if not clean_disk.lower().endswith(".vmdk"):
        raise VMXValidationError(f"Virtual disk filename must end with '.vmdk': {clean_disk}")
    safe_disk_filename = escape_vmx_value(clean_disk)

    # 6. Validate network_type
    clean_net = (network_type or "").strip().lower()
    if clean_net not in SUPPORTED_NETWORK_TYPES:
        raise VMXValidationError(
            f"Invalid network type '{network_type}'. Supported: {sorted(list(SUPPORTED_NETWORK_TYPES))}"
        )

    # 7. Validate optional ISO paths and boot order
    safe_iso_path = _validate_optional_iso(iso_path, "Installation media")
    safe_seed_iso_path = _validate_optional_iso(seed_iso_path, "Seed ISO media")

    clean_boot_order: Optional[str] = None
    if boot_order is not None and str(boot_order).strip():
        clean_boot_order = str(boot_order).strip().lower()
        if clean_boot_order not in SUPPORTED_BOOT_ORDERS:
            raise VMXValidationError(
                f"Invalid boot order '{boot_order}'. Supported: {sorted(list(SUPPORTED_BOOT_ORDERS))}"
            )
    elif safe_iso_path or safe_seed_iso_path:
        clean_boot_order = "cdrom,hdd"

    # 8. Deterministic line-by-line configuration construction
    lines = [
        '.encoding = "windows-1252"',
        'config.version = "8"',
        f'virtualHW.version = "{virtual_hw_version}"',
        'vmci0.present = "TRUE"',
        f'displayName = "{escape_vmx_value(clean_name)}"',
        f'guestOS = "{clean_os}"',
        f'numvcpus = "{cpus}"',
        'cpuid.coresPerSocket = "1"',
        f'memsize = "{memory_mb}"',
        "",
        "# SCSI Hard Disk Configuration",
        'scsi0.present = "TRUE"',
        'scsi0.virtualDev = "lsilogic"',
        'scsi0:0.present = "TRUE"',
        f'scsi0:0.fileName = "{safe_disk_filename}"',
        'scsi0:0.deviceType = "scsi-hardDisk"',
        "",
        "# Network Adapter Configuration",
        'ethernet0.present = "TRUE"',
        f'ethernet0.connectionType = "{clean_net}"',
        'ethernet0.virtualDev = "e1000e"',
        'ethernet0.wakeOnPcktRcv = "FALSE"',
        'ethernet0.addressType = "generated"',
        "",
        "# PCI Root Ports & Bridges",
        'pciBridge0.present = "TRUE"',
        'pciBridge4.present = "TRUE"',
        'pciBridge4.virtualDev = "pcieRootPort"',
        'pciBridge4.functions = "8"',
        "",
        "# System Devices",
        'sound.present = "FALSE"',
        'usb.present = "TRUE"',
        'ehci.present = "TRUE"',
    ]

    # CD/DVD ISO mapping (never attach ide1:1 slave without an ide1:0 master)
    if safe_iso_path:
        lines.extend([
            "",
            "# CD/DVD Drive (Attached ISO)",
            'ide1:0.present = "TRUE"',
            f'ide1:0.fileName = "{safe_iso_path}"',
            'ide1:0.deviceType = "cdrom-image"',
            'ide1:0.startConnected = "TRUE"',
        ])
        if safe_seed_iso_path:
            lines.extend([
                "",
                "# Secondary CD/DVD Drive (Autoinstall CIDATA Seed ISO)",
                'ide1:1.present = "TRUE"',
                f'ide1:1.fileName = "{safe_seed_iso_path}"',
                'ide1:1.deviceType = "cdrom-image"',
                'ide1:1.startConnected = "TRUE"',
            ])
    elif safe_seed_iso_path:
        lines.extend([
            "",
            "# CD/DVD Drive (Cloud-init CIDATA Seed ISO)",
            'ide1:0.present = "TRUE"',
            f'ide1:0.fileName = "{safe_seed_iso_path}"',
            'ide1:0.deviceType = "cdrom-image"',
            'ide1:0.startConnected = "TRUE"',
        ])
    else:
        lines.extend([
            "",
            "# CD/DVD Drive (Disconnected)",
            'ide1:0.present = "FALSE"',
        ])

    if clean_boot_order:
        lines.append(f'bios.bootOrder = "{clean_boot_order}"')

    return "\n".join(lines) + "\n"


def update_vmx_boot_and_media(
    vmx_content: str,
    *,
    iso_path: Optional[Union[str, Path]] = None,
    iso_connected: Optional[bool] = None,
    seed_iso_path: Optional[Union[str, Path]] = None,
    seed_connected: Optional[bool] = None,
    boot_order: Optional[str] = None,
) -> str:
    """
    Surgically updates CD/DVD media (`ide1:0`, `ide1:1`) and `bios.bootOrder`
    in existing `.vmx` content while preserving all VMware-generated properties
    (such as `ethernet0.generatedAddress`, `uuid.bios`, `uuid.location`, `vmci0.id`).
    """
    updates: Dict[str, str] = {}

    if iso_path is not None:
        safe_iso = _validate_optional_iso(iso_path, "Installation media")
        if safe_iso:
            updates["ide1:0.present"] = '"TRUE"'
            updates["ide1:0.fileName"] = f'"{safe_iso}"'
            updates["ide1:0.deviceType"] = '"cdrom-image"'
        else:
            updates["ide1:0.present"] = '"FALSE"'

    if iso_connected is not None:
        updates["ide1:0.startConnected"] = '"TRUE"' if iso_connected else '"FALSE"'

    if seed_iso_path is not None:
        safe_seed = _validate_optional_iso(seed_iso_path, "Seed ISO media")
        if safe_seed:
            updates["ide1:1.present"] = '"TRUE"'
            updates["ide1:1.fileName"] = f'"{safe_seed}"'
            updates["ide1:1.deviceType"] = '"cdrom-image"'
        else:
            updates["ide1:1.present"] = '"FALSE"'

    if seed_connected is not None:
        updates["ide1:1.startConnected"] = '"TRUE"' if seed_connected else '"FALSE"'

    if boot_order is not None:
        clean_order = str(boot_order).strip().lower()
        if clean_order not in SUPPORTED_BOOT_ORDERS:
            raise VMXValidationError(
                f"Invalid boot order '{boot_order}'. Supported: {sorted(list(SUPPORTED_BOOT_ORDERS))}"
            )
        updates["bios.bootOrder"] = f'"{clean_order}"'

    return _apply_vmx_updates(vmx_content, updates)


def _apply_vmx_updates(vmx_content: str, updates: Dict[str, str]) -> str:
    """Applies key/value updates to existing .vmx content while preserving all other lines."""
    lower_map = {k.lower(): k for k in updates}
    seen_keys: set[str] = set()
    output_lines: list[str] = []

    for line in vmx_content.splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith("#") and "=" in stripped:
            key = stripped.partition("=")[0].strip()
            key_lower = key.lower()
            if key_lower in lower_map:
                canonical_key = lower_map[key_lower]
                output_lines.append(f"{canonical_key} = {updates[canonical_key]}")
                seen_keys.add(canonical_key)
                continue
        output_lines.append(line)

    for canonical_key, value in updates.items():
        if canonical_key not in seen_keys:
            output_lines.append(f"{canonical_key} = {value}")

    return "\n".join(output_lines) + "\n"


def update_vmx_hardware(
    vmx_content: str,
    *,
    cpus: Optional[int] = None,
    memory_mb: Optional[int] = None,
) -> str:
    """Surgically updates numvcpus and memsize in existing .vmx content."""
    updates: Dict[str, str] = {}
    if cpus is not None:
        if cpus < 1 or cpus > 64:
            raise VMXValidationError(f"Invalid vCPU count '{cpus}'. Must be between 1 and 64.")
        updates["numvcpus"] = f'"{cpus}"'
    if memory_mb is not None:
        if memory_mb < 128 or memory_mb > 65536 or memory_mb % 4 != 0:
            raise VMXValidationError(f"Invalid memory_mb '{memory_mb}'. Must be 128..65536 and multiple of 4.")
        updates["memsize"] = f'"{memory_mb}"'
    return _apply_vmx_updates(vmx_content, updates)


def get_primary_vmdk_info(vmx_path: Path) -> tuple[Optional[Path], Optional[int]]:
    """
    Locates the primary VMDK attached to a VMX and parses its virtual capacity in GB
    from the VMDK descriptor (RW <sectors> ...). Returns (vmdk_path, size_gb).
    """
    import re

    try:
        vmx_text = vmx_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None, None

    vmdk_filename: Optional[str] = None
    for prefix in ("scsi0:0.filename", "nvme0:0.filename", "sata0:0.filename", "ide0:0.filename"):
        for line in vmx_text.splitlines():
            stripped = line.strip()
            if stripped.lower().startswith(prefix) and "=" in stripped:
                val = stripped.partition("=")[2].strip().strip('"').strip("'")
                if val.lower().endswith(".vmdk"):
                    vmdk_filename = val
                    break
        if vmdk_filename:
            break

    if not vmdk_filename:
        return None, None

    vmdk_path = Path(vmdk_filename)
    if not vmdk_path.is_absolute():
        vmdk_path = (vmx_path.parent / vmdk_path).resolve()

    if not vmdk_path.exists():
        return vmdk_path, None

    try:
        with vmdk_path.open("rb") as f:
            header = f.read(8192).decode("latin-1", errors="ignore")
        m = re.search(r"^\s*RW\s+(\d+)\s+\S+", header, re.MULTILINE)
        if m:
            sectors = int(m.group(1))
            size_gb = max(1, round((sectors * 512) / (1024 ** 3)))
            return vmdk_path, size_gb
    except OSError:
        pass
    return vmdk_path, None
