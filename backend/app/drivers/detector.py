import os
import shutil
import sys
from pathlib import Path
from app.core.exceptions import HypervisorNotFoundError
from app.core.logging import logger


def locate_vmrun(custom_path: str = "") -> Path:
    """
    Locates the VMware vmrun executable in a cross-platform manner:
    1. Checks custom_path or environment variable override.
    2. Checks the system PATH.
    3. Checks standard installation directories for Windows and Linux.
    """
    # 1. Custom override
    if custom_path:
        p = Path(custom_path).resolve()
        if p.is_file() and os.access(p, os.X_OK):
            logger.info("Using configured vmrun executable: %s", p)
            return p
        raise HypervisorNotFoundError(f"Configured vmrun path is invalid or not executable: {custom_path}")

    # 2. Check system PATH
    which_path = shutil.which("vmrun")
    if which_path:
        p = Path(which_path).resolve()
        logger.info("Discovered vmrun in system PATH: %s", p)
        return p

    # 3. Known platform locations
    candidate_locations = []
    if sys.platform.startswith("win"):
        prog_files_x86 = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
        prog_files = os.environ.get("ProgramFiles", r"C:\Program Files")
        candidate_locations.extend([
            Path(prog_files_x86) / "VMware" / "VMware Workstation" / "vmrun.exe",
            Path(prog_files) / "VMware" / "VMware Workstation" / "vmrun.exe",
        ])
    else:  # Linux / POSIX
        candidate_locations.extend([
            Path("/usr/bin/vmrun"),
            Path("/usr/local/bin/vmrun"),
            Path("/opt/vmware/bin/vmrun"),
        ])

    for candidate in candidate_locations:
        if candidate.is_file() and os.access(candidate, os.X_OK):
            logger.info("Found vmrun at standard installation location: %s", candidate)
            return candidate.resolve()

    raise HypervisorNotFoundError(
        "VMware vmrun executable could not be found. Please install VMware Workstation or configure VMRUN_PATH."
    )


def locate_vdiskmanager(custom_path: str = "") -> Path:
    """
    Locates the VMware vmware-vdiskmanager executable in a cross-platform manner:
    1. Checks custom_path or environment variable override.
    2. Checks alongside the discovered vmrun executable.
    3. Checks the system PATH.
    4. Checks standard installation directories for Windows and Linux.
    """
    # 1. Custom override
    if custom_path:
        p = Path(custom_path).resolve()
        if p.is_file() and os.access(p, os.X_OK):
            logger.info("Using configured vmware-vdiskmanager executable: %s", p)
            return p
        raise HypervisorNotFoundError(
            f"Configured vmware-vdiskmanager path is invalid or not executable: {custom_path}"
        )

    # 2. Check alongside discovered vmrun executable (if vmrun is available)
    try:
        vmrun_path = locate_vmrun()
        sibling_name = "vmware-vdiskmanager.exe" if sys.platform.startswith("win") else "vmware-vdiskmanager"
        sibling_path = (vmrun_path.parent / sibling_name).resolve()
        if sibling_path.is_file() and os.access(sibling_path, os.X_OK):
            logger.info("Discovered vmware-vdiskmanager alongside vmrun: %s", sibling_path)
            return sibling_path
    except HypervisorNotFoundError:
        pass

    # 3. Check system PATH
    bin_name = "vmware-vdiskmanager"
    which_path = shutil.which(bin_name)
    if which_path:
        p = Path(which_path).resolve()
        logger.info("Discovered vmware-vdiskmanager in system PATH: %s", p)
        return p

    # 4. Known platform locations
    candidate_locations = []
    if sys.platform.startswith("win"):
        prog_files_x86 = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
        prog_files = os.environ.get("ProgramFiles", r"C:\Program Files")
        candidate_locations.extend([
            Path(prog_files_x86) / "VMware" / "VMware Workstation" / "vmware-vdiskmanager.exe",
            Path(prog_files) / "VMware" / "VMware Workstation" / "vmware-vdiskmanager.exe",
        ])
    else:  # Linux / POSIX
        candidate_locations.extend([
            Path("/usr/bin/vmware-vdiskmanager"),
            Path("/usr/local/bin/vmware-vdiskmanager"),
            Path("/opt/vmware/bin/vmware-vdiskmanager"),
        ])

    for candidate in candidate_locations:
        if candidate.is_file() and os.access(candidate, os.X_OK):
            logger.info("Found vmware-vdiskmanager at standard installation location: %s", candidate)
            return candidate.resolve()

    raise HypervisorNotFoundError(
        "VMware vmware-vdiskmanager executable could not be found. Please install VMware Workstation or configure VDISKMANAGER_PATH."
    )
