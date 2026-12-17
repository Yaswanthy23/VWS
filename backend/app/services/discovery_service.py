import os
from pathlib import Path
from typing import List
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.logging import logger
from app.core.security import is_path_within_allowed
from app.drivers.base import BaseHypervisorDriver
from app.drivers.vmx_parser import parse_vmx_file
from app.models.domain import DiscoveredVM, DiscoveryResponse, VMOwnershipStatus, VMStatus
from app.repositories.vm_repo import VMRepository


class DiscoveryService:
    def __init__(self, driver: BaseHypervisorDriver):
        self.driver = driver

    async def scan_directories(self, db: Session, max_depth: int = 5) -> DiscoveryResponse:
        """
        Scans all configured ALLOWED_VM_DIRECTORIES for .vmx files.
        This is a strictly read-only discovery process:
        - Parses VMX metadata.
        - Resolves reliable hypervisor runtime status.
        - Identifies whether the VM is already registered in the database.
        - NEVER creates database records or modifies the hypervisor state.
        """
        search_dirs = settings.VM_SEARCH_PATHS if settings.VM_SEARCH_PATHS else settings.ALLOWED_VM_DIRECTORIES
        allowed_dirs = settings.ALLOWED_VM_DIRECTORIES
        discovered_vms: List[DiscoveredVM] = []
        scanned_paths_str: List[str] = []

        # Get all currently registered VM paths for fast lookup
        registered_records = VMRepository.list_all(db)
        registered_map = {r.vmx_path: r for r in registered_records}

        for root_dir in search_dirs:
            resolved_root = root_dir.resolve()
            scanned_paths_str.append(str(resolved_root))

            if not resolved_root.exists() or not resolved_root.is_dir():
                logger.warning("Configured VM directory does not exist or is not a directory: %s", resolved_root)
                continue

            for current_dir, dirs, files in os.walk(str(resolved_root)):
                # Skip hidden/system folders
                dirs[:] = [d for d in dirs if not d.startswith(".") and not d.startswith("$")]

                # Enforce depth limit relative to root_dir
                try:
                    rel_depth = len(Path(current_dir).relative_to(resolved_root).parts)
                    if rel_depth > max_depth:
                        dirs.clear()
                        continue
                except ValueError:
                    continue

                for file in files:
                    if file.lower().endswith(".vmx"):
                        full_path = (Path(current_dir) / file).resolve()

                        # Ensure it strictly satisfies allowed boundary
                        if not is_path_within_allowed(full_path, allowed_dirs):
                            continue

                        canonical_str = str(full_path)
                        try:
                            specs = parse_vmx_file(full_path)
                            status = await self.driver.get_vm_status(canonical_str)
                        except Exception as e:
                            logger.warning("Failed to parse or inspect VMX %s: %s", full_path, e)
                            specs = None
                            status = VMStatus.UNKNOWN

                        reg_record = registered_map.get(canonical_str)
                        is_registered = reg_record is not None
                        registered_id = reg_record.id if reg_record else None
                        ownership_status = (
                            VMOwnershipStatus(reg_record.ownership_status)
                            if reg_record and getattr(reg_record, "ownership_status", None)
                            else VMOwnershipStatus.UNCLASSIFIED
                        )

                        discovered_vms.append(
                            DiscoveredVM(
                                vmx_path=canonical_str,
                                display_name=specs.display_name if specs else full_path.stem,
                                guest_os=specs.guest_os if specs else "unknown",
                                cpus=specs.cpus if specs else 1,
                                memory_mb=specs.memory_mb if specs else 1024,
                                status=status,
                                is_registered=is_registered,
                                registered_vm_id=registered_id,
                                ownership_status=ownership_status,
                            )
                        )

        return DiscoveryResponse(
            scanned_directories=scanned_paths_str,
            total_found=len(discovered_vms),
            vms=discovered_vms,
        )
