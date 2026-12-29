from abc import ABC, abstractmethod
from pathlib import Path
from typing import Dict, Any, List, Optional
from app.models.domain import VMStatus, PowerMode


class BaseHypervisorDriver(ABC):
    """Abstract interface defining required hypervisor control operations."""

    @abstractmethod
    async def list_running_vms(self) -> List[str]:
        """Returns a list of canonical paths of all currently running VMs."""
        pass

    @abstractmethod
    async def get_vm_status(self, vmx_path: str) -> VMStatus:
        """Determines the reliable runtime status of a given VM."""
        pass

    async def get_vm_statuses(self, vmx_paths: List[str]) -> Dict[str, VMStatus]:
        """
        Batch-resolve runtime statuses for multiple VMs.
        Subclasses should override this to avoid N subprocess calls.
        """
        results: Dict[str, VMStatus] = {}
        for vmx_path in vmx_paths:
            results[vmx_path] = await self.get_vm_status(vmx_path)
        return results

    @abstractmethod
    async def start(self, vmx_path: str, gui: bool = False) -> None:
        """Powers on a virtual machine."""
        pass

    @abstractmethod
    async def stop(self, vmx_path: str, mode: PowerMode = PowerMode.SOFT) -> None:
        """Powers off a virtual machine (graceful ACPI or hard cut)."""
        pass

    @abstractmethod
    async def graceful_restart(self, vmx_path: str) -> None:
        """Gracefully reboots a virtual machine using supported guest shutdown/start."""
        pass

    @abstractmethod
    async def hard_reset(self, vmx_path: str) -> None:
        """Immediately hard resets a virtual machine (power cut and reset)."""
        pass

    @abstractmethod
    async def reset(self, vmx_path: str, mode: PowerMode = PowerMode.SOFT) -> None:
        """Legacy reset interface."""
        pass

    @abstractmethod
    async def suspend(self, vmx_path: str, mode: PowerMode = PowerMode.SOFT) -> None:
        """Suspends the virtual machine state."""
        pass

    @abstractmethod
    async def get_guest_ip(self, vmx_path: str, timeout: int = 10) -> Optional[str]:
        """Queries dynamic guest IP address reported by guest tools."""
        pass

    @abstractmethod
    async def create_disk(
        self,
        disk_path: Path,
        size_gb: int,
        adapter_type: str = "lsilogic",
        disk_type: int = 0,
        timeout: Optional[int] = None,
    ) -> None:
        """
        Creates a virtual hard disk file (.vmdk).

        Args:
            disk_path: Path to the .vmdk file to be created.
            size_gb: Virtual disk capacity in gigabytes (must be > 0).
            adapter_type: Disk bus adapter (e.g. 'lsilogic', 'ide', 'buslogic'). Default: 'lsilogic'.
            disk_type: Disk layout type (0=single growable, 1=split growable, 2=preallocated). Default: 0.
            timeout: Subprocess execution timeout in seconds.
        """
        pass

    @abstractmethod
    async def expand_disk(
        self,
        disk_path: Path,
        new_size_gb: int,
        timeout: Optional[int] = None,
    ) -> None:
        """Expands an existing virtual hard disk (.vmdk) to new_size_gb."""
        pass

    @abstractmethod
    async def clone_disk_independent(
        self,
        source_vmdk: Path,
        dest_vmdk: Path,
        timeout: Optional[int] = None,
    ) -> Dict[str, Any]:
        """
        Creates an independent writable monolithicSparse (-t 0) VMDK
        from a source base VMDK without modifying the source image.
        """
        pass

    async def disconnect_device(
        self,
        vmx_path: str,
        device_name: str = "ide1:0",
        timeout: Optional[int] = None,
    ) -> None:
        """
        Disconnects a named virtual device (e.g. 'ide1:0' CD-ROM) on a running VM
        without shutting down or interrupting the guest OS.
        """
        return None

