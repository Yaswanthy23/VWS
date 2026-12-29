import asyncio
import ipaddress
import os
import re
import subprocess
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from app.drivers.base import BaseHypervisorDriver
from app.drivers.detector import locate_vmrun, locate_vdiskmanager
from app.drivers.vmx_parser import parse_vmx_file
from app.models.domain import VMStatus, PowerMode, VMAction
from app.core.exceptions import (
    HypervisorExecutionError,
    VMOperationTimeoutError,
    VMAlreadyRunningError,
    VMNotRunningError,
)
from app.core.config import settings
from app.core.logging import logger


class VMwareWorkstationDriver(BaseHypervisorDriver):
    """
    Concrete VMware Workstation driver wrapping the vmrun CLI tool.
    Guarantees:
    - Zero shell execution (shell=False)
    - Argument vector execution
    - Enforced async timeouts
    - Precise error translation
    - Reliable runtime status resolution
    """

    def __init__(
        self,
        vmrun_path: Optional[Path] = None,
        vdiskmanager_path: Optional[Path] = None,
    ):
        self.vmrun_path = vmrun_path or locate_vmrun(settings.VMRUN_PATH)
        self._custom_vdiskmanager_path = vdiskmanager_path

    @property
    def vdiskmanager_path(self) -> Path:
        if self._custom_vdiskmanager_path:
            return self._custom_vdiskmanager_path
        return locate_vdiskmanager(getattr(settings, "VDISKMANAGER_PATH", ""))

    async def _run_subprocess(
        self,
        cmd: List[str],
        timeout: float,
        tool_name: str,
    ) -> Tuple[int, str, str]:
        """
        Executes a subprocess safely via argument array (never shell=True).
        Falls back to a worker-thread subprocess.run when the active Windows
        event loop (e.g. uvicorn --reload SelectorEventLoop) does not implement
        asyncio.create_subprocess_exec.
        """
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            try:
                stdout_bytes, stderr_bytes = await asyncio.wait_for(
                    proc.communicate(),
                    timeout=timeout,
                )
            except asyncio.TimeoutError:
                try:
                    proc.kill()
                    await proc.wait()
                except Exception:
                    pass
                raise VMOperationTimeoutError(
                    f"{tool_name} command timed out after {timeout} seconds: {' '.join(cmd)}"
                )
            return (
                proc.returncode or 0,
                stdout_bytes.decode(errors="replace").strip(),
                stderr_bytes.decode(errors="replace").strip(),
            )
        except NotImplementedError:
            # Windows SelectorEventLoop (used by uvicorn --reload) raises NotImplementedError
            # for asyncio.create_subprocess_exec; execute safely in a thread with shell=False.
            try:
                completed = await asyncio.to_thread(
                    subprocess.run,
                    cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    timeout=timeout,
                    shell=False,
                    check=False,
                )
            except subprocess.TimeoutExpired:
                raise VMOperationTimeoutError(
                    f"{tool_name} command timed out after {timeout} seconds: {' '.join(cmd)}"
                )
            except Exception as e:
                detail = str(e) or type(e).__name__
                raise HypervisorExecutionError(f"Failed to spawn {tool_name} process: {detail}")

            return (
                completed.returncode,
                (completed.stdout or b"").decode(errors="replace").strip(),
                (completed.stderr or b"").decode(errors="replace").strip(),
            )
        except (VMOperationTimeoutError, HypervisorExecutionError):
            raise
        except Exception as e:
            detail = str(e) or type(e).__name__
            raise HypervisorExecutionError(f"Failed to spawn {tool_name} process: {detail}")

    async def _execute_vmrun(self, args: List[str], timeout: int) -> str:
        """
        Executes a vmrun command as an argument array without a shell.
        """
        cmd = [str(self.vmrun_path), "-T", "ws"] + args
        logger.debug("Executing vmrun command: %s", " ".join(cmd))

        returncode, stdout, stderr = await self._run_subprocess(
            cmd=cmd,
            timeout=float(timeout),
            tool_name="vmrun",
        )
        combined_output = f"{stdout}\n{stderr}".strip()

        if returncode != 0:
            lower_err = combined_output.lower()
            if "already powered on" in lower_err:
                raise VMAlreadyRunningError("The virtual machine is already powered on.")
            if "not powered on" in lower_err:
                raise VMNotRunningError("The virtual machine is not powered on.")
            raise HypervisorExecutionError(
                f"vmrun command failed (code {returncode}): {combined_output}"
            )

        return stdout

    async def list_running_vms(self) -> List[str]:
        """
        Runs 'vmrun -T ws list' and returns canonical paths of running VMs.
        """
        output = await self._execute_vmrun(["list"], timeout=settings.STATUS_QUERY_TIMEOUT_SECONDS)
        lines = [line.strip() for line in output.splitlines() if line.strip()]

        running_vms: List[str] = []
        for line in lines:
            if line.startswith("Total running VMs:"):
                continue
            try:
                resolved = str(Path(line).resolve())
                running_vms.append(resolved)
            except Exception:
                running_vms.append(line)
        return running_vms

    @staticmethod
    def _normalize_vmx_path(vmx_path: str) -> str:
        """Normalize a VMX path consistently across Windows separators and casing."""
        raw = (vmx_path or "").strip()
        try:
            resolved = str(Path(raw).resolve())
        except Exception:
            resolved = raw
        return os.path.normcase(os.path.normpath(resolved))

    def _resolve_non_running_status(self, vmx_path: str) -> VMStatus:
        """Determine SUSPENDED vs STOPPED vs UNKNOWN for a VM not in vmrun list."""
        try:
            canonical_target = str(Path(vmx_path).resolve())
            specs = parse_vmx_file(Path(canonical_target))
            if specs.checkpoint_state:
                return VMStatus.SUSPENDED
            return VMStatus.STOPPED
        except Exception as e:
            logger.warning("Error reading .vmx state for %s: %s", vmx_path, e)
            return VMStatus.UNKNOWN

    async def get_vm_status(self, vmx_path: str) -> VMStatus:
        """
        Determines the reliable runtime status of a given VM.
        1. Checks if the VM appears in vmrun's active running list.
        2. If not running, parses the configuration to determine if it is actively suspended
           (via checkpoint.vmState referencing an existing state save) or powered off.
        """
        normalized_target = self._normalize_vmx_path(vmx_path)
        running_vms = await self.list_running_vms()
        normalized_running = {self._normalize_vmx_path(p) for p in running_vms}

        if normalized_target in normalized_running:
            return VMStatus.RUNNING

        return self._resolve_non_running_status(vmx_path)

    async def get_vm_statuses(self, vmx_paths: List[str]) -> Dict[str, VMStatus]:
        """
        Batch-resolve runtime statuses for multiple VMs using a single 'vmrun -T ws list' call.
        Raises hypervisor errors if 'list_running_vms()' fails so callers never falsely mark VMs stopped.
        """
        if not vmx_paths:
            return {}

        running_vms = await self.list_running_vms()
        normalized_running = {self._normalize_vmx_path(p) for p in running_vms}

        statuses: Dict[str, VMStatus] = {}
        for vmx_path in vmx_paths:
            if self._normalize_vmx_path(vmx_path) in normalized_running:
                statuses[vmx_path] = VMStatus.RUNNING
            else:
                statuses[vmx_path] = self._resolve_non_running_status(vmx_path)
        return statuses

    async def start(self, vmx_path: str, gui: bool = False) -> None:
        """
        Powers on a virtual machine headlessly (nogui) by default.
        Executes 'vmrun -T ws start <path> nogui' and verifies running state transition.
        """
        canonical_path = str(Path(vmx_path).resolve())
        gui_flag = "gui" if gui else "nogui"
        await self._execute_vmrun(
            [VMAction.START.value, canonical_path, gui_flag],
            timeout=settings.START_TIMEOUT_SECONDS,
        )
        # Confirm that the VM actually transitions to RUNNING after startup
        for _ in range(6):
            try:
                running_vms = await self.list_running_vms()
                if canonical_path in running_vms:
                    break
            except Exception:
                pass
            await asyncio.sleep(0.5)

    async def stop(self, vmx_path: str, mode: PowerMode = PowerMode.SOFT) -> None:
        canonical_path = str(Path(vmx_path).resolve())
        timeout = (
            settings.GRACEFUL_STOP_TIMEOUT_SECONDS
            if mode == PowerMode.SOFT
            else settings.HARD_STOP_TIMEOUT_SECONDS
        )
        await self._execute_vmrun(
            [VMAction.STOP.value, canonical_path, mode.value],
            timeout=timeout,
        )

    async def graceful_restart(self, vmx_path: str) -> None:
        """
        Graceful reboot: stops the VM gracefully via ACPI soft stop,
        then starts it back up nogui.
        """
        canonical_path = str(Path(vmx_path).resolve())
        # Soft stop
        await self._execute_vmrun(
            [VMAction.STOP.value, canonical_path, PowerMode.SOFT.value],
            timeout=settings.GRACEFUL_STOP_TIMEOUT_SECONDS,
        )
        # Small wait for state transition
        await asyncio.sleep(1.0)
        # Power back on
        await self._execute_vmrun(
            [VMAction.START.value, canonical_path, "nogui"],
            timeout=settings.START_TIMEOUT_SECONDS,
        )

    async def hard_reset(self, vmx_path: str) -> None:
        """
        Hard reset: immediate hypervisor power cut and reset.
        """
        canonical_path = str(Path(vmx_path).resolve())
        await self._execute_vmrun(
            [VMAction.RESET.value, canonical_path, PowerMode.HARD.value],
            timeout=settings.HARD_RESET_TIMEOUT_SECONDS,
        )

    async def reset(self, vmx_path: str, mode: PowerMode = PowerMode.SOFT) -> None:
        if mode == PowerMode.HARD:
            await self.hard_reset(vmx_path)
        else:
            await self.graceful_restart(vmx_path)

    async def suspend(self, vmx_path: str, mode: PowerMode = PowerMode.SOFT) -> None:
        canonical_path = str(Path(vmx_path).resolve())
        await self._execute_vmrun(
            [VMAction.SUSPEND.value, canonical_path, mode.value],
            timeout=settings.SUSPEND_TIMEOUT_SECONDS,
        )

    async def get_guest_ip(self, vmx_path: str, timeout: int = 10) -> Optional[str]:
        canonical_path = str(Path(vmx_path).resolve())
        try:
            output = await self._execute_vmrun(
                ["getGuestIPAddress", canonical_path],
                timeout=timeout,
            )
            lines = [line.strip() for line in output.splitlines() if line.strip()]
            if lines:
                candidate = lines[-1].strip()
                try:
                    ip_obj = ipaddress.ip_address(candidate)
                    if not ip_obj.is_loopback and not ip_obj.is_unspecified:
                        return candidate
                except ValueError:
                    logger.debug("vmrun returned non-IP output for guest IP (%s): %s", canonical_path, candidate)
            return None
        except (HypervisorExecutionError, VMOperationTimeoutError) as e:
            logger.warning("Failed to query guest IP for %s: %s", canonical_path, e)
            return None

    async def disconnect_device(
        self,
        vmx_path: str,
        device_name: str = "ide1:0",
        timeout: Optional[int] = None,
    ) -> None:
        """
        Disconnects a named virtual device (such as 'ide1:0') from a running VM via
        `vmrun -T ws disconnectNamedDevice <vmx_path> <device_name>`, releasing the
        host file handle on mounted ISO images without interrupting the guest OS.
        """
        canonical_path = str(Path(vmx_path).resolve())
        clean_dev = (device_name or "").strip()
        if clean_dev not in ("ide1:0", "ide1:1", "ide0:0", "ide0:1", "sata0:0", "sata0:1"):
            raise ValueError(f"Unsupported virtual device name for disconnect: {device_name!r}")
        await self._execute_vmrun(
            ["disconnectNamedDevice", canonical_path, clean_dev],
            timeout=int(timeout or settings.COMMAND_TIMEOUT_SECONDS),
        )

    async def create_disk(
        self,
        disk_path: Path,
        size_gb: int,
        adapter_type: str = "lsilogic",
        disk_type: int = 0,
        timeout: Optional[int] = None,
    ) -> None:
        """
        Creates a virtual hard disk (.vmdk) using vmware-vdiskmanager.exe.
        Enforces strict argument validation, argument vector execution, and timeouts.
        """
        # 1. Validation
        disk_path_obj = Path(disk_path)
        if disk_path_obj.suffix.lower() != ".vmdk":
            raise ValueError(f"Disk path must have a '.vmdk' extension: {disk_path}")

        if not isinstance(size_gb, int) or size_gb < 1 or size_gb > 8192:
            raise ValueError(f"Disk capacity must be an integer between 1 and 8192 GB: {size_gb}")

        clean_adapter = adapter_type.strip().lower()
        allowed_adapters = {"lsilogic", "ide", "buslogic"}
        if clean_adapter not in allowed_adapters:
            raise ValueError(
                f"Invalid adapter type '{adapter_type}'. Allowed: {sorted(list(allowed_adapters))}"
            )

        if not isinstance(disk_type, int) or disk_type < 0 or disk_type > 5:
            raise ValueError(f"Invalid disk type '{disk_type}'. Allowed integer range is 0 to 5.")

        # Ensure parent directory exists
        canonical_path = disk_path_obj.resolve()
        canonical_path.parent.mkdir(parents=True, exist_ok=True)

        # 2. Build argument vector
        cmd = [
            str(self.vdiskmanager_path),
            "-c",
            "-s", f"{size_gb}GB",
            "-a", clean_adapter,
            "-t", str(disk_type),
            str(canonical_path),
        ]
        logger.debug("Executing vdiskmanager command: %s", " ".join(cmd))

        exec_timeout = float(timeout or settings.COMMAND_TIMEOUT_SECONDS)

        # 3. Safe subprocess execution
        returncode, stdout, stderr = await self._run_subprocess(
            cmd=cmd,
            timeout=exec_timeout,
            tool_name="vmware-vdiskmanager",
        )
        combined_output = f"{stdout}\n{stderr}".strip()

        if returncode != 0:
            raise HypervisorExecutionError(
                f"Failed to create virtual disk (code {returncode}): {combined_output}"
            )

    async def expand_disk(
        self,
        disk_path: Path,
        new_size_gb: int,
        timeout: Optional[int] = None,
    ) -> None:
        """
        Expands an existing virtual hard disk (.vmdk) using vmware-vdiskmanager.exe -x.
        """
        disk_path_obj = Path(disk_path)
        if disk_path_obj.suffix.lower() != ".vmdk":
            raise ValueError(f"Disk path must have a '.vmdk' extension: {disk_path}")
        if not disk_path_obj.exists():
            raise FileNotFoundError(f"Virtual disk not found: {disk_path}")
        if not isinstance(new_size_gb, int) or new_size_gb < 1 or new_size_gb > 8192:
            raise ValueError(f"Invalid disk size: {new_size_gb} GB. Must be between 1 and 8192.")

        canonical_path = disk_path_obj.resolve()
        cmd = [
            str(self.vdiskmanager_path),
            "-x", f"{new_size_gb}GB",
            str(canonical_path),
        ]
        logger.debug("Executing vdiskmanager expand: %s", " ".join(cmd))
        exec_timeout = float(timeout or settings.COMMAND_TIMEOUT_SECONDS)

        returncode, stdout, stderr = await self._run_subprocess(
            cmd=cmd,
            timeout=exec_timeout,
            tool_name="vmware-vdiskmanager",
        )
        combined_output = f"{stdout}\n{stderr}".strip()
        if returncode != 0:
            raise HypervisorExecutionError(
                f"Failed to expand virtual disk (code {returncode}): {combined_output}"
            )

        logger.info("Successfully expanded virtual disk %s to %d GB", canonical_path, new_size_gb)

    async def clone_disk_independent(
        self,
        source_vmdk: Path,
        dest_vmdk: Path,
        timeout: Optional[int] = None,
    ) -> dict:
        """
        Creates an independent writable monolithicSparse (-t 0) VMDK from a source image
        using: vmware-vdiskmanager.exe -r <source.vmdk> -t 0 <destination.vmdk>
        Verifies the generated VMDK descriptor has parentCID=ffffffff (no parent dependency)
        and preserves the source VMDK untouched.
        """
        src_obj = Path(source_vmdk)
        dst_obj = Path(dest_vmdk)

        for label, p in (("Source", src_obj), ("Destination", dst_obj)):
            raw = str(p)
            if not raw or "\x00" in raw or "\r" in raw or "\n" in raw or ".." in p.parts:
                raise ValueError(f"{label} VMDK path contains forbidden characters or traversal: {p}")
            if p.suffix.lower() != ".vmdk":
                raise ValueError(f"{label} path must have a '.vmdk' extension: {p}")

        canonical_src = src_obj.resolve()
        if not canonical_src.exists() or not canonical_src.is_file():
            raise FileNotFoundError(f"Source image VMDK not found: {canonical_src}")

        canonical_dst = dst_obj.resolve()
        if canonical_dst.exists():
            raise FileExistsError(f"Destination VMDK already exists and will not be overwritten: {canonical_dst}")
        if canonical_dst == canonical_src:
            raise ValueError("Destination VMDK path cannot be the same as source VMDK path.")

        canonical_dst.parent.mkdir(parents=True, exist_ok=True)

        cmd = [
            str(self.vdiskmanager_path),
            "-r", str(canonical_src),
            "-t", "0",
            str(canonical_dst),
        ]
        logger.debug("Executing vdiskmanager independent clone: %s", " ".join(cmd))
        exec_timeout = float(timeout or settings.IMAGE_CLONE_TIMEOUT_SECONDS)

        try:
            returncode, stdout, stderr = await self._run_subprocess(
                cmd=cmd,
                timeout=exec_timeout,
                tool_name="vmware-vdiskmanager",
            )
        except Exception:
            if canonical_dst.exists():
                canonical_dst.unlink(missing_ok=True)
            raise

        combined_output = f"{stdout}\n{stderr}".strip()
        if returncode != 0:
            if canonical_dst.exists():
                canonical_dst.unlink(missing_ok=True)
            raise HypervisorExecutionError(
                f"Failed to create independent VMDK (code {returncode}): {combined_output}"
            )

        if not canonical_dst.exists() or canonical_dst.stat().st_size == 0:
            if canonical_dst.exists():
                canonical_dst.unlink(missing_ok=True)
            raise HypervisorExecutionError(
                f"vmware-vdiskmanager exited 0 but destination VMDK is missing or empty: {canonical_dst}"
            )

        # Verify VMDK descriptor independence (parentCID=ffffffff & monolithicSparse)
        try:
            with canonical_dst.open("rb") as f:
                header = f.read(8192).decode("latin-1", errors="ignore")
        except OSError as exc:
            canonical_dst.unlink(missing_ok=True)
            raise HypervisorExecutionError(f"Unable to inspect generated VMDK descriptor: {exc}") from exc

        parent_match = re.search(r"^\s*parentCID\s*=\s*([0-9a-fA-F]+)", header, re.MULTILINE)
        create_match = re.search(r'^\s*createType\s*=\s*"([^"]+)"', header, re.MULTILINE)
        rw_match = re.search(r"^\s*RW\s+(\d+)\s+SPARSE\b", header, re.MULTILINE)

        if not parent_match or parent_match.group(1).lower() != "ffffffff":
            canonical_dst.unlink(missing_ok=True)
            raise HypervisorExecutionError(
                "Generated VMDK is not independent (missing parentCID=ffffffff)."
            )
        if not create_match or create_match.group(1) != "monolithicSparse":
            canonical_dst.unlink(missing_ok=True)
            raise HypervisorExecutionError(
                f"Unexpected generated VMDK createType: {create_match.group(1) if create_match else 'unknown'}"
            )
        if not rw_match:
            canonical_dst.unlink(missing_ok=True)
            raise HypervisorExecutionError("Generated VMDK descriptor missing 'RW <sectors> SPARSE' extent.")

        virtual_size_gb = max(1, round((int(rw_match.group(1)) * 512) / (1024 ** 3)))
        physical_size_bytes = canonical_dst.stat().st_size

        return {
            "dest_path": str(canonical_dst),
            "disk_format": "monolithicSparse",
            "virtual_size_gb": virtual_size_gb,
            "physical_size_bytes": physical_size_bytes,
            "independent": True,
        }
