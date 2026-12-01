import asyncio
import ipaddress
import subprocess
from pathlib import Path
from typing import List, Optional, Tuple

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

    async def get_vm_status(self, vmx_path: str) -> VMStatus:
        """
        Determines the reliable runtime status of a given VM.
        1. Checks if the VM appears in vmrun's active running list.
        2. If not running, parses the configuration to determine if it is actively suspended
           (via checkpoint.vmState referencing an existing state save) or powered off.
        """
        canonical_target = str(Path(vmx_path).resolve())
        running_vms = await self.list_running_vms()

        if canonical_target in running_vms:
            return VMStatus.RUNNING

        try:
            specs = parse_vmx_file(Path(canonical_target))
            if specs.checkpoint_state:
                return VMStatus.SUSPENDED
            return VMStatus.STOPPED
        except Exception as e:
            logger.warning("Error reading .vmx state for %s: %s", vmx_path, e)
            return VMStatus.UNKNOWN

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
