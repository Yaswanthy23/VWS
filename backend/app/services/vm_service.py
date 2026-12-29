import shutil
import time
from pathlib import Path
from typing import Dict, List, Optional
from unittest.mock import AsyncMock
from sqlalchemy.orm import Session
from sqlalchemy.exc import IntegrityError

from app.core.config import settings
from app.core.lock_manager import vm_lock_manager
from app.core.exceptions import (
    VMNotFoundError,
    VMAlreadyRegisteredError,
    VMOperationTimeoutError,
    VMAlreadyRunningError,
    VMNotRunningError,
    ConfirmationRequiredError,
    ValidationError,
    SecurityValidationError,
    OwnershipProtectionError,
)
from app.core.logging import logger
from app.core.security import validate_vm_path
from app.drivers.base import BaseHypervisorDriver
from app.drivers.vmx_generator import (
    get_primary_vmdk_info,
    update_vmx_hardware,
    VMXValidationError,
)
from app.drivers.vmx_parser import parse_vmx_file
from app.models.domain import (
    RegisterVMRequest,
    VMOwnershipStatus,
    UpdateVMHardwareRequest,
    PowerActionRequest,
    StartVMRequest,
    StopVMRequest,
    GracefulRestartRequest,
    HardResetRequest,
    SuspendVMRequest,
    VMResponse,
    VMStatus,
    VMInventoryStatus,
    VMAction,
    PowerMode,
    AuditStatus,
)
from app.models.orm import VMRecord
from app.repositories.vm_repo import VMRepository
from app.repositories.audit_repo import AuditRepository


class VMService:
    def __init__(self, driver: BaseHypervisorDriver):
        self.driver = driver

    async def register_vm(
        self,
        db: Session,
        req: RegisterVMRequest,
        client_ip: Optional[str] = None,
    ) -> VMResponse:
        """
        Explicitly registers a VM from its .vmx path into the management database.
        - Audits request before and after execution.
        - Validates that the path is strictly within ALLOWED_VM_DIRECTORIES.
        - Parses VMX configuration for specs.
        - Queries the driver for initial runtime status.
        """
        # Step 1: Record audit entry IN_PROGRESS before execution
        audit_entry = AuditRepository.create_entry(
            db=db,
            action="REGISTER",
            vmx_path=req.vmx_path,
            client_ip=client_ip,
        )

        start_time = time.perf_counter()
        try:
            # Step 2: Security & Path validation
            canonical_path = validate_vm_path(
                req.vmx_path,
                settings.ALLOWED_VM_DIRECTORIES,
            )
            canonical_str = str(canonical_path)

            # Step 3: Prevent duplicate registration
            existing = VMRepository.get_by_path(db, canonical_str)
            if existing:
                raise VMAlreadyRegisteredError(
                    f"VM with path '{canonical_str}' is already registered (ID: {existing.id})."
                )

            # Step 4: Parse VMX specs
            specs = parse_vmx_file(canonical_path)
            vm_name = req.name.strip() if req.name and req.name.strip() else specs.display_name

            # Step 5: Determine hypervisor runtime status
            current_status = await self.driver.get_vm_status(canonical_str)

            # Step 6: Create database record (manually registered VMs default to UNCLASSIFIED)
            new_vm = VMRecord(
                name=vm_name,
                vmx_path=canonical_str,
                status=current_status.value,
                description=req.description,
                cpus=specs.cpus,
                memory_mb=specs.memory_mb,
                guest_os=specs.guest_os,
                ownership_status=VMOwnershipStatus.UNCLASSIFIED.value,
            )
            created_record = VMRepository.create(db, new_vm)

            elapsed_ms = (time.perf_counter() - start_time) * 1000.0

            # Step 7: Update audit log with SUCCESS
            AuditRepository.update_entry(
                db=db,
                entry_id=audit_entry.id,
                status=AuditStatus.SUCCESS,
                execution_time_ms=elapsed_ms,
            )

            # Update audit record with VM details
            audit_entry.vm_id = created_record.id
            audit_entry.vm_name = created_record.name
            db.commit()

            return VMResponse.model_validate(created_record)

        except IntegrityError as integrity_err:
            db.rollback()
            elapsed_ms = (time.perf_counter() - start_time) * 1000.0
            AuditRepository.update_entry(
                db=db,
                entry_id=audit_entry.id,
                status=AuditStatus.FAILED,
                execution_time_ms=elapsed_ms,
                error_message=f"Concurrent registration conflict: {integrity_err}",
            )
            raise VMAlreadyRegisteredError(
                f"VM with path '{req.vmx_path}' is already registered or was registered concurrently."
            )

        except Exception as err:
            db.rollback()
            elapsed_ms = (time.perf_counter() - start_time) * 1000.0
            AuditRepository.update_entry(
                db=db,
                entry_id=audit_entry.id,
                status=AuditStatus.FAILED,
                execution_time_ms=elapsed_ms,
                error_message=str(err),
            )
            raise

    def _inspect_vmx_accessibility(self, vmx_path_str: str) -> tuple[VMInventoryStatus, Optional[str]]:
        """
        Non-destructively inspects whether a VM's .vmx file is accessible on disk.
        Distinguishes confirmed missing VMX files, unavailable storage volumes,
        and permission-denied errors without ever deleting database records.
        """
        vmx_path = Path(vmx_path_str)
        try:
            anchor = Path(vmx_path.anchor) if vmx_path.anchor else None
            if anchor is not None and not anchor.exists():
                return (
                    VMInventoryStatus.STORAGE_UNAVAILABLE,
                    f"Storage volume '{anchor}' is unavailable.",
                )

            parent = vmx_path.parent
            if not parent.exists():
                resolved_allowed = [Path(d).resolve() for d in settings.ALLOWED_VM_DIRECTORIES]
                matching_roots = [
                    root for root in resolved_allowed
                    if vmx_path == root or root in vmx_path.parents
                ]
                if not matching_roots or not any(root.exists() for root in matching_roots):
                    return (
                        VMInventoryStatus.STORAGE_UNAVAILABLE,
                        f"Storage directory '{parent}' is unavailable.",
                    )
                return (
                    VMInventoryStatus.VMX_MISSING,
                    f"VMX file '{vmx_path}' was not found on disk.",
                )

            if not vmx_path.exists():
                return (
                    VMInventoryStatus.VMX_MISSING,
                    f"VMX file '{vmx_path}' was not found on disk.",
                )

            with open(vmx_path, "rb"):
                pass
            return (VMInventoryStatus.AVAILABLE, None)
        except PermissionError as exc:
            return (
                VMInventoryStatus.PERMISSION_DENIED,
                f"Permission denied accessing '{vmx_path}': {exc}",
            )
        except OSError as exc:
            import errno
            if exc.errno in (errno.EACCES, errno.EPERM):
                return (
                    VMInventoryStatus.PERMISSION_DENIED,
                    f"Permission denied accessing '{vmx_path}': {exc}",
                )
            return (
                VMInventoryStatus.STORAGE_UNAVAILABLE,
                f"Storage unavailable for '{vmx_path}': {exc}",
            )

    async def _reconcile_runtime_inventory(
        self, db: Session, record: VMRecord
    ) -> tuple[VMInventoryStatus, Optional[str]]:
        """
        Safely reconciles runtime and disk inventory status for a VM record.
        Never deletes database records or alters ownership_status.
        """
        inv_status, inv_detail = self._inspect_vmx_accessibility(record.vmx_path)
        if inv_status != VMInventoryStatus.AVAILABLE:
            logger.warning(
                "VM %s ('%s') inventory check returned %s (%s); preserving DB record and ownership '%s'.",
                record.id,
                record.name,
                inv_status.value,
                inv_detail,
                getattr(record, "ownership_status", VMOwnershipStatus.UNCLASSIFIED.value),
            )
            if record.status != VMStatus.UNKNOWN.value:
                VMRepository.update_status(db, record.id, VMStatus.UNKNOWN.value)
            return inv_status, inv_detail

        try:
            current_status = await self.driver.get_vm_status(record.vmx_path)
            if record.status != current_status.value:
                VMRepository.update_status(db, record.id, current_status.value)
            return VMInventoryStatus.AVAILABLE, None
        except Exception as e:
            logger.warning("Failed to refresh hypervisor status for VM %s: %s", record.id, e)
            if record.status != VMStatus.UNKNOWN.value:
                VMRepository.update_status(db, record.id, VMStatus.UNKNOWN.value)
            return (
                VMInventoryStatus.HYPERVISOR_UNAVAILABLE,
                f"VMware inventory unavailable: {e}",
            )

    async def _batch_get_vm_statuses(self, vmx_paths: List[str]) -> Dict[str, VMStatus]:
        """Use batch driver status lookup when supported, preserving MagicMock test compatibility."""
        if not vmx_paths:
            return {}
        if isinstance(self.driver, BaseHypervisorDriver) or isinstance(
            getattr(self.driver, "get_vm_statuses", None), AsyncMock
        ):
            return await self.driver.get_vm_statuses(vmx_paths)
        return {p: await self.driver.get_vm_status(p) for p in vmx_paths}

    async def list_vms(self, db: Session, sync_runtime: bool = True) -> List[VMResponse]:
        """
        Lists all registered VMs.
        If sync_runtime is True, safely reconciles disk accessibility and hypervisor
        runtime state in a single batch without ever deleting database records or
        altering ownership_status.
        """
        records = VMRepository.list_all(db)
        if not sync_runtime:
            results: List[VMResponse] = []
            for record in records:
                resp = VMResponse.model_validate(record)
                resp.inventory_status = VMInventoryStatus.AVAILABLE
                resp.inventory_detail = None
                results.append(resp)
            return results

        # Step 1: Inspect disk accessibility for every registered VM
        accessibility: Dict[int, tuple[VMInventoryStatus, Optional[str]]] = {}
        accessible_records: List[VMRecord] = []
        for record in records:
            inv_status, inv_detail = self._inspect_vmx_accessibility(record.vmx_path)
            accessibility[record.id] = (inv_status, inv_detail)
            if inv_status != VMInventoryStatus.AVAILABLE:
                logger.warning(
                    "VM %s ('%s') inventory check returned %s (%s); preserving DB record and ownership '%s'.",
                    record.id,
                    record.name,
                    inv_status.value,
                    inv_detail,
                    getattr(record, "ownership_status", VMOwnershipStatus.UNCLASSIFIED.value),
                )
                if record.status != VMStatus.UNKNOWN.value:
                    VMRepository.update_status(db, record.id, VMStatus.UNKNOWN.value)
            else:
                accessible_records.append(record)

        # Step 2: Query hypervisor runtime status once for all accessible VMs
        statuses_by_path: Dict[str, VMStatus] = {}
        hypervisor_error: Optional[Exception] = None
        if accessible_records:
            try:
                statuses_by_path = await self._batch_get_vm_statuses(
                    [r.vmx_path for r in accessible_records]
                )
            except Exception as exc:
                hypervisor_error = exc
                logger.warning("Failed to refresh batch hypervisor status: %s", exc)

        # Step 3: Reconcile SQLite statuses (only when changed) and build responses
        for record in accessible_records:
            if hypervisor_error is not None:
                if record.status != VMStatus.UNKNOWN.value:
                    VMRepository.update_status(db, record.id, VMStatus.UNKNOWN.value)
                accessibility[record.id] = (
                    VMInventoryStatus.HYPERVISOR_UNAVAILABLE,
                    f"VMware inventory unavailable: {hypervisor_error}",
                )
            else:
                current_status = statuses_by_path.get(record.vmx_path, VMStatus.UNKNOWN)
                if record.status != current_status.value:
                    VMRepository.update_status(db, record.id, current_status.value)

        results = []
        for record in records:
            inv_status, inv_detail = accessibility[record.id]
            resp = VMResponse.model_validate(record)
            resp.inventory_status = inv_status
            resp.inventory_detail = inv_detail
            results.append(resp)

        return results

    async def get_vm(self, db: Session, vm_id: int, sync_runtime: bool = True) -> VMResponse:
        record = VMRepository.get_by_id(db, vm_id)
        if not record:
            raise VMNotFoundError(f"VM with ID {vm_id} does not exist.")

        inv_status = VMInventoryStatus.AVAILABLE
        inv_detail: Optional[str] = None
        if sync_runtime:
            inv_status, inv_detail = await self._reconcile_runtime_inventory(db, record)

        resp = VMResponse.model_validate(record)
        resp.inventory_status = inv_status
        resp.inventory_detail = inv_detail
        if inv_status == VMInventoryStatus.AVAILABLE:
            vmdk_path, disk_gb = get_primary_vmdk_info(Path(record.vmx_path))
            resp.disk_gb = disk_gb
            try:
                resp.disk_physical_bytes = vmdk_path.stat().st_size if vmdk_path and vmdk_path.exists() else None
            except OSError:
                resp.disk_physical_bytes = None
        else:
            resp.disk_gb = None
            resp.disk_physical_bytes = None
        return resp

    @staticmethod
    def _assert_vws_managed(record: VMRecord, operation: str) -> None:
        current = getattr(record, "ownership_status", None) or VMOwnershipStatus.UNCLASSIFIED.value
        if current != VMOwnershipStatus.VWS_MANAGED.value:
            raise OwnershipProtectionError(
                f"Operation '{operation}' blocked: VM '{record.name}' (ID {record.id}) has ownership "
                f"status '{current}'. Only 'VWS_MANAGED' VMs allow lifecycle, hardware, or deletion operations."
            )

    async def reclassify_ownership(
        self,
        db: Session,
        vm_id: int,
        new_status: VMOwnershipStatus,
        actor_username: str,
        client_ip: Optional[str] = None,
        reason: Optional[str] = None,
    ) -> VMResponse:
        clean_reason = reason.strip() if reason else ""
        if new_status == VMOwnershipStatus.VWS_MANAGED and not clean_reason:
            raise ValidationError(
                "A non-empty reason is required when promoting a VM to 'VWS_MANAGED'."
            )

        async with vm_lock_manager.acquire(vm_id):
            start_time = time.perf_counter()
            record = VMRepository.get_by_id(db, vm_id)
            if not record:
                raise VMNotFoundError(f"VM with ID {vm_id} does not exist.")
            prev_status = getattr(record, "ownership_status", None) or VMOwnershipStatus.UNCLASSIFIED.value
            reason_note = f"; reason: {clean_reason}" if clean_reason else ""
            elapsed_ms = (time.perf_counter() - start_time) * 1000.0

            try:
                record.ownership_status = new_status.value
                AuditRepository.create_entry(
                    db=db,
                    action="OWNERSHIP_RECLASSIFY",
                    vm_id=record.id,
                    vm_name=record.name,
                    vmx_path=record.vmx_path,
                    status=AuditStatus.SUCCESS,
                    client_ip=client_ip,
                    execution_time_ms=elapsed_ms,
                    details=(
                        f"Ownership changed from '{prev_status}' to '{new_status.value}' "
                        f"by '{actor_username}'{reason_note}"
                    ),
                    commit=False,
                )
                db.commit()
                db.refresh(record)
            except Exception:
                db.rollback()
                raise

            return VMResponse.model_validate(record)

    async def _execute_lifecycle_op(
        self,
        db: Session,
        vm_id: int,
        action_name: str,
        mode_str: Optional[str],
        driver_fn,
        client_ip: Optional[str] = None,
    ) -> VMResponse:
        """
        Internal executor for all VM lifecycle operations:
        1. Acquires atomic in-memory lock for the target VM (prevents concurrent operations).
        2. Validates VM existence and approved storage directory restrictions.
        3. Pre-validates runtime state to avoid unnecessary or conflicting hypervisor calls.
        4. Writes an IN_PROGRESS audit log before command execution.
        5. Executes hypervisor driver operation with discrete timeouts.
        6. Reconciles state after timeout (reporting UNKNOWN if state is indeterminable).
        7. Releases VM lock in finally block and records SUCCESS, FAILED or TIMEOUT audit record.
        """
        async with vm_lock_manager.acquire(vm_id):
            record = VMRepository.get_by_id(db, vm_id)
            if not record:
                raise VMNotFoundError(f"VM with ID {vm_id} does not exist.")
            self._assert_vws_managed(record, action_name)

            # Step 1: Create audit record before execution
            audit_entry = AuditRepository.create_entry(
                db=db,
                action=action_name,
                vm_id=record.id,
                vm_name=record.name,
                vmx_path=record.vmx_path,
                mode=mode_str,
                client_ip=client_ip,
            )

            start_time = time.perf_counter()
            canonical_str = ""
            try:
                # Step 2: Validate canonical path still satisfies security restrictions
                canonical_path = validate_vm_path(
                    record.vmx_path,
                    settings.ALLOWED_VM_DIRECTORIES,
                )
                canonical_str = str(canonical_path)

                # Step 3: Pre-validate current runtime state
                current_status = await self.driver.get_vm_status(canonical_str)
                if action_name == "START":
                    if current_status == VMStatus.RUNNING:
                        raise VMAlreadyRunningError("The virtual machine is already powered on.")
                elif (
                    action_name.startswith("STOP")
                    or action_name.startswith("SUSPEND")
                    or action_name in ("RESTART_GRACEFUL", "RESET_HARD")
                ):
                    if current_status == VMStatus.STOPPED:
                        raise VMNotRunningError("The virtual machine is not powered on.")

                # Step 4: Execute driver operation
                await driver_fn(canonical_str)

                # Step 5: Post-operation status refresh
                new_status = await self.driver.get_vm_status(canonical_str)
                updated_record = VMRepository.update_status(db, record.id, new_status.value)

                elapsed_ms = (time.perf_counter() - start_time) * 1000.0

                # Step 6: Finalize audit record to SUCCESS
                AuditRepository.update_entry(
                    db=db,
                    entry_id=audit_entry.id,
                    status=AuditStatus.SUCCESS,
                    execution_time_ms=elapsed_ms,
                )

                return VMResponse.model_validate(updated_record)

            except VMOperationTimeoutError as timeout_err:
                db.rollback()
                elapsed_ms = (time.perf_counter() - start_time) * 1000.0

                # Post-timeout status reconciliation
                reconciled_status = VMStatus.UNKNOWN
                if canonical_str:
                    try:
                        reconciled_status = await self.driver.get_vm_status(canonical_str)
                    except Exception as status_err:
                        logger.warning("Failed to determine VM status after timeout: %s", status_err)
                        reconciled_status = VMStatus.UNKNOWN

                VMRepository.update_status(db, record.id, reconciled_status.value)
                AuditRepository.update_entry(
                    db=db,
                    entry_id=audit_entry.id,
                    status=AuditStatus.TIMEOUT,
                    execution_time_ms=elapsed_ms,
                    error_message=str(timeout_err),
                )
                raise

            except Exception as err:
                db.rollback()
                elapsed_ms = (time.perf_counter() - start_time) * 1000.0
                AuditRepository.update_entry(
                    db=db,
                    entry_id=audit_entry.id,
                    status=AuditStatus.FAILED,
                    execution_time_ms=elapsed_ms,
                    error_message=str(err),
                )
                raise

    async def start_vm(
        self,
        db: Session,
        vm_id: int,
        req: StartVMRequest,
        client_ip: Optional[str] = None,
    ) -> VMResponse:
        resp = await self._execute_lifecycle_op(
            db=db,
            vm_id=vm_id,
            action_name="START",
            mode_str=None,
            driver_fn=lambda path: self.driver.start(path, gui=req.gui),
            client_ip=client_ip,
        )

        # If this VM had a FAILED Autoinstall installation with media still attached,
        # automatically resume installation orchestration when the user starts the VM.
        try:
            from app.models.domain import InstallationStatus
            from app.models.orm import VMInstallationRecord
            from app.services.installation_worker import installation_worker

            inst = db.query(VMInstallationRecord).filter_by(vm_id=vm_id).first()
            if (
                inst
                and inst.status == InstallationStatus.FAILED
                and inst.seed_iso_path
                and inst.boot_iso_path
                and Path(inst.seed_iso_path).exists()
                and Path(inst.boot_iso_path).exists()
                and installation_worker._orchestrator is not None
            ):
                installation_worker.retry_installation(vm_id)
                logger.info("Automatically resumed installation orchestrator for VM %d on start.", vm_id)
        except Exception as exc:
            logger.warning("Could not auto-resume installation orchestrator for VM %d: %s", vm_id, exc)

        return resp

    async def stop_vm(
        self,
        db: Session,
        vm_id: int,
        req: StopVMRequest,
        client_ip: Optional[str] = None,
    ) -> VMResponse:
        if req.mode == PowerMode.HARD and not req.confirm:
            raise ConfirmationRequiredError(
                "Hard stop requires explicit confirmation (confirm=true) to prevent data corruption."
            )
        action_name = "STOP_HARD" if req.mode == PowerMode.HARD else "STOP_SOFT"
        resp = await self._execute_lifecycle_op(
            db=db,
            vm_id=vm_id,
            action_name=action_name,
            mode_str=req.mode.value,
            driver_fn=lambda path: self.driver.stop(path, mode=req.mode),
            client_ip=client_ip,
        )
        if resp.status == VMStatus.STOPPED:
            await self._cleanup_pending_seed_iso_after_stop(db, vm_id)
        return resp

    async def _cleanup_pending_seed_iso_after_stop(self, db: Session, vm_id: int) -> None:
        """
        Best-effort deferred seed ISO cleanup after an intentional VM stop.
        Never blocks or fails the stop operation itself.
        """
        try:
            from app.services.installation_orchestrator import InstallationOrchestrator

            orch = InstallationOrchestrator(driver=self.driver)
            await orch.cleanup_pending_seed_iso(vm_id, db=db)
        except Exception as exc:
            logger.warning("Deferred seed ISO cleanup after stop failed for VM %d: %s", vm_id, exc)

    async def graceful_restart_vm(
        self,
        db: Session,
        vm_id: int,
        client_ip: Optional[str] = None,
    ) -> VMResponse:
        return await self._execute_lifecycle_op(
            db=db,
            vm_id=vm_id,
            action_name="RESTART_GRACEFUL",
            mode_str="graceful",
            driver_fn=lambda path: self.driver.graceful_restart(path),
            client_ip=client_ip,
        )

    async def hard_reset_vm(
        self,
        db: Session,
        vm_id: int,
        req: HardResetRequest,
        client_ip: Optional[str] = None,
    ) -> VMResponse:
        if not req.confirm:
            raise ConfirmationRequiredError(
                "Hard reset requires explicit confirmation (confirm=true) to prevent data corruption."
            )
        return await self._execute_lifecycle_op(
            db=db,
            vm_id=vm_id,
            action_name="RESET_HARD",
            mode_str="hard",
            driver_fn=lambda path: self.driver.hard_reset(path),
            client_ip=client_ip,
        )

    async def suspend_vm(
        self,
        db: Session,
        vm_id: int,
        req: SuspendVMRequest,
        client_ip: Optional[str] = None,
    ) -> VMResponse:
        action_name = f"SUSPEND_{req.mode.value.upper()}"
        return await self._execute_lifecycle_op(
            db=db,
            vm_id=vm_id,
            action_name=action_name,
            mode_str=req.mode.value,
            driver_fn=lambda path: self.driver.suspend(path, mode=req.mode),
            client_ip=client_ip,
        )

    async def execute_power_action(
        self,
        db: Session,
        vm_id: int,
        req: PowerActionRequest,
        client_ip: Optional[str] = None,
    ) -> VMResponse:
        """
        Unified lifecycle handler (maintains backward compatibility).
        """
        if req.action == VMAction.START:
            return await self.start_vm(db=db, vm_id=vm_id, req=StartVMRequest(gui=req.gui), client_ip=client_ip)
        elif req.action == VMAction.STOP:
            return await self.stop_vm(db=db, vm_id=vm_id, req=StopVMRequest(mode=req.mode, confirm=req.confirm), client_ip=client_ip)
        elif req.action == VMAction.RESET:
            if req.mode == PowerMode.HARD:
                return await self.hard_reset_vm(db=db, vm_id=vm_id, req=HardResetRequest(confirm=req.confirm), client_ip=client_ip)
            else:
                return await self.graceful_restart_vm(db=db, vm_id=vm_id, client_ip=client_ip)
        elif req.action == VMAction.SUSPEND:
            return await self.suspend_vm(db=db, vm_id=vm_id, req=SuspendVMRequest(mode=req.mode), client_ip=client_ip)
        elif req.action == VMAction.STATUS:
            return await self.get_vm(db=db, vm_id=vm_id, sync_runtime=True)
        else:
            raise SecurityValidationError(f"Unsupported action: {req.action}")

    async def update_vm_hardware(
        self,
        db: Session,
        vm_id: int,
        req: UpdateVMHardwareRequest,
        client_ip: Optional[str] = None,
    ) -> VMResponse:
        """
        Modifies vCPU, RAM (MB), and/or expands virtual disk (GB) for a stopped VM.
        """
        from app.services.provisioning_service import VMProvisioningService, get_disk_usage_gb

        if req.cpus is None and req.memory_mb is None and req.disk_gb is None:
            raise ValidationError("At least one of cpus, memory_mb, or disk_gb must be specified.")

        async with vm_lock_manager.acquire(vm_id):
            record = VMRepository.get_by_id(db, vm_id)
            if not record:
                raise VMNotFoundError(f"VM with ID {vm_id} does not exist.")
            self._assert_vws_managed(record, "UPDATE_HARDWARE")

            audit_entry = AuditRepository.create_entry(
                db=db,
                action="UPDATE_HARDWARE",
                vm_id=record.id,
                vm_name=record.name,
                vmx_path=record.vmx_path,
                client_ip=client_ip,
                details=f"cpus={req.cpus}, memory_mb={req.memory_mb}, disk_gb={req.disk_gb}",
            )

            start_time = time.perf_counter()
            try:
                canonical_path = validate_vm_path(record.vmx_path, settings.ALLOWED_VM_DIRECTORIES)
                current_status = await self.driver.get_vm_status(str(canonical_path))
                if current_status != VMStatus.STOPPED:
                    raise ValidationError(
                        f"VM '{record.name}' must be powered off (stopped) before modifying CPU, RAM, or disk. "
                        f"Current status: {current_status.value}."
                    )

                host_info = VMProvisioningService(self.driver).get_host_info()
                new_cpus = req.cpus if req.cpus is not None else record.cpus
                new_mem = req.memory_mb if req.memory_mb is not None else record.memory_mb

                if new_cpus < 1 or new_cpus > host_info.max_safe_cpus:
                    raise ValidationError(
                        f"Requested CPU count ({new_cpus}) exceeds safe host limit ({host_info.max_safe_cpus})."
                    )
                if new_mem < 128 or new_mem > host_info.max_safe_memory_mb:
                    raise ValidationError(
                        f"Requested memory ({new_mem} MB) exceeds safe host limit ({host_info.max_safe_memory_mb} MB)."
                    )
                if new_mem % 4 != 0:
                    raise ValidationError("Memory size must be a multiple of 4 MB.")

                vmdk_path, current_disk_gb = get_primary_vmdk_info(canonical_path)
                final_disk_gb = current_disk_gb
                if req.disk_gb is not None:
                    if not vmdk_path or not vmdk_path.exists():
                        raise ValidationError("Primary virtual disk (.vmdk) not found for this VM.")
                    if current_disk_gb is not None and req.disk_gb < current_disk_gb:
                        raise ValidationError(
                            f"Virtual disk cannot be shrunk ({current_disk_gb} GB -> {req.disk_gb} GB). "
                            "Only disk expansion is supported."
                        )
                    delta_gb = req.disk_gb - (current_disk_gb or 0)
                    if delta_gb > 0:
                        _, free_gb, _ = get_disk_usage_gb(canonical_path.parent)
                        if delta_gb > free_gb:
                            raise ValidationError(
                                f"Disk expansion (+{delta_gb} GB) exceeds available host storage ({free_gb} GB)."
                            )
                        await self.driver.expand_disk(
                            disk_path=vmdk_path,
                            new_size_gb=req.disk_gb,
                            timeout=settings.DISK_CREATE_TIMEOUT_SECONDS,
                        )
                    final_disk_gb = req.disk_gb

                if req.cpus is not None or req.memory_mb is not None:
                    try:
                        vmx_content = canonical_path.read_text(encoding="utf-8")
                        updated_vmx = update_vmx_hardware(
                            vmx_content,
                            cpus=new_cpus,
                            memory_mb=new_mem,
                        )
                        canonical_path.write_text(updated_vmx, encoding="utf-8")
                    except VMXValidationError as exc:
                        raise ValidationError(str(exc))

                updated_record = VMRepository.update_specs(
                    db=db,
                    vm_id=record.id,
                    name=record.name,
                    cpus=new_cpus,
                    memory_mb=new_mem,
                    guest_os=record.guest_os,
                    status=VMStatus.STOPPED.value,
                )

                elapsed_ms = (time.perf_counter() - start_time) * 1000.0
                AuditRepository.update_entry(
                    db=db,
                    entry_id=audit_entry.id,
                    status=AuditStatus.SUCCESS,
                    execution_time_ms=elapsed_ms,
                )

                resp = VMResponse.model_validate(updated_record)
                resp.disk_gb = final_disk_gb
                return resp
            except Exception as err:
                elapsed_ms = (time.perf_counter() - start_time) * 1000.0
                AuditRepository.update_entry(
                    db=db,
                    entry_id=audit_entry.id,
                    status=AuditStatus.FAILED,
                    execution_time_ms=elapsed_ms,
                    error_message=str(err),
                )
                raise

    async def unregister_vm(
        self,
        db: Session,
        vm_id: int,
        delete_files: bool = False,
        client_ip: Optional[str] = None,
    ) -> bool:
        """
        Removes a VM from the management registry.
        If delete_files=True, also requires the VM to be stopped and deletes its
        VM directory from disk (strictly validated within ALLOWED_VM_DIRECTORIES).
        """
        async with vm_lock_manager.acquire(vm_id):
            record = VMRepository.get_by_id(db, vm_id)
            if not record:
                raise VMNotFoundError(f"VM with ID {vm_id} does not exist.")
            self._assert_vws_managed(record, "DELETE_VM" if delete_files else "UNREGISTER")

            audit_entry = AuditRepository.create_entry(
                db=db,
                action="DELETE_VM" if delete_files else "UNREGISTER",
                vm_id=record.id,
                vm_name=record.name,
                vmx_path=record.vmx_path,
                client_ip=client_ip,
                details="delete_files=true" if delete_files else "delete_files=false",
            )

            start_time = time.perf_counter()
            try:
                vm_dir_to_delete: Optional[Path] = None
                if delete_files:
                    canonical_path = validate_vm_path(record.vmx_path, settings.ALLOWED_VM_DIRECTORIES)
                    current_status = await self.driver.get_vm_status(str(canonical_path))
                    if current_status != VMStatus.STOPPED:
                        raise ValidationError(
                            f"VM '{record.name}' must be stopped before deleting its files from disk "
                            f"(current status: {current_status.value})."
                        )
                    vm_dir = canonical_path.parent.resolve()
                    allowed_roots = [Path(d).resolve() for d in settings.ALLOWED_VM_DIRECTORIES]
                    if vm_dir in allowed_roots:
                        raise SecurityValidationError(
                            "Refusing to delete an approved root VM storage directory."
                        )
                    vm_dir_to_delete = vm_dir

                from app.models.orm import VMInstallationRecord
                pending_seed = False
                if delete_files and vm_dir_to_delete:
                    inst_rec = db.query(VMInstallationRecord).filter_by(vm_id=vm_id).first()
                    if inst_rec and inst_rec.seed_cleanup_pending and inst_rec.seed_iso_path:
                        seed_p = Path(inst_rec.seed_iso_path).resolve()
                        if not seed_p.is_relative_to(vm_dir_to_delete):
                            raise SecurityValidationError(
                                "Refusing to delete pending seed ISO outside the VM's validated storage directory."
                            )
                        pending_seed = True

                success = VMRepository.delete(db, vm_id)

                if delete_files and vm_dir_to_delete and vm_dir_to_delete.exists():
                    shutil.rmtree(vm_dir_to_delete)
                    logger.info("Deleted VM directory from disk: %s", vm_dir_to_delete)
                    if pending_seed:
                        AuditRepository.create_entry(
                            db=db,
                            action="SEED_ISO_CLEANUP",
                            vm_id=vm_id,
                            vm_name=record.name,
                            vmx_path=record.vmx_path,
                            status=AuditStatus.SUCCESS,
                            client_ip=client_ip,
                            details="Removed pending seed ISO during VM directory deletion",
                        )

                elapsed_ms = (time.perf_counter() - start_time) * 1000.0
                AuditRepository.update_entry(
                    db=db,
                    entry_id=audit_entry.id,
                    status=AuditStatus.SUCCESS,
                    execution_time_ms=elapsed_ms,
                )
                return success
            except Exception as err:
                db.rollback()
                elapsed_ms = (time.perf_counter() - start_time) * 1000.0
                AuditRepository.update_entry(
                    db=db,
                    entry_id=audit_entry.id,
                    status=AuditStatus.FAILED,
                    execution_time_ms=elapsed_ms,
                    error_message=str(err),
                )
                raise
