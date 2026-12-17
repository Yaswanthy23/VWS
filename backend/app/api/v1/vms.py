from typing import List
from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.orm import Session

from app.api.deps import (
    get_db,
    get_vm_service,
    get_provisioning_service,
    get_client_ip,
    require_permission,
)
from app.core.auth_context import SessionAuthContext
from app.models.domain import (
    RegisterVMRequest,
    UpdateVMHardwareRequest,
    PowerActionRequest,
    StartVMRequest,
    StopVMRequest,
    GracefulRestartRequest,
    HardResetRequest,
    SuspendVMRequest,
    VMResponse,
    HostResourceInfoResponse,
    ProvisionVMRequest,
    ProvisionVMResponse,
    VMOwnershipUpdateRequest,
)
from app.services.vm_service import VMService
from app.services.provisioning_service import VMProvisioningService

router = APIRouter(prefix="/vms", tags=["Virtual Machines"])


@router.get("", response_model=List[VMResponse])
async def list_vms(
    sync: bool = Query(True, description="Sync runtime status with hypervisor"),
    auth_ctx: SessionAuthContext = Depends(require_permission("vm:read")),
    db: Session = Depends(get_db),
    vm_service: VMService = Depends(get_vm_service),
):
    """Lists all registered virtual machines."""
    return await vm_service.list_vms(db=db, sync_runtime=sync)


@router.post("/register", response_model=VMResponse, status_code=status.HTTP_201_CREATED)
async def register_vm(
    req: RegisterVMRequest,
    auth_ctx: SessionAuthContext = Depends(require_permission("vm:register")),
    db: Session = Depends(get_db),
    vm_service: VMService = Depends(get_vm_service),
    client_ip: str = Depends(get_client_ip),
):
    """
    Explicitly registers an existing VM by its .vmx path.
    Rejects paths outside configured allowed storage directories.
    """
    return await vm_service.register_vm(db=db, req=req, client_ip=client_ip)


@router.get("/provision/host-info", response_model=HostResourceInfoResponse)
async def get_provision_host_info(
    auth_ctx: SessionAuthContext = Depends(require_permission("vm:create")),
    provisioning_service: VMProvisioningService = Depends(get_provisioning_service),
):
    """
    Returns host CPU, memory, storage capacities, supported guest OS catalog,
    supported network types, and approved ISO files for VM provisioning (Admin only).
    """
    return provisioning_service.get_host_info()


@router.post("/provision", response_model=ProvisionVMResponse, status_code=status.HTTP_201_CREATED)
async def provision_vm(
    req: ProvisionVMRequest,
    auth_ctx: SessionAuthContext = Depends(require_permission("vm:create")),
    db: Session = Depends(get_db),
    provisioning_service: VMProvisioningService = Depends(get_provisioning_service),
    client_ip: str = Depends(get_client_ip),
):
    """
    Creates, configures, and registers a new VMware Workstation virtual machine (Admin only).
    """
    return await provisioning_service.provision_vm(
        db=db,
        req=req,
        client_ip=client_ip,
        user_id=str(auth_ctx.user.id),
    )


@router.get("/{vm_id}", response_model=VMResponse)
async def get_vm(
    vm_id: int,
    sync: bool = Query(True, description="Sync runtime status with hypervisor"),
    auth_ctx: SessionAuthContext = Depends(require_permission("vm:read")),
    db: Session = Depends(get_db),
    vm_service: VMService = Depends(get_vm_service),
):
    """Retrieves metadata and current status for a single VM."""
    return await vm_service.get_vm(db=db, vm_id=vm_id, sync_runtime=sync)


@router.post("/{vm_id}/start", response_model=VMResponse)
async def start_vm(
    vm_id: int,
    req: StartVMRequest = StartVMRequest(),
    auth_ctx: SessionAuthContext = Depends(require_permission("vm:control")),
    db: Session = Depends(get_db),
    vm_service: VMService = Depends(get_vm_service),
    client_ip: str = Depends(get_client_ip),
):
    """Powers on a virtual machine (gui or nogui)."""
    return await vm_service.start_vm(db=db, vm_id=vm_id, req=req, client_ip=client_ip)


@router.post("/{vm_id}/stop", response_model=VMResponse)
async def stop_vm(
    vm_id: int,
    req: StopVMRequest = StopVMRequest(),
    auth_ctx: SessionAuthContext = Depends(require_permission("vm:control")),
    db: Session = Depends(get_db),
    vm_service: VMService = Depends(get_vm_service),
    client_ip: str = Depends(get_client_ip),
):
    """
    Stops a virtual machine.
    Graceful ACPI stop (mode='soft') does not require confirmation.
    Hard stop (mode='hard') requires confirm=true.
    """
    return await vm_service.stop_vm(db=db, vm_id=vm_id, req=req, client_ip=client_ip)


@router.post("/{vm_id}/restart", response_model=VMResponse)
async def graceful_restart_vm(
    vm_id: int,
    req: GracefulRestartRequest = GracefulRestartRequest(),
    auth_ctx: SessionAuthContext = Depends(require_permission("vm:control")),
    db: Session = Depends(get_db),
    vm_service: VMService = Depends(get_vm_service),
    client_ip: str = Depends(get_client_ip),
):
    """Gracefully reboots a running virtual machine using clean soft ACPI stop and restart."""
    return await vm_service.graceful_restart_vm(db=db, vm_id=vm_id, client_ip=client_ip)


@router.post("/{vm_id}/reset", response_model=VMResponse)
async def hard_reset_vm(
    vm_id: int,
    req: HardResetRequest = HardResetRequest(),
    auth_ctx: SessionAuthContext = Depends(require_permission("vm:control")),
    db: Session = Depends(get_db),
    vm_service: VMService = Depends(get_vm_service),
    client_ip: str = Depends(get_client_ip),
):
    """
    Immediately hard resets a virtual machine (power cut).
    Requires explicit confirmation (confirm=true).
    """
    return await vm_service.hard_reset_vm(db=db, vm_id=vm_id, req=req, client_ip=client_ip)


@router.post("/{vm_id}/suspend", response_model=VMResponse)
async def suspend_vm(
    vm_id: int,
    req: SuspendVMRequest = SuspendVMRequest(),
    auth_ctx: SessionAuthContext = Depends(require_permission("vm:control")),
    db: Session = Depends(get_db),
    vm_service: VMService = Depends(get_vm_service),
    client_ip: str = Depends(get_client_ip),
):
    """Suspends the virtual machine state (soft or hard)."""
    return await vm_service.suspend_vm(db=db, vm_id=vm_id, req=req, client_ip=client_ip)


@router.get("/{vm_id}/status", response_model=VMResponse)
async def get_vm_status(
    vm_id: int,
    auth_ctx: SessionAuthContext = Depends(require_permission("vm:read")),
    db: Session = Depends(get_db),
    vm_service: VMService = Depends(get_vm_service),
):
    """Re-queries the hypervisor for fresh runtime status."""
    return await vm_service.get_vm(db=db, vm_id=vm_id, sync_runtime=True)


@router.post("/{vm_id}/power", response_model=VMResponse)
async def execute_power_action(
    vm_id: int,
    req: PowerActionRequest,
    auth_ctx: SessionAuthContext = Depends(require_permission("vm:control")),
    db: Session = Depends(get_db),
    vm_service: VMService = Depends(get_vm_service),
    client_ip: str = Depends(get_client_ip),
):
    """
    Executes a VM lifecycle action:
    - start (gui or nogui)
    - stop (soft ACPI or hard)
    - reset (soft or hard)
    - suspend (soft or hard)
    - status (refresh)
    """
    return await vm_service.execute_power_action(
        db=db,
        vm_id=vm_id,
        req=req,
        client_ip=client_ip,
    )


@router.patch("/{vm_id}/hardware", response_model=VMResponse)
async def update_vm_hardware(
    vm_id: int,
    req: UpdateVMHardwareRequest,
    auth_ctx: SessionAuthContext = Depends(require_permission("vm:create")),
    db: Session = Depends(get_db),
    vm_service: VMService = Depends(get_vm_service),
    client_ip: str = Depends(get_client_ip),
):
    """
    Modifies vCPU, RAM (MB), and/or expands virtual disk (GB) for a stopped VM.
    """
    return await vm_service.update_vm_hardware(
        db=db,
        vm_id=vm_id,
        req=req,
        client_ip=client_ip,
    )


@router.delete("/{vm_id}", status_code=status.HTTP_204_NO_CONTENT)
async def unregister_vm(
    vm_id: int,
    delete_files: bool = Query(False, description="Also permanently delete VM files from host disk"),
    auth_ctx: SessionAuthContext = Depends(require_permission("vm:unregister")),
    db: Session = Depends(get_db),
    vm_service: VMService = Depends(get_vm_service),
    client_ip: str = Depends(get_client_ip),
):
    """
    Unregisters a VM from the management console, and optionally deletes its files from disk.
    """
    await vm_service.unregister_vm(db=db, vm_id=vm_id, delete_files=delete_files, client_ip=client_ip)
    return None


@router.patch("/{vm_id}/ownership", response_model=VMResponse)
async def reclassify_vm_ownership(
    vm_id: int,
    req: VMOwnershipUpdateRequest,
    auth_ctx: SessionAuthContext = Depends(require_permission("vm:ownership")),
    db: Session = Depends(get_db),
    vm_service: VMService = Depends(get_vm_service),
    client_ip: str = Depends(get_client_ip),
):
    """
    Admin-only endpoint to reclassify a VM's ownership_status
    (PROTECTED_EXTERNAL, VWS_MANAGED, or UNCLASSIFIED) with audit logging.
    """
    return await vm_service.reclassify_ownership(
        db=db,
        vm_id=vm_id,
        new_status=req.ownership_status,
        actor_username=auth_ctx.username,
        client_ip=client_ip,
        reason=req.reason,
    )
