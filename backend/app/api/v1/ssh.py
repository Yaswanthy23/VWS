from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Path, Request, status
from app.api.deps import (
    get_credential_service,
    get_terminal_service,
    get_client_ip,
    require_permission,
)
from app.core.auth_context import SessionAuthContext
from app.models.domain import (
    VMCredentialCreateRequest,
    VMCredentialResponse,
    SSHExecRequest,
    SSHExecResponse,
    SSHTestConnectionRequest,
    SSHTestConnectionResponse,
)
from app.services.credential_service import CredentialService
from app.services.terminal_service import TerminalService

router = APIRouter()


@router.post(
    "/{id}/ssh/credentials",
    response_model=VMCredentialResponse,
    status_code=status.HTTP_200_OK,
    summary="Save or update encrypted SSH credentials for a VM",
)
def save_credentials(
    id: int = Path(..., description="VM ID", ge=1),
    payload: VMCredentialCreateRequest = ...,
    client_ip: str = Depends(get_client_ip),
    auth_ctx: SessionAuthContext = Depends(require_permission("ssh:credentials:write")),
    cred_service: CredentialService = Depends(get_credential_service),
):
    return cred_service.save_credentials(
        vm_id=id,
        req=payload,
        user_id=str(auth_ctx.user.id),
        client_ip=client_ip,
    )


@router.get(
    "/{id}/ssh/credentials",
    response_model=VMCredentialResponse,
    summary="Retrieve SSH credentials metadata for a VM (secrets excluded)",
)
def get_credentials(
    id: int = Path(..., description="VM ID", ge=1),
    auth_ctx: SessionAuthContext = Depends(require_permission("ssh:credentials:read")),
    cred_service: CredentialService = Depends(get_credential_service),
):
    return cred_service.get_credentials(vm_id=id)


@router.delete(
    "/{id}/ssh/credentials",
    status_code=status.HTTP_200_OK,
    summary="Delete SSH credentials for a VM",
)
def delete_credentials(
    id: int = Path(..., description="VM ID", ge=1),
    client_ip: str = Depends(get_client_ip),
    auth_ctx: SessionAuthContext = Depends(require_permission("ssh:credentials:write")),
    cred_service: CredentialService = Depends(get_credential_service),
):
    deleted = cred_service.delete_credentials(
        vm_id=id,
        user_id=str(auth_ctx.user.id),
        client_ip=client_ip,
    )
    return {"deleted": deleted, "vm_id": id}


@router.post(
    "/{id}/ssh/test",
    response_model=SSHTestConnectionResponse,
    summary="Test SSH connectivity and credentials against a VM",
)
async def test_ssh_connection(
    id: int = Path(..., description="VM ID", ge=1),
    payload: Optional[SSHTestConnectionRequest] = None,
    client_ip: str = Depends(get_client_ip),
    auth_ctx: SessionAuthContext = Depends(require_permission("ssh:test")),
    terminal_service: TerminalService = Depends(get_terminal_service),
):
    host = payload.host if payload else None
    timeout = payload.timeout_seconds if payload else None
    return await terminal_service.test_ssh_connection(
        vm_id=id,
        host=host,
        timeout_seconds=timeout,
        user_id=str(auth_ctx.user.id),
        client_ip=client_ip,
    )


@router.post(
    "/{id}/ssh/trust-host-key",
    summary="Accept and register the VM's SSH public host key into known_hosts (Admin only)",
)
async def trust_host_key(
    id: int = Path(..., description="VM ID", ge=1),
    client_ip: str = Depends(get_client_ip),
    auth_ctx: SessionAuthContext = Depends(require_permission("ssh:credentials:write")),
    terminal_service: TerminalService = Depends(get_terminal_service),
):
    return await terminal_service.trust_host_key(
        vm_id=id,
        user_id=str(auth_ctx.user.id),
        client_ip=client_ip,
    )


@router.post(
    "/{id}/ssh/exec",
    response_model=SSHExecResponse,
    summary="Execute a bounded non-interactive command inside a VWS-managed VM",
)
async def exec_guest_command(
    id: int = Path(..., description="VM ID", ge=1),
    payload: SSHExecRequest = ...,
    client_ip: str = Depends(get_client_ip),
    auth_ctx: SessionAuthContext = Depends(require_permission("vm:exec")),
    terminal_service: TerminalService = Depends(get_terminal_service),
):
    return await terminal_service.exec_guest_command(
        vm_id=id,
        req=payload,
        user_id=str(auth_ctx.user.id),
        client_ip=client_ip,
    )

