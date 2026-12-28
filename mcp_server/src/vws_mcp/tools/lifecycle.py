"""VM lifecycle, hardware, and registration MCP tools."""

from typing import Any, Callable, Dict, Literal, Optional

from mcp.server.fastmcp import Context, FastMCP
from mcp.types import ToolAnnotations

from vws_mcp.auth import resolve_bearer_token
from vws_mcp.client import VWSBackendClient, VWSClientError

_MUTATING_NON_DESTRUCTIVE = ToolAnnotations(
    readOnlyHint=False,
    destructiveHint=False,
    idempotentHint=True,
    openWorldHint=False,
)

_DESTRUCTIVE_DISRUPTIVE = ToolAnnotations(
    readOnlyHint=False,
    destructiveHint=True,
    idempotentHint=False,
    openWorldHint=False,
)


def _require_confirmation(confirm: bool, action_desc: str) -> None:
    if not confirm:
        raise VWSClientError(
            422,
            "ConfirmationRequired",
            f"{action_desc} requires explicit confirm=True.",
        )


def register_lifecycle_tools(mcp: FastMCP, get_client: Callable[[], VWSBackendClient]) -> None:
    """Register VM lifecycle, hardware update, and registration tools."""

    @mcp.tool(
        name="vws_start_vm",
        description="Power on a registered VM (requires vm:control).",
        annotations=_MUTATING_NON_DESTRUCTIVE,
    )
    async def vws_start_vm(ctx: Context, vm_id: int, gui: bool = False) -> Dict[str, Any]:
        token = resolve_bearer_token(ctx)
        return await get_client().start_vm(token, vm_id=vm_id, gui=gui)

    @mcp.tool(
        name="vws_stop_vm",
        description=(
            "Stop a running VM (requires vm:control). "
            "Soft ACPI stop is default; hard power-off (mode='hard') requires confirm=True."
        ),
        annotations=_DESTRUCTIVE_DISRUPTIVE,
    )
    async def vws_stop_vm(
        ctx: Context,
        vm_id: int,
        mode: Literal["soft", "hard"] = "soft",
        confirm: bool = False,
    ) -> Dict[str, Any]:
        if mode == "hard":
            _require_confirmation(confirm, "Hard power-off (mode='hard')")
        token = resolve_bearer_token(ctx)
        return await get_client().stop_vm(token, vm_id=vm_id, mode=mode, confirm=confirm)

    @mcp.tool(
        name="vws_restart_vm",
        description="Gracefully reboot a running VM (requires vm:control and confirm=True).",
        annotations=_DESTRUCTIVE_DISRUPTIVE,
    )
    async def vws_restart_vm(
        ctx: Context,
        vm_id: int,
        confirm: bool = False,
    ) -> Dict[str, Any]:
        _require_confirmation(confirm, "Graceful VM restart")
        token = resolve_bearer_token(ctx)
        return await get_client().restart_vm(token, vm_id=vm_id)

    @mcp.tool(
        name="vws_reset_vm",
        description="Immediately hard-reset a VM (requires vm:control and confirm=True).",
        annotations=_DESTRUCTIVE_DISRUPTIVE,
    )
    async def vws_reset_vm(
        ctx: Context,
        vm_id: int,
        confirm: bool = False,
    ) -> Dict[str, Any]:
        _require_confirmation(confirm, "Hard VM reset")
        token = resolve_bearer_token(ctx)
        return await get_client().reset_vm(token, vm_id=vm_id, confirm=confirm)

    @mcp.tool(
        name="vws_suspend_vm",
        description=(
            "Suspend a running VM (requires vm:control). "
            "Hard suspend (mode='hard') requires confirm=True."
        ),
        annotations=_DESTRUCTIVE_DISRUPTIVE,
    )
    async def vws_suspend_vm(
        ctx: Context,
        vm_id: int,
        mode: Literal["soft", "hard"] = "soft",
        confirm: bool = False,
    ) -> Dict[str, Any]:
        if mode == "hard":
            _require_confirmation(confirm, "Hard VM suspend (mode='hard')")
        token = resolve_bearer_token(ctx)
        return await get_client().suspend_vm(token, vm_id=vm_id, mode=mode)

    @mcp.tool(
        name="vws_update_vm_hardware",
        description=(
            "Modify vCPU count, RAM (MB, multiple of 4), and/or expand disk (GB) for a stopped VM "
            "(requires vm:create and confirm=True)."
        ),
        annotations=_DESTRUCTIVE_DISRUPTIVE,
    )
    async def vws_update_vm_hardware(
        ctx: Context,
        vm_id: int,
        cpus: Optional[int] = None,
        memory_mb: Optional[int] = None,
        disk_gb: Optional[int] = None,
        confirm: bool = False,
    ) -> Dict[str, Any]:
        _require_confirmation(confirm, "VM hardware modification")
        token = resolve_bearer_token(ctx)
        return await get_client().update_vm_hardware(
            token,
            vm_id=vm_id,
            cpus=cpus,
            memory_mb=memory_mb,
            disk_gb=disk_gb,
        )

    @mcp.tool(
        name="vws_register_vm",
        description="Register an existing VM by its .vmx path in an approved directory (requires vm:register).",
        annotations=ToolAnnotations(
            readOnlyHint=False,
            destructiveHint=False,
            idempotentHint=False,
            openWorldHint=False,
        ),
    )
    async def vws_register_vm(
        ctx: Context,
        vmx_path: str,
        name: Optional[str] = None,
        description: Optional[str] = None,
    ) -> Dict[str, Any]:
        token = resolve_bearer_token(ctx)
        return await get_client().register_vm(
            token,
            vmx_path=vmx_path,
            name=name,
            description=description,
        )
