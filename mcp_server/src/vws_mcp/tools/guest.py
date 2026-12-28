"""Guest command execution MCP tools."""

import re
from typing import Any, Callable, Dict, Optional

from mcp.server.fastmcp import Context, FastMCP
from mcp.types import ToolAnnotations

from vws_mcp.auth import resolve_bearer_token
from vws_mcp.client import VWSBackendClient, VWSClientError

_DESTRUCTIVE_COMMAND_RE = re.compile(
    r"(?i)(?:^|[;&|\s])(?:rm\s+-[a-z]*r[a-z]*f|mkfs(?:\.[a-z0-9]+)?|dd\s+if=|shutdown\b|reboot\b|poweroff\b|halt\b|init\s+0\b|chmod\s+-R\s+777\s+/|:\(\)\s*\{)"
)

_EXEC_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=False,
    destructiveHint=True,
    idempotentHint=False,
    openWorldHint=False,
)


def register_guest_tools(mcp: FastMCP, get_client: Callable[[], VWSBackendClient]) -> None:
    """Register non-interactive guest command execution tools."""

    @mcp.tool(
        name="vws_exec_guest_command",
        description=(
            "Execute a bounded, non-interactive shell command inside a VWS-managed VM over SSH "
            "(requires vm:exec). Privileged (sudo=True) or destructive commands require confirm=True."
        ),
        annotations=_EXEC_ANNOTATIONS,
    )
    async def vws_exec_guest_command(
        ctx: Context,
        vm_id: int,
        command: str,
        working_dir: Optional[str] = None,
        timeout_seconds: int = 30,
        max_output_bytes: int = 65536,
        sudo: bool = False,
        confirm: bool = False,
        host: Optional[str] = None,
    ) -> Dict[str, Any]:
        if sudo and not confirm:
            raise VWSClientError(
                422,
                "ConfirmationRequired",
                "Privileged execution (sudo=True) requires explicit confirm=True.",
            )
        if _DESTRUCTIVE_COMMAND_RE.search(command or "") and not confirm:
            raise VWSClientError(
                422,
                "ConfirmationRequired",
                "Destructive guest command requires explicit confirm=True.",
            )
        token = resolve_bearer_token(ctx)
        return await get_client().exec_guest_command(
            token,
            vm_id=vm_id,
            command=command,
            working_dir=working_dir,
            timeout_seconds=timeout_seconds,
            max_output_bytes=max_output_bytes,
            sudo=sudo,
            confirm=confirm,
            host=host,
        )
