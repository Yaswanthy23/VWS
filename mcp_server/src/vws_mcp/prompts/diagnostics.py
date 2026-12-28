"""Read-only diagnostic and inventory summary MCP prompts."""

from __future__ import annotations

from mcp.server.fastmcp import FastMCP


def register_diagnostic_prompts(mcp: FastMCP) -> None:
    """Register read-only diagnostic workflow prompts."""

    @mcp.prompt(
        name="diagnose-vm-health",
        description="Read-only diagnostic workflow for inspecting a VM's state, ownership, installation progress, and audit history.",
    )
    def diagnose_vm_health(vm_id: int) -> str:
        return (
            f"Perform a strictly read-only health diagnosis for VWS VM ID {vm_id}:\n"
            f"1. Call `vws_get_vm(vm_id={vm_id}, sync=true)` to inspect power `status`, `ownership_status`, and `inventory_status`.\n"
            f"2. Call `vws_get_installation_status(vm_id={vm_id})` (if applicable; 404 means non-automated VM) to inspect provisioning/cloud-init progress.\n"
            f"3. Call `vws_list_audit_logs(limit=50)` and filter for `vm_id == {vm_id}` to review recent lifecycle or error events.\n"
            f"4. Summarize findings and recommended next steps for the operator. Do NOT attempt any mutating operations."
        )

    @mcp.prompt(
        name="summarize-vm-inventory",
        description="Read-only workflow to summarize registered VMs, discovered unregistered VMX files, Golden Images, and host readiness.",
    )
    def summarize_vm_inventory() -> str:
        return (
            "Perform a strictly read-only VWS inventory and readiness summary:\n"
            "1. Call `vws_list_vms(sync=true)` and group VMs by `status`, `ownership_status`, and `inventory_status`.\n"
            "2. Call `vws_scan_discovery(max_depth=5)` to identify any unregistered `.vmx` files on disk.\n"
            "3. Call `vws_list_images()` to check Golden Image availability and validation status.\n"
            "4. If the caller has admin (`system:read`) permissions, call `vws_get_readiness()` and `vws_get_host_inventory()`.\n"
            "5. Present a concise operational summary without modifying any VMs, images, or database state."
        )
