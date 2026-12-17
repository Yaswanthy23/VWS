"""
P5.5 – Installation Orchestrator
=================================
Background asyncio coroutine that drives a VM through the full Ubuntu Autoinstall
state machine, from INSTALLATION_PENDING → READY (or FAILED).

Design constraints:
  - Single-worker FastAPI (in-memory asyncio tasks, no cross-process locking).
  - Never modifies the shared cached boot ISO.
  - Never logs plaintext passwords or $6$ hashes.
  - Never exposes seed ISO path or credential fields to external callers.
  - Completion detection: vmrun list polling + vmware.log event tailing
    + VMDK size change + TCP/SSH readiness – NOT arbitrary sleep-based detection.
  - Marks READY only after confirmed SSH authentication success.
"""

from __future__ import annotations

import asyncio
import os
import re
import socket
from pathlib import Path
from typing import TYPE_CHECKING, Optional, Dict

from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.database import SessionLocal
from app.core.lock_manager import vm_lock_manager
from app.core.logging import logger
from app.core.ssh_security import resolve_and_validate_host
from app.models.domain import InstallationStatus, SSHAuthType, VMStatus
from app.models.orm import VMInstallationRecord, VMRecord
from app.repositories.vm_repo import VMRepository
from app.services.seed_iso_builder import SeedISOBuilder

if TYPE_CHECKING:
    from app.drivers.base import BaseHypervisorDriver


class ProvisioningDiagnosticError(RuntimeError):
    """Structured provisioning/verification error with a machine-readable failure code."""

    def __init__(self, code: str, message: str):
        self.code = code
        self.message = message
        super().__init__(f"[{code}] {message}")


# ---------------------------------------------------------------------------
# Valid state-machine transitions
# ---------------------------------------------------------------------------
_VALID_TRANSITIONS: Dict[str, list[str]] = {
    InstallationStatus.INSTALLATION_PENDING: [
        InstallationStatus.INSTALLER_BOOTING,
        InstallationStatus.FAILED,
    ],
    InstallationStatus.INSTALLER_BOOTING: [
        InstallationStatus.INSTALLER_BOOTING,  # phase detail update
        InstallationStatus.INSTALLING,
        InstallationStatus.VERIFYING_GUEST,  # Golden Image direct cloud-init verification
        InstallationStatus.FAILED,
    ],
    InstallationStatus.INSTALLING: [
        InstallationStatus.INSTALLING,  # phase detail update
        InstallationStatus.REBOOTING,
        InstallationStatus.FAILED,
    ],
    InstallationStatus.REBOOTING: [
        InstallationStatus.REBOOTING,  # phase detail update
        InstallationStatus.VERIFYING_GUEST,
        InstallationStatus.FAILED,
    ],
    InstallationStatus.VERIFYING_GUEST: [
        InstallationStatus.VERIFYING_GUEST,  # phase detail update
        InstallationStatus.READY,
        InstallationStatus.FAILED,
    ],
    # Terminal states – no outgoing transitions
    InstallationStatus.READY: [],
    InstallationStatus.FAILED: [],
}

# Non-terminal statuses that can be recovered on restart
RESUMABLE_STATUSES = {
    InstallationStatus.INSTALLATION_PENDING,
    InstallationStatus.INSTALLER_BOOTING,
    InstallationStatus.INSTALLING,
    InstallationStatus.REBOOTING,
    InstallationStatus.VERIFYING_GUEST,
}

# CDROM eject patterns that Ubuntu's casper/subiquity writes to vmware.log
_CDROM_EJECT_PATTERNS = [
    re.compile(r"CDROM.*[Ee]ject", re.IGNORECASE),
    re.compile(r"msg.*cdrom.*disconnect", re.IGNORECASE),
    re.compile(r"CD-ROM.*removed", re.IGNORECASE),
]

# VM power-off patterns in vmware.log
_POWEROFF_PATTERNS = [
    re.compile(r"Power off", re.IGNORECASE),
    re.compile(r"Powering off", re.IGNORECASE),
    re.compile(r"VM Stopped", re.IGNORECASE),
]

# Poll interval for vmrun list / vmware.log checks
_POLL_INTERVAL_SECONDS = 5


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _get_vmx_mac_address(vmx_path: str) -> Optional[str]:
    """Extract ethernet0.generatedAddress or ethernet0.address from a .vmx file."""
    try:
        content = Path(vmx_path).read_text(encoding="utf-8", errors="replace")
        for key in ("ethernet0.generatedAddress", "ethernet0.address"):
            m = re.search(rf'^{re.escape(key)}\s*=\s*"([0-9a-fA-F:]+)"', content, re.MULTILINE | re.IGNORECASE)
            if m:
                return m.group(1).strip().lower()
    except OSError:
        pass
    return None


def _get_vmx_network_mode(vmx_path: str) -> Optional[str]:
    """Extract ethernet0.connectionType (e.g. 'nat', 'bridged', 'hostonly') from a .vmx file."""
    try:
        content = Path(vmx_path).read_text(encoding="utf-8", errors="replace")
        m = re.search(
            r'^ethernet0\.connectionType\s*=\s*"([^"]+)"',
            content,
            re.MULTILINE | re.IGNORECASE,
        )
        if m:
            return m.group(1).strip().lower()
    except OSError:
        pass
    return None


def _get_vmware_dhcp_lease_files() -> list[Path]:
    """
    Resolve VMware Workstation DHCP lease files dynamically from %ProgramData%
    on Windows (falling back to ALLUSERSPROFILE or C:\\ProgramData) and standard
    Linux paths, without hardcoding C:\\ProgramData.
    """
    candidates: list[Path] = []
    if os.name == "nt":
        program_data = Path(
            os.environ.get("ProgramData")
            or os.environ.get("ALLUSERSPROFILE")
            or r"C:\ProgramData"
        )
        candidates.extend([
            program_data / "VMware" / "vmnetdhcp.leases",
            program_data / "VMware" / "vmnet8" / "dhcpd" / "dhcpd.leases",
        ])
    else:
        candidates.extend([
            Path("/etc/vmware/vmnet8/dhcpd/dhcpd.leases"),
            Path("/etc/vmware/vmnet1/dhcpd/dhcpd.leases"),
        ])
    return candidates


def _lookup_ip_from_vmware_dhcp_leases(
    mac_address: str,
    min_start_utc: Optional[str] = None,
) -> Optional[str]:
    """
    Correlate a VM MAC address with VMware Workstation NAT/Host-only DHCP leases
    (%ProgramData%\\VMware\\vmnetdhcp.leases on Windows or /etc/vmware/*/dhcpd/dhcpd.leases on Linux).
    Picks the lease with the latest `starts` timestamp (optionally >= min_start_utc).
    """
    mac_norm = mac_address.strip().lower().replace("-", ":")
    candidate_files = _get_vmware_dhcp_lease_files()
    lease_block_re = re.compile(
        r"lease\s+(\d+\.\d+\.\d+\.\d+)\s*\{(.*?)\}",
        re.DOTALL | re.IGNORECASE,
    )
    hw_re = re.compile(r"hardware\s+ethernet\s+([0-9a-fA-F:]+)\s*;", re.IGNORECASE)
    starts_re = re.compile(r"starts\s+\d+\s+(\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2})\s*;", re.IGNORECASE)
    ends_re = re.compile(r"ends\s+\d+\s+(\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2})\s*;", re.IGNORECASE)
    from datetime import datetime, timezone
    now_utc_str = datetime.now(timezone.utc).strftime("%Y/%m/%d %H:%M:%S")

    best_ip: Optional[str] = None
    best_ts: str = ""
    for lease_file in candidate_files:
        try:
            if not lease_file.exists():
                continue
            text = lease_file.read_text(encoding="utf-8", errors="replace")
            for ip_addr, body in lease_block_re.findall(text):
                if "binding state abandoned" in body.lower():
                    continue
                hw = hw_re.search(body)
                if not hw or hw.group(1).strip().lower() != mac_norm:
                    continue
                sm = starts_re.search(body)
                ts = sm.group(1) if sm else ""
                if min_start_utc and ts and ts < min_start_utc:
                    continue
                em = ends_re.search(body)
                if em and em.group(1) < now_utc_str:
                    continue
                if ts >= best_ts:
                    best_ts = ts
                    best_ip = ip_addr.strip()
        except OSError:
            continue
    return best_ip


async def _lookup_ip_from_arp_table(mac_address: str) -> Optional[str]:
    """
    Correlate a VM's exact MAC address with the host ARP/neighbor cache.
    Ignores incomplete, broadcast, multicast, or non-IPv4 entries.
    """
    import subprocess

    mac_colon = mac_address.strip().lower().replace("-", ":")
    mac_dash = mac_colon.replace(":", "-")
    mac_token_re = re.compile(
        rf"(?<![0-9a-f]){re.escape(mac_colon)}|{re.escape(mac_dash)}(?![0-9a-f])",
        re.IGNORECASE,
    )

    def _query_arp() -> Optional[str]:
        try:
            proc = subprocess.run(
                ["arp", "-a"],
                capture_output=True,
                text=True,
                timeout=5,
                shell=False,
            )
            for line in proc.stdout.splitlines():
                lower = line.lower()
                if "incomplete" in lower or "ff-ff-ff-ff-ff-ff" in lower or "ff:ff:ff:ff:ff:ff" in lower:
                    continue
                if mac_token_re.search(lower):
                    m = re.search(r"\b(\d+\.\d+\.\d+\.\d+)\b", line)
                    if m:
                        candidate_ip = m.group(1)
                        # Reject multicast/broadcast/APIPA
                        first_octet = int(candidate_ip.split(".")[0])
                        if first_octet >= 224 or candidate_ip.startswith("169.254."):
                            continue
                        return candidate_ip
        except Exception as exc:
            logger.debug("[orchestrator] ARP lookup failed: %s", exc)
        return None

    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(None, _query_arp)


async def _populate_bridged_arp_cache(port: int = 22) -> None:
    """
    Actively probe local RFC1918 /24 LAN subnets on TCP `port` so the OS ARP cache
    learns the MAC->IP mapping of newly booted Bridged guests that have not yet
    communicated with the host. Never selects an IP directly; caller must still
    match the exact VM MAC address via `_lookup_ip_from_arp_table`.
    """
    import concurrent.futures
    import ipaddress

    def _sweep() -> None:
        prefixes: set[str] = set()
        try:
            hostname = socket.gethostname()
            for info in socket.getaddrinfo(hostname, None, socket.AF_INET):
                ip_str = info[4][0]
                try:
                    ip_obj = ipaddress.ip_address(ip_str)
                    if ip_obj.is_private and not ip_obj.is_loopback and not ip_obj.is_link_local:
                        parts = ip_str.split(".")
                        if len(parts) == 4:
                            prefixes.add(".".join(parts[:3]))
                except ValueError:
                    continue
        except Exception:
            return

        if not prefixes:
            return

        targets = [f"{prefix}.{i}" for prefix in sorted(prefixes)[:3] for i in range(1, 255)]

        def _probe_one(target_ip: str) -> None:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.15)
            try:
                sock.connect_ex((target_ip, port))
            except OSError:
                pass
            finally:
                try:
                    sock.close()
                except OSError:
                    pass

        with concurrent.futures.ThreadPoolExecutor(max_workers=64) as pool:
            list(pool.map(_probe_one, targets))

    loop = asyncio.get_running_loop()
    await loop.run_in_executor(None, _sweep)


def _get_vmware_log_path(vmx_path: str) -> Path:
    """Return <vm_dir>/vmware.log path for the given VMX file."""
    return Path(vmx_path).parent / "vmware.log"


def _get_vmdk_path(vmx_path: str) -> Optional[Path]:
    """
    Parse the VMX to locate the first attached .vmdk file.
    Returns None if not found or on read error.
    """
    try:
        content = Path(vmx_path).read_text(encoding="utf-8", errors="replace")
        for line in content.splitlines():
            stripped = line.strip()
            if re.match(r"scsi0:0\.fileName\s*=", stripped, re.IGNORECASE):
                match = re.search(r'=\s*"(.+?)"', stripped)
                if match:
                    vmdk_name = match.group(1)
                    candidate = Path(vmx_path).parent / vmdk_name
                    if candidate.exists():
                        return candidate
    except OSError:
        pass
    return None


def _vmdk_size(vmx_path: str) -> int:
    """Return combined size of all VMDK-related files in the VM directory, in bytes."""
    try:
        vm_dir = Path(vmx_path).parent
        total = 0
        for f in vm_dir.iterdir():
            if f.suffix.lower() in (".vmdk", ".flat"):
                try:
                    total += f.stat().st_size
                except OSError:
                    pass
        return total
    except OSError:
        return 0


async def _tail_vmware_log(
    vmx_path: str,
    patterns: list,
    timeout: float,
    poll_interval: float = _POLL_INTERVAL_SECONDS,
) -> bool:
    """
    Polls vmware.log for any matching pattern lines.
    Returns True if a match is found within timeout, False on timeout.
    Uses asyncio.wait_for so callers can combine with other conditions.
    """
    log_path = _get_vmware_log_path(vmx_path)
    seen_offset = 0

    async def _poll() -> bool:
        nonlocal seen_offset
        while True:
            try:
                if log_path.exists():
                    text = log_path.read_text(encoding="utf-8", errors="replace")
                    new_text = text[seen_offset:]
                    seen_offset = len(text)
                    for line in new_text.splitlines():
                        for pat in patterns:
                            if pat.search(line):
                                logger.debug(
                                    "[orchestrator] vmware.log matched pattern '%s' in line: %s",
                                    pat.pattern, line.strip()
                                )
                                return True
            except OSError:
                pass
            await asyncio.sleep(poll_interval)

    try:
        return await asyncio.wait_for(_poll(), timeout=timeout)
    except asyncio.TimeoutError:
        return False


async def _wait_for_vm_in_vmrun_list(
    driver: "BaseHypervisorDriver",
    vmx_path: str,
    timeout: float,
    should_appear: bool = True,
    poll_interval: float = _POLL_INTERVAL_SECONDS,
) -> bool:
    """
    Polls vmrun list until the VMX appears (should_appear=True) or disappears.
    Returns True if the condition is met within timeout.
    """
    vmx_norm = str(Path(vmx_path)).lower().replace("\\", "/")

    async def _poll() -> bool:
        while True:
            try:
                running = await driver.list_running_vms()
                is_running = any(
                    str(Path(p)).lower().replace("\\", "/") == vmx_norm
                    for p in running
                )
                if is_running == should_appear:
                    return True
            except Exception as exc:
                logger.debug("[orchestrator] vmrun list error (non-fatal): %s", exc)
            await asyncio.sleep(poll_interval)

    try:
        return await asyncio.wait_for(_poll(), timeout=timeout)
    except asyncio.TimeoutError:
        return False


async def _wait_for_vmdk_growth(
    vmx_path: str,
    baseline_size: int,
    timeout: float,
    poll_interval: float = _POLL_INTERVAL_SECONDS,
) -> bool:
    """Wait until VMDK files grow beyond baseline_size (indicates installer writing data)."""
    async def _poll() -> bool:
        while True:
            current = _vmdk_size(vmx_path)
            if current > baseline_size:
                return True
            await asyncio.sleep(poll_interval)

    try:
        return await asyncio.wait_for(_poll(), timeout=timeout)
    except asyncio.TimeoutError:
        return False


async def _wait_tcp_port(
    host: str,
    port: int,
    timeout: float,
    poll_interval: float = _POLL_INTERVAL_SECONDS,
) -> bool:
    """Poll TCP port until connectable or timeout."""
    async def _poll() -> bool:
        while True:
            try:
                _, writer = await asyncio.wait_for(
                    asyncio.open_connection(host, port),
                    timeout=5.0,
                )
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
                return True
            except (ConnectionRefusedError, OSError, asyncio.TimeoutError):
                pass
            await asyncio.sleep(poll_interval)

    try:
        return await asyncio.wait_for(_poll(), timeout=timeout)
    except asyncio.TimeoutError:
        return False


# ---------------------------------------------------------------------------
# State transition helper
# ---------------------------------------------------------------------------

def _transition(
    db: Session,
    record: VMInstallationRecord,
    new_status: str,
    phase_detail: Optional[str] = None,
    error_message: Optional[str] = None,
) -> None:
    """
    Validates and applies a state transition to VMInstallationRecord.
    If new_status == current status, only phase_detail / error_message are updated (no transition check).
    Commits to DB immediately.
    Raises RuntimeError on invalid forward transition.
    """
    from datetime import datetime, timezone

    current = record.status

    if new_status != current:
        allowed = _VALID_TRANSITIONS.get(current, [])
        if new_status not in allowed:
            raise RuntimeError(
                f"Invalid installation state transition: {current} → {new_status} "
                f"(allowed: {allowed})"
            )
        record.status = new_status
        logger.info(
            "[orchestrator] VM %s installation: %s → %s | %s",
            record.vm_id, current, new_status, phase_detail or ""
        )
    else:
        # Same-state phase detail update — no transition validation needed
        logger.debug(
            "[orchestrator] VM %s phase update (%s): %s",
            record.vm_id, current, phase_detail or ""
        )

    if phase_detail is not None:
        record.phase_detail = phase_detail
    if error_message is not None:
        record.error_message = error_message
    # Set completed_at for terminal states
    if new_status in (InstallationStatus.READY, InstallationStatus.FAILED):
        record.completed_at = datetime.now(timezone.utc)
    db.commit()


# ---------------------------------------------------------------------------
# Main Orchestrator Class
# ---------------------------------------------------------------------------

class InstallationOrchestrator:
    """
    Drives a single VM through the Ubuntu Autoinstall state machine.
    One instance per process; `run_installation(vm_id)` is an async coroutine
    that should be wrapped in `asyncio.create_task(...)`.
    """

    def __init__(self, driver: "BaseHypervisorDriver"):
        self._driver = driver

    async def run_installation(self, vm_id: int) -> None:
        """
        Full 7-state machine for one VM ID.
        On any exception: transitions to FAILED with error_message, then re-raises
        so the caller (worker registry) can clean up its task slot.
        """
        logger.info("[orchestrator] Starting installation for VM %d", vm_id)
        db: Session = SessionLocal()
        try:
            await self._run(db, vm_id)
        except Exception as exc:
            logger.error(
                "[orchestrator] VM %d installation FAILED: %s", vm_id, exc, exc_info=True
            )
            # Best-effort: mark FAILED in DB if not already terminal
            try:
                record = db.query(VMInstallationRecord).filter_by(vm_id=vm_id).first()
                if record and record.status not in (
                    InstallationStatus.READY, InstallationStatus.FAILED
                ):
                    record.status = InstallationStatus.FAILED
                    record.error_message = str(exc)[:2000]
                    record.phase_detail = "Installation failed – see error_message"
                    db.commit()
            except Exception as db_exc:
                logger.warning("[orchestrator] Could not persist FAILED status: %s", db_exc)
            raise
        finally:
            db.close()

    async def _run(self, db: Session, vm_id: int) -> None:
        # ------------------------------------------------------------------ #
        # 1. Load record and validate resumable state                          #
        # ------------------------------------------------------------------ #
        record: Optional[VMInstallationRecord] = (
            db.query(VMInstallationRecord).filter_by(vm_id=vm_id).first()
        )
        if not record:
            raise RuntimeError(f"No VMInstallationRecord found for VM {vm_id}")

        if record.status in (InstallationStatus.READY, InstallationStatus.FAILED):
            logger.info(
                "[orchestrator] VM %d is already in terminal state %s — skipping",
                vm_id, record.status
            )
            return

        vm: Optional[VMRecord] = VMRepository.get_by_id(db, vm_id)
        if not vm:
            raise RuntimeError(f"VMRecord not found for VM {vm_id}")

        vmx_path = vm.vmx_path
        boot_iso_path = record.boot_iso_path
        seed_iso_path_str = record.seed_iso_path
        is_image_provision = boot_iso_path is None and vm.source_image_id is not None

        if not vmx_path or not Path(vmx_path).exists():
            raise RuntimeError(f"VMX file not found: {vmx_path}")
        if boot_iso_path and not Path(boot_iso_path).exists():
            raise RuntimeError(f"Boot ISO not found: {boot_iso_path}")

        # ------------------------------------------------------------------ #
        # 2. INSTALLATION_PENDING → INSTALLER_BOOTING: start VM headlessly    #
        # ------------------------------------------------------------------ #
        if record.status == InstallationStatus.INSTALLATION_PENDING:
            from app.core.exceptions import VMAlreadyRunningError

            boot_detail = (
                "Starting VM headlessly from Golden Image"
                if is_image_provision
                else "Starting VM headlessly with Autoinstall boot media"
            )
            _transition(db, record, InstallationStatus.INSTALLER_BOOTING, phase_detail=boot_detail)
            try:
                async with vm_lock_manager.acquire(vm_id):
                    try:
                        await self._driver.start(vmx_path, gui=False)
                    except VMAlreadyRunningError:
                        logger.info("[orchestrator] VM %d is already running; attaching to installer.", vm_id)
                # Update VMRecord status
                VMRepository.update_status(db, vm_id, VMStatus.RUNNING.value)
                db.commit()
            except Exception as exc:
                raise RuntimeError(f"Failed to start VM {vm_id}: {exc}") from exc

        # ------------------------------------------------------------------ #
        # 3. INSTALLER_BOOTING → INSTALLING: wait for VM to appear in vmrun   #
        #    list                                                             #
        # ------------------------------------------------------------------ #
        if record.status == InstallationStatus.INSTALLER_BOOTING:
            # Update phase detail only (no state change yet)
            record.phase_detail = "Waiting for hypervisor to confirm VM is running"
            db.commit()

            appeared = await _wait_for_vm_in_vmrun_list(
                self._driver, vmx_path,
                timeout=settings.AUTOINSTALL_BOOT_TIMEOUT_SECONDS,
                should_appear=True,
            )
            if not appeared:
                raise RuntimeError(
                    f"VM {vm_id} did not appear in vmrun list within "
                    f"{settings.AUTOINSTALL_BOOT_TIMEOUT_SECONDS}s"
                )

            if is_image_provision:
                record.clone_post_boot_bytes = _vmdk_size(vmx_path)
                db.commit()
                _transition(
                    db,
                    record,
                    InstallationStatus.VERIFYING_GUEST,
                    phase_detail="VM booted from Golden Image – waiting for cloud-init and SSH",
                )
            else:
                _transition(
                    db,
                    record,
                    InstallationStatus.INSTALLING,
                    phase_detail="Ubuntu installer is active – waiting for installation to complete",
                )

        # ------------------------------------------------------------------ #
        # 4. INSTALLING: wait for installer completion                         #
        #    Must wait until the VM actually leaves vmrun list (clean        #
        #    shutdown via `shutdown: poweroff`) so vmware-vmx.exe exits and  #
        #    reloads the updated HDD-first VMX on next boot.                 #
        #    Also require VMDK growth > baseline (or CDROM eject in log) so  #
        #    an unexpected early power-off is never treated as success.      #
        # ------------------------------------------------------------------ #
        if record.status == InstallationStatus.INSTALLING:
            # Update phase detail only (no state change yet)
            record.phase_detail = "Waiting for Ubuntu Autoinstall to complete (up to 30 min)"
            db.commit()

            baseline_vmdk_size = _vmdk_size(vmx_path)

            vm_stopped = await _wait_for_vm_in_vmrun_list(
                self._driver, vmx_path,
                timeout=settings.AUTOINSTALL_INSTALL_TIMEOUT_SECONDS,
                should_appear=False,
            )
            if not vm_stopped:
                raise RuntimeError(
                    f"VM {vm_id} installation did not complete within "
                    f"{settings.AUTOINSTALL_INSTALL_TIMEOUT_SECONDS}s"
                )

            # Check deterministic installation activity: VMDK growth or CDROM eject in vmware.log
            current_vmdk_size = _vmdk_size(vmx_path)
            cdrom_ejected = await _tail_vmware_log(
                vmx_path, _CDROM_EJECT_PATTERNS, timeout=0.1, poll_interval=0.05
            )
            if current_vmdk_size <= baseline_vmdk_size and not cdrom_ejected:
                raise RuntimeError(
                    f"VM {vm_id} powered off unexpectedly before installation activity was observed"
                )

            # Transition to REBOOTING
            _transition(db, record, InstallationStatus.REBOOTING,
                        phase_detail="Installation complete – updating VMX and preparing post-install boot")

        # ------------------------------------------------------------------ #
        # 5. REBOOTING: acquire VM lock, update VMX (remove ISOs, set boot     #
        #    order to hdd), clean seed ISO, then wait for/start HDD boot       #
        # ------------------------------------------------------------------ #
        if record.status == InstallationStatus.REBOOTING:
            _transition(db, record, InstallationStatus.REBOOTING,
                        phase_detail="Reconfiguring VMX: removing installation media, switching boot order to HDD")

            async with vm_lock_manager.acquire(vm_id):
                # Wait for VMware .lck files to disappear so vmware-vmx.exe cannot
                # overwrite our .vmx edits during its final process teardown.
                await self._wait_for_vmx_unlocked(vmx_path, timeout=20.0)

                # 5a. Update VMX – disconnect both CD/DVD drives, boot from HDD
                await self._update_vmx_post_install(vmx_path)

                # 5b. Secure cleanup of seed ISO (not the shared cached boot ISO)
                if seed_iso_path_str:
                    await self._cleanup_seed_iso_safe(seed_iso_path_str, db, record)

                # 5c. Ensure VM is running (start fresh from HDD)
                await self._ensure_vm_running_post_install(vmx_path, vm_id, db)

            _transition(db, record, InstallationStatus.VERIFYING_GUEST,
                        phase_detail="VM is booting from HDD – verifying SSH availability")

        # ------------------------------------------------------------------ #
        # 6. VERIFYING_GUEST: dynamically resolve guest IP + probe TCP 22,   #
        #    test SSH auth, verify guest completion marker, trust host key   #
        # ------------------------------------------------------------------ #
        if record.status == InstallationStatus.VERIFYING_GUEST:
            from datetime import timezone

            # Use record.created_at (not datetime.now) so backend restart recovery during
            # VERIFYING_GUEST still finds the guest's DHCP lease from this installation.
            created_utc = (
                record.created_at.replace(tzinfo=timezone.utc)
                if record.created_at.tzinfo is None
                else record.created_at.astimezone(timezone.utc)
            )
            verify_start_utc = created_utc.strftime("%Y/%m/%d %H:%M:%S")
            _transition(db, record, InstallationStatus.VERIFYING_GUEST,
                        phase_detail="Discovering guest IP and waiting for SSH daemon on port 22")

            host, port = await self._wait_for_guest_ssh_port(
                vm_id, db,
                timeout=settings.AUTOINSTALL_VERIFY_TIMEOUT_SECONDS,
                min_lease_utc=verify_start_utc,
            )

            _transition(db, record, InstallationStatus.VERIFYING_GUEST,
                        phase_detail=f"TCP port {host}:{port} open – trusting host key and authenticating via SSH")

            # Trust host key first through existing audited per-VM workflow
            await self._trust_host_key_safe(vm_id, host, db)

            # SSH authentication test (strictly validates against known_hosts)
            await self._verify_ssh_auth(vm_id, host, port, db)

            # Verify deterministic guest-side completion marker / cloud-init identity
            if is_image_provision:
                await self._verify_cloud_init_guest(vm_id, host, port, db, record)
                record.clone_ready_bytes = _vmdk_size(vmx_path)
                db.commit()
            else:
                await self._verify_guest_marker(vm_id, host, port, db)

            # Persist discovered host IP on VMCredentialRecord if host_override is unset
            # so TerminalService WebSocket & ssh/test work even without open-vm-tools.
            from app.repositories.credential_repo import CredentialRepository
            cred = CredentialRepository.get_by_vm_id(db, vm_id)
            if cred and not cred.host_override:
                cred.host_override = host
                db.commit()

            _transition(db, record, InstallationStatus.READY,
                        phase_detail=f"Ubuntu Server installation complete. SSH: {record.username}@{host}:{port}")

            # Mark VM as running in DB
            VMRepository.update_status(db, vm_id, VMStatus.RUNNING.value)
            db.commit()

            # Detach ide1:0 & clean up seed.iso AFTER cloud-init completion and READY transition
            if is_image_provision and seed_iso_path_str:
                await self._cleanup_seed_iso_safe(seed_iso_path_str, db, record, vmx_path=vmx_path)

            logger.info(
                "[orchestrator] VM %d installation READY. SSH: %s@%s:%s",
                vm_id, record.username, host, port
            )

    # ---------------------------------------------------------------------- #
    # Internal helpers                                                         #
    # ---------------------------------------------------------------------- #

    async def _wait_for_vmx_unlocked(self, vmx_path: str, timeout: float = 20.0) -> None:
        """Wait until VMware's .lck lock files/dirs are cleared after VM power-off."""
        vmx_lck = Path(f"{vmx_path}.lck")
        deadline = asyncio.get_running_loop().time() + timeout
        while asyncio.get_running_loop().time() < deadline:
            if not vmx_lck.exists():
                return
            await asyncio.sleep(0.5)
        logger.warning("[orchestrator] VMX lock still present after %.1fs: %s", timeout, vmx_lck)

    async def _wait_for_guest_ssh_port(
        self,
        vm_id: int,
        db: Session,
        timeout: Optional[float] = None,
        poll_interval: float = _POLL_INTERVAL_SECONDS,
        min_lease_utc: Optional[str] = None,
    ) -> tuple[str, int]:
        """
        Dynamically re-resolves the guest IP on each iteration and probes TCP port 22,
        avoiding stale DHCP leases from the installer phase.
        """
        effective_timeout = timeout if timeout is not None else settings.AUTOINSTALL_VERIFY_TIMEOUT_SECONDS
        last_resolve_exc: Optional[RuntimeError] = None
        last_host: Optional[str] = None
        last_port: int = 22
        ip_resolved = False

        async def _poll() -> tuple[str, int]:
            nonlocal last_resolve_exc, last_host, last_port, ip_resolved
            while True:
                try:
                    host, port = await self._resolve_guest_host(
                        vm_id, db,
                        timeout=min(10.0, effective_timeout),
                        poll_interval=1.0,
                        min_lease_utc=min_lease_utc,
                    )
                    ip_resolved = True
                    last_host = host
                    last_port = port
                    last_resolve_exc = None
                    try:
                        _, writer = await asyncio.wait_for(
                            asyncio.open_connection(host, port),
                            timeout=3.0,
                        )
                        writer.close()
                        try:
                            await writer.wait_closed()
                        except Exception:
                            pass
                        return host, port
                    except (ConnectionRefusedError, OSError, asyncio.TimeoutError):
                        pass
                except RuntimeError as exc:
                    # IP not yet available in this iteration; preserve reason and keep polling
                    last_resolve_exc = exc
                await asyncio.sleep(poll_interval)

        try:
            return await asyncio.wait_for(_poll(), timeout=effective_timeout)
        except asyncio.TimeoutError:
            if not ip_resolved and last_resolve_exc is not None:
                if isinstance(last_resolve_exc, ProvisioningDiagnosticError):
                    msg = re.sub(
                        r"within [0-9.]+s",
                        f"within {effective_timeout}s",
                        last_resolve_exc.message,
                    )
                    raise ProvisioningDiagnosticError(last_resolve_exc.code, msg) from last_resolve_exc
                raise last_resolve_exc
            raise ProvisioningDiagnosticError(
                "SSH_PORT_UNREACHABLE",
                f"VM {vm_id}: guest IP {last_host or 'unknown'} discovered, but SSH TCP port {last_port} "
                f"was not reachable within {effective_timeout}s.",
            )

    async def _update_vmx_post_install(self, vmx_path: str) -> None:
        """Remove ISO attachments and set boot order to hdd,cdrom in VMX."""
        from app.drivers.vmx_generator import update_vmx_boot_and_media

        loop = asyncio.get_event_loop()

        def _do_update():
            path = Path(vmx_path)
            content = path.read_text(encoding="utf-8")
            updated = update_vmx_boot_and_media(
                content,
                iso_path="",           # empty string → present=FALSE
                iso_connected=False,
                seed_iso_path="",      # empty string → present=FALSE
                seed_connected=False,
                boot_order="hdd,cdrom",
            )
            path.write_text(updated, encoding="utf-8")
            logger.info("[orchestrator] VMX updated for post-install boot: %s", vmx_path)

        await loop.run_in_executor(None, _do_update)

    async def _is_vm_running_in_vmware(self, vmx_path: str) -> bool:
        """Confirm via both get_vm_status and list_running_vms whether VMX is running."""
        status = await self._driver.get_vm_status(vmx_path)
        if status != VMStatus.STOPPED:
            return True
        try:
            running = await self._driver.list_running_vms()
            canonical = str(Path(vmx_path).resolve()).lower()
            return any(str(Path(p).resolve()).lower() == canonical for p in running)
        except Exception:
            return status != VMStatus.STOPPED

    async def _cleanup_seed_iso_safe(
        self,
        seed_iso_path_str: str,
        db: Session,
        record: VMInstallationRecord,
        *,
        vmx_path: Optional[str] = None,
    ) -> None:
        """
        Safely clean up seed ISO while respecting VMware Windows file locks:
        - Validates seed_path is inside ALLOWED_VM_DIRECTORIES and the VM's own directory.
        - While owning VM is running: disconnects ide1:0 once and tries at most once
          (never repeatedly retrying while running). On lock failure, persists
          seed_cleanup_pending=True without failing a READY VM.
        - When VM is fully stopped: detaches seed ISO from .vmx if still referenced,
          retries a small bounded number of times (3x) for Windows handle release,
          clears pending state on success, and records SEED_ISO_CLEANUP audit entry.
        """
        from app.core.security import is_path_within_allowed
        from app.drivers.vmx_generator import update_vmx_boot_and_media
        from app.models.domain import AuditStatus
        from app.repositories.audit_repo import AuditRepository

        seed_path = Path(seed_iso_path_str).resolve()
        if vmx_path:
            if not is_path_within_allowed(seed_path, settings.ALLOWED_VM_DIRECTORIES):
                logger.warning("[orchestrator] Refusing seed ISO cleanup outside allowed dirs: %s", seed_path)
                return
            vm_dir = Path(vmx_path).resolve().parent
            if not seed_path.is_relative_to(vm_dir):
                logger.warning(
                    "[orchestrator] Refusing seed ISO cleanup outside VM directory (%s): %s",
                    vm_dir,
                    seed_path,
                )
                return

        is_running = await self._is_vm_running_in_vmware(vmx_path) if vmx_path else False
        loop = asyncio.get_running_loop()

        if is_running and vmx_path:
            try:
                await self._driver.disconnect_device(vmx_path, "ide1:0")
            except Exception as exc:
                logger.debug("[orchestrator] disconnect_device('ide1:0') for %s: %s", vmx_path, exc)
            max_attempts = 1  # Never repeatedly retry while VM is running
        else:
            if vmx_path and Path(vmx_path).exists():
                await self._wait_for_vmx_unlocked(vmx_path, timeout=5.0)
                try:
                    vmx_text = Path(vmx_path).read_text(encoding="utf-8", errors="replace")
                    if "seed.iso" in vmx_text.lower():
                        updated = update_vmx_boot_and_media(
                            vmx_text,
                            iso_path="",
                            iso_connected=False,
                            seed_iso_path="",
                            seed_connected=False,
                            boot_order="hdd,cdrom",
                        )
                        Path(vmx_path).write_text(updated, encoding="utf-8")
                except Exception as exc:
                    logger.debug("[orchestrator] VMX seed detach before cleanup skipped: %s", exc)
            max_attempts = 3  # Bounded retries for Windows handle release after stop

        last_exc: Optional[Exception] = None
        for attempt in range(max_attempts):
            try:
                await loop.run_in_executor(
                    None,
                    SeedISOBuilder().cleanup_seed_iso,
                    seed_path,
                )
                record.seed_iso_path = None
                record.seed_cleanup_pending = False
                record.seed_cleanup_error = None
                db.commit()
                AuditRepository.create_entry(
                    db=db,
                    action="SEED_ISO_CLEANUP",
                    vm_id=record.vm_id,
                    vmx_path=vmx_path,
                    status=AuditStatus.SUCCESS,
                    details=f"Removed seed ISO {seed_path.name}",
                )
                logger.info("[orchestrator] Seed ISO cleaned up: %s", seed_iso_path_str)
                return
            except Exception as exc:
                last_exc = exc
                if attempt < max_attempts - 1:
                    await asyncio.sleep(0.4)

        record.seed_cleanup_pending = True
        record.seed_cleanup_error = str(last_exc)[:500] if last_exc else "Unknown cleanup error"
        db.commit()
        try:
            AuditRepository.create_entry(
                db=db,
                action="SEED_ISO_CLEANUP",
                vm_id=record.vm_id,
                vmx_path=vmx_path,
                status=AuditStatus.FAILED,
                error_message=record.seed_cleanup_error,
                details="Deferred seed ISO cleanup (seed_cleanup_pending=True)",
            )
        except Exception:
            pass
        logger.warning(
            "[orchestrator] Seed ISO cleanup deferred (seed_cleanup_pending=True) for %s: %s",
            seed_iso_path_str,
            last_exc,
        )

    async def cleanup_pending_seed_iso(self, vm_id: int, *, db: Optional[Session] = None) -> bool:
        """
        Retry deferred seed ISO cleanup ONLY when VMware confirms the VM is fully stopped.
        Never attempts deletion while the owning VM is running.
        """
        owns_db = db is None
        sess = db or SessionLocal()
        try:
            record = sess.query(VMInstallationRecord).filter_by(vm_id=vm_id).first()
            if not record or not record.seed_cleanup_pending or not record.seed_iso_path:
                return True
            vm = VMRepository.get_by_id(sess, vm_id)
            if not vm or not vm.vmx_path:
                return False
            if await self._is_vm_running_in_vmware(vm.vmx_path):
                logger.info(
                    "[orchestrator] Skipping deferred seed ISO cleanup for running VM %d; keeping pending.",
                    vm_id,
                )
                return False
            await self._cleanup_seed_iso_safe(record.seed_iso_path, sess, record, vmx_path=vm.vmx_path)
            return not record.seed_cleanup_pending
        finally:
            if owns_db:
                sess.close()

    async def _ensure_vm_running_post_install(
        self, vmx_path: str, vm_id: int, db: Session
    ) -> None:
        """
        After install completes and VM has powered off, start it headlessly from HDD.
        """
        # Quick check (2s) in case the VM is already running
        appeared = await _wait_for_vm_in_vmrun_list(
            self._driver, vmx_path,
            timeout=2,
            should_appear=True,
            poll_interval=1,
        )
        if appeared:
            logger.info("[orchestrator] VM %d already running post-install", vm_id)
            return

        logger.info("[orchestrator] Starting VM %d headlessly from installed HDD", vm_id)
        try:
            await self._driver.start(vmx_path, gui=False)
            VMRepository.update_status(db, vm_id, VMStatus.RUNNING.value)
            db.commit()
        except Exception as exc:
            raise RuntimeError(f"Failed to start VM {vm_id} for post-install boot: {exc}") from exc

        # Wait for VM to appear in vmrun list
        appeared = await _wait_for_vm_in_vmrun_list(
            self._driver, vmx_path,
            timeout=120,
            should_appear=True,
        )
        if not appeared:
            raise RuntimeError(
                f"VM {vm_id} did not appear in vmrun list after post-install start"
            )

    async def _resolve_guest_host(
        self,
        vm_id: int,
        db: Session,
        timeout: Optional[float] = None,
        poll_interval: float = _POLL_INTERVAL_SECONDS,
        min_lease_utc: Optional[str] = None,
    ) -> tuple[str, int]:
        """
        Resolve guest host IP for SSH verification, polling up to `timeout` seconds.
        Priority per poll iteration:
          1. vmrun getGuestIPAddress (requires open-vm-tools in guest)
          2. Explicit host_override from stored SSH credentials
          3. MAC address correlation in VMware DHCP leases (NAT/host-only)
          4. MAC address correlation in OS ARP table (bridged/NAT fallback)
        """
        from app.repositories.credential_repo import CredentialRepository

        effective_timeout = timeout if timeout is not None else settings.AUTOINSTALL_VERIFY_TIMEOUT_SECONDS
        vm = VMRepository.get_by_id(db, vm_id)
        cred = CredentialRepository.get_by_vm_id(db, vm_id)
        port = cred.port if cred else 22
        mac = _get_vmx_mac_address(vm.vmx_path) if vm else None
        net_mode = _get_vmx_network_mode(vm.vmx_path) if vm else None

        async def _poll_ip() -> tuple[str, int]:
            last_arp_sweep_ts = 0.0
            while True:
                # 1. Explicit host_override
                if cred and cred.host_override:
                    validated = resolve_and_validate_host(cred.host_override)
                    logger.info("[orchestrator] VM %d using credential host_override: %s", vm_id, validated)
                    return validated, port

                # 2. MAC correlation with VMware NAT/Host-only DHCP leases (never applicable to bridged LAN)
                if mac and net_mode != "bridged":
                    lease_ip = _lookup_ip_from_vmware_dhcp_leases(mac, min_start_utc=min_lease_utc)
                    if lease_ip:
                        try:
                            validated = resolve_and_validate_host(lease_ip)
                            logger.info("[orchestrator] VM %d guest IP from DHCP lease (%s): %s", vm_id, mac, validated)
                            return validated, port
                        except Exception as exc:
                            logger.debug("[orchestrator] DHCP lease IP rejected (%s): %s", lease_ip, exc)

                # 3. vmrun getGuestIPAddress (requires open-vm-tools running in guest)
                if vm:
                    try:
                        ip = await self._driver.get_guest_ip(vm.vmx_path)
                        if ip and ip.strip():
                            validated = resolve_and_validate_host(ip.strip())
                            logger.info("[orchestrator] VM %d guest IP from vmrun: %s", vm_id, validated)
                            return validated, port
                    except Exception as exc:
                        logger.debug("[orchestrator] vmrun getGuestIPAddress failed: %s", exc)

                # 4. MAC correlation with ARP/neighbor table (bridged/NAT fallback)
                if mac:
                    arp_ip = await _lookup_ip_from_arp_table(mac)
                    if not arp_ip and net_mode == "bridged":
                        now_mono = asyncio.get_running_loop().time()
                        if now_mono - last_arp_sweep_ts >= 15.0:
                            last_arp_sweep_ts = now_mono
                            await _populate_bridged_arp_cache(port=port)
                            arp_ip = await _lookup_ip_from_arp_table(mac)
                    if arp_ip:
                        try:
                            validated = resolve_and_validate_host(arp_ip)
                            logger.info("[orchestrator] VM %d guest IP from ARP MAC match (%s): %s", vm_id, mac, validated)
                            return validated, port
                        except Exception as exc:
                            logger.debug("[orchestrator] ARP IP rejected (%s): %s", arp_ip, exc)

                await asyncio.sleep(poll_interval)

        try:
            return await asyncio.wait_for(_poll_ip(), timeout=effective_timeout)
        except asyncio.TimeoutError:
            if net_mode == "bridged":
                raise ProvisioningDiagnosticError(
                    "BRIDGED_GUEST_IP_UNAVAILABLE",
                    f"VM {vm_id} (bridged, MAC {mac or 'unknown'}): cannot determine guest IP address within "
                    f"{effective_timeout}s (VMware Tools and host ARP returned no IPv4 entry). "
                    "Bridged LAN/Wi-Fi environments do not use VMware NAT DHCP leases and router/AP MAC filtering "
                    "on Wi-Fi adapters may block bridged DHCP/ARP; use NAT for automated provisioning, "
                    "connect via wired Ethernet, or configure SSH host_override.",
                )
            raise ProvisioningDiagnosticError(
                "GUEST_IP_DISCOVERY_TIMEOUT",
                f"VM {vm_id} ({net_mode or 'unknown'}, MAC {mac or 'unknown'}): cannot determine guest IP address "
                f"within {effective_timeout}s (DHCP lease, VMware Tools, and ARP returned no valid IPv4).",
            )

    async def _verify_ssh_auth(
        self,
        vm_id: int,
        host: str,
        port: int,
        db: Session,
        max_attempts: int = 3,
        retry_delay: float = 3.0,
    ) -> None:
        """
        Attempt SSH authentication using stored encrypted credentials with bounded
        connection retries. Distinguishes SSH connection/timeout failures from
        authentication failures. Raises RuntimeError on failure.
        """
        from app.services.credential_service import CredentialService
        from app.providers.asyncssh_provider import AsyncSSHProvider

        cred_svc = CredentialService(db)
        try:
            decrypted = cred_svc.get_decrypted_credentials(vm_id)
        except Exception as exc:
            raise ProvisioningDiagnosticError(
                "SSH_AUTHENTICATION_FAILED",
                f"SSH credentials missing or unreadable for VM {vm_id}: {exc}",
            ) from exc

        ssh_provider = AsyncSSHProvider()
        last_error: Optional[str] = None
        for attempt in range(1, max_attempts + 1):
            try:
                result = await ssh_provider.test_connection(
                    host=host,
                    port=port,
                    username=decrypted["username"],
                    auth_type=decrypted["auth_type"],
                    secret=decrypted["secret"],
                    passphrase=decrypted.get("passphrase"),
                    timeout=settings.SSH_CONNECT_TIMEOUT_SECONDS,
                )
                if result.success:
                    logger.info(
                        "[orchestrator] VM %d SSH auth verified in %.1f ms (attempt %d/%d)",
                        vm_id, result.latency_ms or 0, attempt, max_attempts,
                    )
                    return

                msg = result.message or "Unknown SSH error"
                lower = msg.lower()
                if any(tok in lower for tok in ("host key", "known_hosts", "not verifiable", "key mismatch")):
                    raise ProvisioningDiagnosticError(
                        "SSH_HOST_KEY_MISMATCH",
                        f"SSH host key verification failed for VM {vm_id} ({host}:{port}): {msg}",
                    )
                is_transient = any(
                    tok in lower
                    for tok in ("timed out", "timeout", "refused", "unreachable", "connection lost", "reset")
                )
                if not is_transient:
                    raise ProvisioningDiagnosticError(
                        "SSH_AUTHENTICATION_FAILED",
                        f"SSH authentication failed for VM {vm_id} ({decrypted['username']}@{host}:{port}): {msg}",
                    )
                last_error = f"SSH connection failed for VM {vm_id} ({host}:{port}): {msg}"
            except RuntimeError:
                raise
            except asyncio.TimeoutError:
                last_error = f"SSH connection timed out for VM {vm_id} ({host}:{port})"
            except (OSError, ConnectionError) as exc:
                last_error = f"SSH connection failed for VM {vm_id} ({host}:{port}): {exc}"
            except Exception as exc:
                raise ProvisioningDiagnosticError(
                    "SSH_AUTHENTICATION_FAILED",
                    f"SSH verification error for VM {vm_id}: {exc}",
                ) from exc

            if attempt < max_attempts:
                logger.info(
                    "[orchestrator] VM %d SSH attempt %d/%d failed (%s); retrying in %.1fs",
                    vm_id, attempt, max_attempts, last_error, retry_delay,
                )
                await asyncio.sleep(retry_delay)

        raise ProvisioningDiagnosticError(
            "SSH_PORT_UNREACHABLE",
            last_error or f"SSH connection failed for VM {vm_id} ({host}:{port})",
        )

    async def _verify_guest_marker(
        self, vm_id: int, host: str, port: int, db: Session
    ) -> None:
        """
        Verify the deterministic guest-side completion marker (/var/lib/vws-autoinstall-complete)
        via SSH command execution.
        """
        import asyncssh
        from app.core.ssh_security import get_known_hosts_file_path
        from app.services.credential_service import CredentialService

        cred_svc = CredentialService(db)
        decrypted = cred_svc.get_decrypted_credentials(vm_id)
        known_hosts_path = get_known_hosts_file_path()

        connect_kwargs: dict = {
            "host": host,
            "port": port,
            "username": decrypted["username"],
            "known_hosts": str(known_hosts_path) if known_hosts_path.exists() else None,
            "connect_timeout": settings.SSH_CONNECT_TIMEOUT_SECONDS,
        }
        if decrypted["auth_type"] == SSHAuthType.PASSWORD:
            connect_kwargs["password"] = decrypted["secret"]
        else:
            key_obj = asyncssh.import_private_key(
                decrypted["secret"],
                passphrase=decrypted.get("passphrase"),
            )
            connect_kwargs["client_keys"] = [key_obj]

        try:
            async with asyncssh.connect(**connect_kwargs) as conn:
                res = await conn.run("cat /var/lib/vws-autoinstall-complete", check=False)
                if res.exit_status != 0 or "VWS_AUTOINSTALL_COMPLETE" not in (res.stdout or ""):
                    raise RuntimeError(
                        f"VM {vm_id}: guest completion marker missing or invalid "
                        f"(exit={res.exit_status})"
                    )
            logger.info("[orchestrator] VM %d guest completion marker verified", vm_id)
        except RuntimeError:
            raise
        except Exception as exc:
            raise RuntimeError(f"VM {vm_id}: failed to verify guest completion marker: {exc}") from exc

    async def _verify_cloud_init_guest(
        self,
        vm_id: int,
        host: str,
        port: int,
        db: Session,
        record: VMInstallationRecord,
    ) -> None:
        """
        Verify Golden Image cloud-init completion, hostname, regenerated machine-id,
        regenerated SSH host keys, completion marker, and absence of builder user.
        """
        import asyncssh
        from app.core.ssh_security import get_known_hosts_file_path
        from app.services.credential_service import CredentialService

        decrypted = CredentialService(db).get_decrypted_credentials(vm_id)
        known_hosts_path = get_known_hosts_file_path()
        connect_kwargs: dict = {
            "host": host,
            "port": port,
            "username": decrypted["username"],
            "known_hosts": str(known_hosts_path),
            "connect_timeout": settings.SSH_CONNECT_TIMEOUT_SECONDS,
        }
        if decrypted["auth_type"] == SSHAuthType.PASSWORD:
            connect_kwargs["password"] = decrypted["secret"]
        else:
            connect_kwargs["client_keys"] = [
                asyncssh.import_private_key(decrypted["secret"], passphrase=decrypted.get("passphrase"))
            ]

        verify_cmd = (
            "cloud-init status --wait >/dev/null 2>&1; "
            "test -f /var/lib/vws-cloud-init-complete && "
            "test ! -f /var/lib/vws-autoinstall-complete && "
            "! id vwsbuilder >/dev/null 2>&1 && "
            'echo "HOST=$(hostname)" && '
            'echo "MID=$(cat /etc/machine-id)" && '
            'echo "KEY=$(cat /etc/ssh/ssh_host_ed25519_key.pub)"'
        )
        try:
            async with asyncssh.connect(**connect_kwargs) as conn:
                res = await conn.run(verify_cmd, check=False)
                if res.exit_status != 0:
                    raise RuntimeError(
                        f"VM {vm_id}: cloud-init verification failed (exit={res.exit_status}): {res.stderr or res.stdout}"
                    )
                kv = dict(line.split("=", 1) for line in (res.stdout or "").splitlines() if "=" in line)
                if kv.get("HOST") != record.hostname:
                    raise RuntimeError(
                        f"VM {vm_id}: hostname mismatch (expected '{record.hostname}', got '{kv.get('HOST')}')"
                    )
                mid = kv.get("MID", "").strip()
                if len(mid) != 32:
                    raise RuntimeError(f"VM {vm_id}: invalid or empty /etc/machine-id ({mid!r})")
                if not kv.get("KEY", "").strip():
                    raise RuntimeError(f"VM {vm_id}: SSH host ed25519 public key was not regenerated")
            logger.info("[orchestrator] VM %d cloud-init verification passed (hostname=%s)", vm_id, record.hostname)
        except RuntimeError:
            raise
        except asyncio.TimeoutError as exc:
            raise ProvisioningDiagnosticError(
                "CLOUD_INIT_TIMEOUT",
                f"VM {vm_id}: cloud-init readiness verification timed out on {host}:{port}.",
            ) from exc
        except Exception as exc:
            if "timed out" in str(exc).lower() or "timeout" in str(exc).lower():
                raise ProvisioningDiagnosticError(
                    "CLOUD_INIT_TIMEOUT",
                    f"VM {vm_id}: cloud-init readiness verification timed out on {host}:{port}: {exc}",
                ) from exc
            raise RuntimeError(f"VM {vm_id}: failed to verify cloud-init initialization: {exc}") from exc

    async def _trust_host_key_safe(self, vm_id: int, host: str, db: Session) -> None:
        """Persist the guest host key to known_hosts using TerminalService's audited workflow."""
        from app.providers.asyncssh_provider import AsyncSSHProvider
        from app.services.credential_service import CredentialService
        from app.services.terminal_service import TerminalService

        try:
            term_svc = TerminalService(
                db=db,
                ssh_provider=AsyncSSHProvider(),
                credential_service=CredentialService(db),
                driver=self._driver,
            )
            await term_svc.trust_host_key(vm_id=vm_id, host=host)
            logger.info("[orchestrator] VM %d host key trusted for %s", vm_id, host)
        except Exception as exc:
            logger.warning(
                "[orchestrator] Host key trust failed for VM %d (%s): %s", vm_id, host, exc
            )
