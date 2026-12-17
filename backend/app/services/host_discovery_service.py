"""
P7.2 — Host Discovery Service
=============================
Read-only host environment discovery for Windows and Linux deployments:
- OS, edition/version, architecture, hostname
- CPU model, physical cores, logical processors, utilization
- Memory total/available/utilization
- Storage volumes (mount, filesystem, capacity, free space)
- VMware Workstation installation, version, executables, and services
- Network adapters (Wi-Fi vs Ethernet vs VMware VMnet)
"""

from __future__ import annotations

import ctypes
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, List, Optional, Tuple

from app.core.config import settings
from app.core.exceptions import HypervisorNotFoundError
from app.core.logging import logger
from app.drivers.detector import locate_vdiskmanager, locate_vmrun
from app.models.domain import (
    HostInventoryResponse,
    NetworkAdapterInfo,
    StorageVolumeInfo,
    VMwareInstallInfo,
    VMwareServiceInfo,
)
from app.services.provisioning_service import get_host_memory_mb

_WINDOWS_VMWARE_SERVICES = [
    ("VMnetDHCP", "VMware DHCP Service"),
    ("VMware NAT Service", "VMware NAT Service"),
    ("VMAuthdService", "VMware Authorization Service"),
]


def _run_subprocess(args: List[str], timeout: int = 5) -> Optional[str]:
    """Run a non-interactive read-only subprocess and return stdout or None."""
    try:
        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=False,
        )
        if proc.returncode == 0:
            return proc.stdout
    except Exception as exc:
        logger.debug("[host_discovery] Command %s failed: %s", args[0] if args else "", exc)
    return None


def _detect_os_info() -> Tuple[str, str, Optional[str], str, str]:
    """Return (os_name, os_version, os_edition, architecture, hostname)."""
    os_name = platform.system() or sys.platform
    os_version = platform.version() or platform.release()
    os_edition: Optional[str] = platform.platform()
    arch = platform.machine() or "unknown"
    hostname = socket.gethostname() or "localhost"

    if sys.platform.startswith("win"):
        try:
            import winreg
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
            ) as key:
                prod, _ = winreg.QueryValueEx(key, "ProductName")
                disp = None
                try:
                    disp, _ = winreg.QueryValueEx(key, "DisplayVersion")
                except OSError:
                    pass
                build = None
                try:
                    build, _ = winreg.QueryValueEx(key, "CurrentBuild")
                except OSError:
                    pass
                os_edition = str(prod)
                if disp and build:
                    os_version = f"{disp} (Build {build})"
                elif build:
                    os_version = f"Build {build}"
        except Exception:
            pass
    else:
        os_release = Path("/etc/os-release")
        if os_release.exists():
            try:
                for line in os_release.read_text(encoding="utf-8", errors="replace").splitlines():
                    if line.startswith("PRETTY_NAME="):
                        os_edition = line.split("=", 1)[1].strip().strip('"')
                    elif line.startswith("VERSION_ID="):
                        os_version = line.split("=", 1)[1].strip().strip('"')
            except OSError:
                pass

    return os_name, os_version, os_edition, arch, hostname


def _detect_cpu_info() -> Tuple[Optional[str], Optional[int], int, Optional[float]]:
    """Return (cpu_model, physical_cores, logical_processors, cpu_utilization_percent)."""
    logical = os.cpu_count() or 1
    model: Optional[str] = platform.processor() or None
    physical: Optional[int] = None
    util: Optional[float] = None

    if sys.platform.startswith("win"):
        try:
            import winreg
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"HARDWARE\DESCRIPTION\System\CentralProcessor\0",
            ) as key:
                val, _ = winreg.QueryValueEx(key, "ProcessorNameString")
                if val:
                    model = str(val).strip()
        except Exception:
            pass
    else:
        cpuinfo = Path("/proc/cpuinfo")
        if cpuinfo.exists():
            try:
                core_ids = set()
                for line in cpuinfo.read_text(encoding="utf-8", errors="replace").splitlines():
                    if line.startswith("model name") and ":" in line and not model:
                        model = line.split(":", 1)[1].strip()
                    elif line.startswith("core id") and ":" in line:
                        core_ids.add(line.split(":", 1)[1].strip())
                if core_ids:
                    physical = len(core_ids)
            except OSError:
                pass

    return model, physical, logical, util


def _detect_storage_volumes() -> List[StorageVolumeInfo]:
    """Enumerate mounted fixed storage volumes without modifying anything."""
    volumes: List[StorageVolumeInfo] = []
    if sys.platform.startswith("win"):
        try:
            bitmask = ctypes.windll.kernel32.GetLogicalDrives()
            for idx in range(26):
                if not (bitmask & (1 << idx)):
                    continue
                drive = f"{chr(65 + idx)}:\\"
                # DRIVE_FIXED == 3
                if ctypes.windll.kernel32.GetDriveTypeW(drive) != 3:
                    continue
                fs_buf = ctypes.create_unicode_buffer(64)
                fs_name: Optional[str] = None
                try:
                    ok = ctypes.windll.kernel32.GetVolumeInformationW(
                        drive, None, 0, None, None, None, fs_buf, len(fs_buf)
                    )
                    if ok and fs_buf.value:
                        fs_name = fs_buf.value
                except Exception:
                    pass
                try:
                    usage = shutil.disk_usage(drive)
                    total_gb = round(usage.total / (1024 ** 3), 2)
                    free_gb = round(usage.free / (1024 ** 3), 2)
                    used_pct = round(((usage.total - usage.free) / usage.total) * 100, 1) if usage.total > 0 else 0.0
                    volumes.append(
                        StorageVolumeInfo(
                            mount=drive,
                            filesystem=fs_name,
                            total_gb=total_gb,
                            free_gb=free_gb,
                            used_percent=used_pct,
                        )
                    )
                except OSError:
                    continue
        except Exception as exc:
            logger.debug("[host_discovery] Windows drive enumeration failed: %s", exc)
    else:
        mounts_file = Path("/proc/mounts")
        seen_mounts: set[str] = set()
        if mounts_file.exists():
            try:
                for line in mounts_file.read_text(encoding="utf-8", errors="replace").splitlines():
                    parts = line.split()
                    if len(parts) < 3:
                        continue
                    dev, mount, fs_type = parts[0], parts[1], parts[2]
                    if not dev.startswith("/dev/") or mount in seen_mounts:
                        continue
                    if fs_type in ("squashfs", "tmpfs", "devtmpfs", "overlay"):
                        continue
                    seen_mounts.add(mount)
                    try:
                        usage = shutil.disk_usage(mount)
                        total_gb = round(usage.total / (1024 ** 3), 2)
                        free_gb = round(usage.free / (1024 ** 3), 2)
                        used_pct = round(((usage.total - usage.free) / usage.total) * 100, 1) if usage.total > 0 else 0.0
                        volumes.append(
                            StorageVolumeInfo(
                                mount=mount,
                                filesystem=fs_type,
                                total_gb=total_gb,
                                free_gb=free_gb,
                                used_percent=used_pct,
                            )
                        )
                    except OSError:
                        continue
            except OSError:
                pass
    return volumes


def _query_windows_service_status(service_name: str) -> str:
    """Query a Windows service status via sc.exe without modifying service state."""
    out = _run_subprocess(["sc", "query", service_name], timeout=5)
    if out is None:
        return "NOT_INSTALLED"
    upper = out.upper()
    if "RUNNING" in upper:
        return "RUNNING"
    if "STOPPED" in upper:
        return "STOPPED"
    return "UNKNOWN"


def _detect_vmware_version(install_dir: Optional[Path]) -> Optional[str]:
    """Attempt read-only VMware Workstation version lookup."""
    if sys.platform.startswith("win"):
        try:
            import winreg
            for reg_path in (
                r"SOFTWARE\WOW6432Node\VMware, Inc.\VMware Workstation",
                r"SOFTWARE\VMware, Inc.\VMware Workstation",
            ):
                try:
                    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, reg_path) as key:
                        ver, _ = winreg.QueryValueEx(key, "ProductVersion")
                        if ver:
                            return str(ver).strip()
                except OSError:
                    continue
        except Exception:
            pass
        if install_dir:
            vmware_exe = install_dir / "vmware.exe"
            if vmware_exe.exists():
                out = _run_subprocess([str(vmware_exe), "-v"], timeout=5)
                if out:
                    return out.strip()
    else:
        out = _run_subprocess(["vmware", "--version"], timeout=5)
        if out:
            return out.strip()
    return None


def _detect_vmware_info() -> VMwareInstallInfo:
    """Detect VMware Workstation binaries, version, and service statuses."""
    vmrun_path: Optional[Path] = None
    vdisk_path: Optional[Path] = None

    try:
        vmrun_path = locate_vmrun(settings.VMRUN_PATH)
    except HypervisorNotFoundError:
        vmrun_path = None

    try:
        vdisk_path = locate_vdiskmanager(getattr(settings, "VDISKMANAGER_PATH", ""))
    except HypervisorNotFoundError:
        vdisk_path = None

    install_dir = vmrun_path.parent if vmrun_path else (vdisk_path.parent if vdisk_path else None)
    installed = vmrun_path is not None
    version = _detect_vmware_version(install_dir) if installed else None

    services: List[VMwareServiceInfo] = []
    if sys.platform.startswith("win"):
        for svc_name, disp in _WINDOWS_VMWARE_SERVICES:
            services.append(
                VMwareServiceInfo(
                    name=svc_name,
                    display_name=disp,
                    status=_query_windows_service_status(svc_name),
                )
            )
    else:
        for svc_name, disp in (("vmware", "VMware Workstation Service"), ("vmware-networks", "VMware Networks")):
            out = _run_subprocess(["systemctl", "is-active", svc_name], timeout=3)
            st = "RUNNING" if (out and out.strip() == "active") else ("STOPPED" if out is not None else "UNKNOWN")
            services.append(VMwareServiceInfo(name=svc_name, display_name=disp, status=st))

    return VMwareInstallInfo(
        installed=installed,
        install_dir=str(install_dir) if install_dir else None,
        version=version,
        vmrun_path=str(vmrun_path) if vmrun_path else None,
        vdiskmanager_path=str(vdisk_path) if vdisk_path else None,
        services=services,
    )


def _classify_adapter(name: str, desc: str) -> Tuple[str, bool]:
    """Classify adapter as (adapter_type, is_vmware_vmnet)."""
    combined = f"{name} {desc}".lower()
    if "vmnet" in combined or "vmware virtual ethernet" in combined:
        return "vmware_vmnet", True
    if any(tok in combined for tok in ("wi-fi", "wifi", "wireless", "802.11", "wlan")):
        return "wifi", False
    if any(tok in combined for tok in ("ethernet", "gigabit", "realtek", "intel", "pci", "nic", "enp", "eth")):
        return "ethernet", False
    if any(tok in combined for tok in ("virtual", "hyper-v", "loopback", "bluetooth", "vpn", "tap", "tun")):
        return "virtual", False
    return "other", False


def _detect_network_adapters() -> List[NetworkAdapterInfo]:
    """Enumerate host network adapters and VMware VMnet interfaces (read-only)."""
    adapters: List[NetworkAdapterInfo] = []
    if sys.platform.startswith("win"):
        ps_cmd = (
            "Get-NetAdapter | ForEach-Object { "
            "$ips = @(Get-NetIPAddress -InterfaceIndex $_.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -ExpandProperty IPAddress); "
            "[PSCustomObject]@{ Name=$_.Name; Desc=$_.InterfaceDescription; Status=$_.Status.ToString(); IPs=$ips } "
            "} | ConvertTo-Json -Compress"
        )
        out = _run_subprocess(["powershell", "-NoProfile", "-Command", ps_cmd], timeout=8)
        if out and out.strip():
            try:
                parsed: Any = json.loads(out.strip())
                items = parsed if isinstance(parsed, list) else [parsed]
                for item in items:
                    name = str(item.get("Name") or "")
                    desc = str(item.get("Desc") or "")
                    raw_status = str(item.get("Status") or "UNKNOWN").upper()
                    status = "UP" if raw_status == "UP" else ("DOWN" if raw_status in ("DISCONNECTED", "DISABLED", "NOT PRESENT") else "UNKNOWN")
                    ips_raw = item.get("IPs") or []
                    ips = [str(ip) for ip in (ips_raw if isinstance(ips_raw, list) else [ips_raw]) if ip]
                    atype, is_vmnet = _classify_adapter(name, desc)
                    adapters.append(
                        NetworkAdapterInfo(
                            name=name,
                            description=desc,
                            adapter_type=atype,
                            status=status,
                            is_vmware_vmnet=is_vmnet,
                            ipv4_addresses=ips,
                        )
                    )
            except Exception as exc:
                logger.debug("[host_discovery] Failed to parse Get-NetAdapter JSON: %s", exc)
    else:
        net_dir = Path("/sys/class/net")
        if net_dir.exists():
            for iface in sorted(net_dir.iterdir()):
                if iface.name == "lo":
                    continue
                state_file = iface / "operstate"
                raw_state = state_file.read_text(encoding="utf-8", errors="replace").strip().upper() if state_file.exists() else "UNKNOWN"
                status = "UP" if raw_state == "UP" else ("DOWN" if raw_state == "DOWN" else "UNKNOWN")
                is_wireless = (iface / "wireless").exists()
                if "vmnet" in iface.name.lower():
                    atype, is_vmnet = "vmware_vmnet", True
                elif is_wireless:
                    atype, is_vmnet = "wifi", False
                else:
                    atype, is_vmnet = _classify_adapter(iface.name, "")
                adapters.append(
                    NetworkAdapterInfo(
                        name=iface.name,
                        description=iface.name,
                        adapter_type=atype,
                        status=status,
                        is_vmware_vmnet=is_vmnet,
                        ipv4_addresses=[],
                    )
                )
    return adapters


class HostDiscoveryService:
    """Collects non-sensitive hardware, OS, VMware, storage, and network inventory."""

    def collect_inventory(self) -> HostInventoryResponse:
        os_name, os_version, os_edition, arch, hostname = _detect_os_info()
        cpu_model, physical_cores, logical_procs, cpu_util = _detect_cpu_info()
        total_mb, avail_mb = get_host_memory_mb()
        mem_util = round(((total_mb - avail_mb) / total_mb) * 100, 1) if total_mb > 0 else 0.0

        return HostInventoryResponse(
            os_name=os_name,
            os_version=os_version,
            os_edition=os_edition,
            architecture=arch,
            hostname=hostname,
            cpu_model=cpu_model,
            cpu_physical_cores=physical_cores,
            cpu_logical_processors=logical_procs,
            cpu_utilization_percent=cpu_util,
            memory_total_mb=total_mb,
            memory_available_mb=avail_mb,
            memory_utilization_percent=mem_util,
            storage_volumes=_detect_storage_volumes(),
            vmware=_detect_vmware_info(),
            network_adapters=_detect_network_adapters(),
            collected_at=datetime.now(timezone.utc),
        )
