import ctypes
import hashlib
import os
import re
import shutil
import sys
import time
from pathlib import Path
from typing import List, Optional, Tuple
from sqlalchemy.orm import Session
from sqlalchemy.exc import IntegrityError

from app.core.config import settings
from app.core.exceptions import (
    ConflictError,
    NotFoundError,
    PathNotAllowedError,
    SecurityValidationError,
    ValidationError,
)
from app.core.logging import logger
from app.core.security import is_path_within_allowed
from app.drivers.base import BaseHypervisorDriver
from app.drivers.vmx_generator import (
    SUPPORTED_GUEST_OS,
    SUPPORTED_NETWORK_TYPES,
    VMXValidationError,
    generate_vmx_content,
)
from app.models.domain import (
    AuditStatus,
    GuestOSInfo,
    HostResourceInfoResponse,
    ISOFileInfo,
    ImageStatus,
    ImageValidationStatus,
    ProvisionVMRequest,
    ProvisionVMResponse,
    SSHAuthType,
    StorageDirectoryInfo,
    VMCredentialCreateRequest,
    VMInstallationSummary,
    VMResponse,
    VMStatus,
    VMOwnershipStatus,
)
from app.models.orm import VMInstallationRecord, VMRecord
from app.repositories.audit_repo import AuditRepository
from app.repositories.image_repo import ImageRepository
from app.repositories.vm_repo import VMRepository
from app.services.autoinstall_boot_iso import AutoinstallBootISOPreparer
from app.services.autoinstall_config import AutoinstallConfigService, AutoinstallInput
from app.services.cloud_init_config import CloudInitConfigService, CloudInitInput
from app.services.credential_service import CredentialService
from app.services.image_service import ImageService
from app.services.seed_iso_builder import SeedISOBuilder

_SAFE_VM_NAME_RE = re.compile(r"^[a-zA-Z0-9_-][a-zA-Z0-9 _-]{0,63}$")


class _MEMORYSTATUSEX(ctypes.Structure):
    _fields_ = [
        ("dwLength", ctypes.c_ulong),
        ("dwMemoryLoad", ctypes.c_ulong),
        ("ullTotalPhys", ctypes.c_ulonglong),
        ("ullAvailPhys", ctypes.c_ulonglong),
        ("ullTotalPageFile", ctypes.c_ulonglong),
        ("ullAvailPageFile", ctypes.c_ulonglong),
        ("ullTotalVirtual", ctypes.c_ulonglong),
        ("ullAvailVirtual", ctypes.c_ulonglong),
        ("sullAvailExtendedVirtual", ctypes.c_ulonglong),
    ]


def get_host_memory_mb() -> Tuple[int, int]:
    """
    Returns (total_memory_mb, available_memory_mb) from the host OS
    without requiring external third-party packages.
    """
    if sys.platform.startswith("win"):
        try:
            mem_status = _MEMORYSTATUSEX()
            mem_status.dwLength = ctypes.sizeof(_MEMORYSTATUSEX)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(mem_status)):
                total_mb = int(mem_status.ullTotalPhys // (1024 * 1024))
                avail_mb = int(mem_status.ullAvailPhys // (1024 * 1024))
                return max(total_mb, 512), max(avail_mb, 256)
        except Exception as exc:
            logger.warning("Failed to query Windows memory via GlobalMemoryStatusEx: %s", exc)
    else:
        try:
            meminfo = Path("/proc/meminfo")
            if meminfo.exists():
                total_kb = 0
                avail_kb = 0
                for line in meminfo.read_text(encoding="utf-8").splitlines():
                    if line.startswith("MemTotal:"):
                        total_kb = int(line.split()[1])
                    elif line.startswith("MemAvailable:"):
                        avail_kb = int(line.split()[1])
                if total_kb > 0:
                    return max(total_kb // 1024, 512), max((avail_kb or total_kb // 2) // 1024, 256)
        except Exception as exc:
            logger.warning("Failed to query /proc/meminfo: %s", exc)

    # Safe fallback if OS query is unavailable
    return 8192, 4096


def get_disk_usage_gb(target_path: Path) -> Tuple[float, float, bool]:
    """
    Returns (total_gb, free_gb, exists) for a storage directory.
    If the directory does not yet exist, inspects the nearest existing ancestor
    for capacity while reporting exists=False.
    """
    try:
        exists = target_path.exists()
    except OSError:
        exists = False

    probe = target_path
    try:
        while not probe.exists() and probe.parent != probe:
            probe = probe.parent
        if probe.exists():
            usage = shutil.disk_usage(probe)
            total_gb = round(usage.total / (1024 ** 3), 2)
            free_gb = round(usage.free / (1024 ** 3), 2)
            return total_gb, free_gb, exists
    except OSError as exc:
        logger.warning("Unable to inspect disk usage for %s: %s", target_path, exc)
    return 0.0, 0.0, exists


def _sanitize_folder_name(vm_name: str) -> str:
    """Converts a validated VM display name into a safe directory/file stem."""
    cleaned = re.sub(r"\s+", "_", vm_name.strip())
    cleaned = re.sub(r"[^a-zA-Z0-9_-]", "", cleaned)
    if not cleaned:
        raise ValidationError("VM name does not contain valid filesystem characters.")
    return cleaned


class VMProvisioningService:
    def __init__(self, driver: BaseHypervisorDriver):
        self.driver = driver

    @staticmethod
    def get_supported_guest_os_list() -> List[GuestOSInfo]:
        """Returns the verified VMware guest OS catalog with Linux distributions prioritized."""
        result: List[GuestOSInfo] = []
        for os_id, label in SUPPORTED_GUEST_OS.items():
            family = "Windows" if os_id.startswith("windows") else "Linux"
            result.append(GuestOSInfo(id=os_id, label=label, family=family))
        return result

    @staticmethod
    def list_available_isos() -> List[ISOFileInfo]:
        """
        Safely scans configured ALLOWED_ISO_DIRECTORIES (top-level and 1 level deep)
        for .iso installation media without exposing arbitrary host paths.
        """
        seen: set[Path] = set()
        isos: List[ISOFileInfo] = []
        cache_dir_resolved = settings.AUTOINSTALL_ISO_CACHE_DIR.resolve()

        for iso_dir in settings.ALLOWED_ISO_DIRECTORIES:
            try:
                resolved_dir = iso_dir.resolve()
                if not resolved_dir.exists() or not resolved_dir.is_dir():
                    continue
                candidates = list(resolved_dir.glob("*.iso")) + list(resolved_dir.glob("*/*.iso"))
                for candidate in candidates:
                    try:
                        resolved_file = candidate.resolve()
                        if resolved_file in seen or not resolved_file.is_file():
                            continue
                        if (
                            resolved_file.parent == cache_dir_resolved
                            or cache_dir_resolved in resolved_file.parents
                            or "-autoinstall-" in resolved_file.stem.lower()
                        ):
                            continue
                        if not is_path_within_allowed(resolved_file, settings.ALLOWED_ISO_DIRECTORIES):
                            continue
                        seen.add(resolved_file)
                        size_mb = round(resolved_file.stat().st_size / (1024 * 1024), 2)
                        isos.append(
                            ISOFileInfo(
                                path=str(resolved_file),
                                filename=resolved_file.name,
                                size_mb=size_mb,
                                directory=str(resolved_dir),
                            )
                        )
                    except OSError:
                        continue
            except OSError as exc:
                logger.warning("Skipping inaccessible ISO directory %s: %s", iso_dir, exc)
                continue

        isos.sort(key=lambda item: item.filename.lower())
        return isos

    def get_host_info(self) -> HostResourceInfoResponse:
        """Collects real host CPU, memory, storage, guest OS, network, and ISO metadata."""
        cpu_count = os.cpu_count() or 2
        # Reserve 1-2 cores for the Windows host OS
        max_safe_cpus = max(1, cpu_count - 2) if cpu_count > 4 else max(1, cpu_count - 1)

        total_memory_mb, available_memory_mb = get_host_memory_mb()
        # Reserve at least 2048 MB (or 25% of total) for the Windows host
        reserved_mb = max(2048, total_memory_mb // 4) if total_memory_mb > 4096 else max(512, total_memory_mb // 4)
        safe_ceiling = max(512, total_memory_mb - reserved_mb)
        max_safe_memory_mb = max(128, (safe_ceiling // 4) * 4)

        storage_dirs: List[StorageDirectoryInfo] = []
        max_total_gb = 0.0
        max_free_gb = 0.0

        for allowed_dir in settings.ALLOWED_VM_DIRECTORIES:
            resolved = allowed_dir.resolve()
            total_gb, free_gb, exists = get_disk_usage_gb(resolved)
            storage_dirs.append(
                StorageDirectoryInfo(
                    path=str(resolved),
                    total_gb=total_gb,
                    free_gb=free_gb,
                    exists=exists,
                )
            )
            if free_gb > max_free_gb:
                max_free_gb = free_gb
                max_total_gb = total_gb

        return HostResourceInfoResponse(
            cpu_count=cpu_count,
            max_safe_cpus=max_safe_cpus,
            total_memory_mb=total_memory_mb,
            available_memory_mb=available_memory_mb,
            max_safe_memory_mb=max_safe_memory_mb,
            storage_directories=storage_dirs,
            total_storage_gb=max_total_gb,
            free_storage_gb=max_free_gb,
            supported_guest_os=self.get_supported_guest_os_list(),
            supported_network_types=sorted(list(SUPPORTED_NETWORK_TYPES)),
            iso_directories=[str(d.resolve()) for d in settings.ALLOWED_ISO_DIRECTORIES],
            available_isos=self.list_available_isos(),
        )

    def _validate_iso_path(self, iso_path: Optional[str]) -> Optional[Path]:
        """Validates an optional ISO file path against ALLOWED_ISO_DIRECTORIES."""
        if not iso_path or not iso_path.strip():
            return None

        raw = iso_path.strip()
        if "\x00" in raw or "\r" in raw or "\n" in raw:
            raise SecurityValidationError("ISO path contains forbidden control characters.")

        try:
            resolved = Path(raw).resolve()
        except Exception as exc:
            raise ValidationError(f"Invalid ISO path format: {exc}")

        if resolved.suffix.lower() != ".iso":
            raise ValidationError("Installation media must be a '.iso' file.")

        if not is_path_within_allowed(resolved, settings.ALLOWED_ISO_DIRECTORIES):
            raise PathNotAllowedError(
                f"ISO path '{resolved}' is outside approved ISO directories."
            )

        if not resolved.exists() or not resolved.is_file():
            raise ValidationError(f"Selected ISO file does not exist: {resolved}")

        return resolved

    async def provision_vm(
        self,
        db: Session,
        req: ProvisionVMRequest,
        client_ip: Optional[str] = None,
        user_id: Optional[str] = None,
    ) -> ProvisionVMResponse:
        """
        Provisions a new VMware Workstation virtual machine end-to-end:
        1. Validates configuration, host CPU/RAM/disk capacity, guest OS, storage dir, and optional ISO.
        2. If Autoinstall is enabled, prepares/reuses cached Autoinstall boot ISO and validates guest identity.
        3. Creates a dedicated VM directory and growable sparse VMDK disk.
        4. If Autoinstall is enabled, generates per-VM CIDATA seed ISO inside the VM directory.
        5. Generates and writes the VMX file safely (single or dual ISO).
        6. Registers the VM in SQLite, stores encrypted SSH credentials & installation record if enabled,
           and records an audit log entry.
        7. Rolls back DB and removes only newly created provisioning files on any failure
           (never deleting shared cached ISOs or pre-existing user data).
        8. Optionally powers on the VM after creation.
        """
        clean_name = (req.name or "").strip()
        image_mode = req.source_image_id is not None
        autoinstall_enabled = bool(req.autoinstall and req.autoinstall.enabled)
        audit_details = (
            f"source_image_id={req.source_image_id}"
            if image_mode
            else ("autoinstall=enabled" if autoinstall_enabled else None)
        )
        audit_entry = AuditRepository.create_entry(
            db=db,
            action="PROVISION",
            vm_name=clean_name or None,
            mode=req.network_mode.value,
            client_ip=client_ip,
            details=audit_details,
        )

        start_time = time.perf_counter()
        vm_dir: Optional[Path] = None
        created_vm_dir = False
        installation_summary: Optional[VMInstallationSummary] = None

        try:
            # 1. Validate VM name
            if not clean_name or not _SAFE_VM_NAME_RE.match(clean_name):
                raise ValidationError(
                    "Invalid VM name. Use 1-64 alphanumeric characters, spaces, hyphens, or underscores."
                )
            if ".." in clean_name or "/" in clean_name or "\\" in clean_name:
                raise SecurityValidationError("VM name contains forbidden path traversal characters.")

            # 2. Validate guest OS against verified catalog
            clean_os = (req.guest_os or "").strip().lower()
            if clean_os == "windows11-64":
                raise ValidationError(
                    "Windows 11 is not supported: required UEFI Secure Boot and virtual TPM 2.0 are not enabled."
                )
            if clean_os not in SUPPORTED_GUEST_OS:
                raise ValidationError(f"Unsupported guest OS identifier: '{req.guest_os}'.")

            # 3. Validate storage directory against ALLOWED_VM_DIRECTORIES
            raw_storage = (req.storage_directory or "").strip()
            if not raw_storage or "\x00" in raw_storage or "\r" in raw_storage or "\n" in raw_storage:
                raise SecurityValidationError("Invalid storage directory path.")

            try:
                resolved_storage = Path(raw_storage).resolve()
            except Exception as exc:
                raise ValidationError(f"Invalid storage directory format: {exc}")

            if not is_path_within_allowed(resolved_storage, settings.ALLOWED_VM_DIRECTORIES):
                raise PathNotAllowedError(
                    f"Storage directory '{resolved_storage}' is outside approved VM storage directories."
                )

            # 4. Prevent duplicate VM name in database
            existing_by_name = VMRepository.get_by_name(db, clean_name)
            if existing_by_name:
                raise ConflictError(
                    f"A virtual machine named '{clean_name}' already exists (ID: {existing_by_name.id})."
                )

            # 5. Validate host CPU, RAM, and disk space
            host_info = self.get_host_info()
            if req.cpus < 1 or req.cpus > host_info.max_safe_cpus:
                raise ValidationError(
                    f"Requested CPU count ({req.cpus}) exceeds safe host limit ({host_info.max_safe_cpus})."
                )
            if req.memory_mb < 128 or req.memory_mb > host_info.max_safe_memory_mb:
                raise ValidationError(
                    f"Requested memory ({req.memory_mb} MB) exceeds safe host limit ({host_info.max_safe_memory_mb} MB)."
                )
            if req.memory_mb % 4 != 0:
                raise ValidationError("Memory size must be a multiple of 4 MB.")

            resolved_storage.mkdir(parents=True, exist_ok=True)
            _, free_gb, _ = get_disk_usage_gb(resolved_storage)
            if req.disk_gb < 1 or req.disk_gb > free_gb:
                raise ValidationError(
                    f"Requested disk capacity ({req.disk_gb} GB) exceeds available storage ({free_gb} GB)."
                )
            if autoinstall_enabled:
                if req.memory_mb < 2048:
                    raise ValidationError(
                        "Ubuntu 24.04.4 Autoinstall requires at least 2048 MB (2 GB) of RAM "
                        "for the live installer environment (4096 MB recommended)."
                    )
                if req.disk_gb < 10:
                    raise ValidationError(
                        "Ubuntu 24.04.4 Autoinstall requires at least 10 GB of virtual disk space."
                    )

            # 6. Validate provisioning strategy: Golden Image vs ISO/blank
            if image_mode and (req.iso_path or autoinstall_enabled):
                raise ValidationError(
                    "Golden Image provisioning (source_image_id) cannot be combined with iso_path or autoinstall."
                )
            if not image_mode and req.cloud_init is not None:
                raise ValidationError("cloud_init customization is only supported when source_image_id is provided.")

            validated_ci_input: Optional[CloudInitInput] = None
            ephemeral_ci_private_key: Optional[str] = None
            src_img = None
            source_vmdk_bytes: Optional[int] = None
            image_svc: Optional[ImageService] = None
            if image_mode:
                if req.cloud_init is None:
                    raise ValidationError(
                        "Golden Image provisioning requires cloud_init configuration (hostname, username, and password or SSH key)."
                    )
                if clean_os != "ubuntu-64":
                    raise ValidationError("Golden Image provisioning is currently supported only for 'ubuntu-64'.")

                raw_keys = [k.strip() for k in (req.cloud_init.ssh_authorized_keys or []) if k and k.strip()]
                raw_private_key = (req.cloud_init.private_key or "").strip() or None
                allow_pw_ssh = bool(req.cloud_init.allow_ssh_password)

                if raw_keys:
                    # Option 2 / Option 3: Custom public key requires a backend-verifiable credential
                    if not raw_private_key and not (allow_pw_ssh and req.cloud_init.password):
                        raise ValidationError(
                            "Supplying ssh_authorized_keys requires either private_key or "
                            "allow_ssh_password=True with a password for backend SSH readiness verification."
                        )
                    effective_keys = raw_keys
                elif allow_pw_ssh:
                    # Option 3: Explicit password-based SSH
                    if not req.cloud_init.password:
                        raise ValidationError(
                            "allow_ssh_password=True requires a guest password when no ssh_authorized_keys are provided."
                        )
                    effective_keys = None
                else:
                    # Option 1 (Recommended): Generate ephemeral Ed25519 keypair, keep SSH password auth disabled
                    import asyncssh
                    eph_key = asyncssh.generate_private_key("ssh-ed25519")
                    ephemeral_ci_private_key = eph_key.export_private_key().decode("utf-8")
                    eph_pub = eph_key.export_public_key().decode("utf-8").strip()
                    effective_keys = [eph_pub]

                validated_ci_input = CloudInitConfigService.validate_input(
                    CloudInitInput(
                        vm_id=1,
                        real_name=req.cloud_init.real_name,
                        hostname=req.cloud_init.hostname,
                        username=req.cloud_init.username,
                        password=req.cloud_init.password,
                        ssh_authorized_keys=effective_keys,
                        allow_ssh_password=allow_pw_ssh,
                    )
                )
                image_svc = ImageService(db=db, driver=self.driver)
                src_img = ImageRepository.get_by_id(db, req.source_image_id)  # type: ignore[arg-type]
                if not src_img:
                    raise NotFoundError(f"Machine image ID {req.source_image_id} not found.")
                if src_img.status != ImageStatus.AVAILABLE.value:
                    raise ConflictError(
                        f"Machine image ID {src_img.id} is in state '{src_img.status}' (must be AVAILABLE)."
                    )
                if src_img.validation_status != ImageValidationStatus.PASSED.value:
                    raise ConflictError(
                        f"Machine image ID {src_img.id} validation status is '{src_img.validation_status}' (must be PASSED)."
                    )
                src_vmdk = image_svc.storage.validate_image_path(src_img.disk_path)
                if not src_vmdk.exists() or not src_vmdk.is_file():
                    raise NotFoundError(f"Registered Golden Image VMDK not found on disk: {src_vmdk}")
                desc_head = src_vmdk.open("rb").read(8192).decode("latin-1", errors="replace")
                if 'createType="monolithicSparse"' not in desc_head or "parentCID=ffffffff" not in desc_head:
                    raise ConflictError(
                        f"Source Golden Image '{src_img.name}:{src_img.image_version}' failed VMDK descriptor integrity check."
                    )
                if not src_img.checksum_sha256:
                    raise ConflictError(f"Source Golden Image ID {src_img.id} has no recorded SHA-256 checksum.")
                h = hashlib.sha256()
                with src_vmdk.open("rb") as f:
                    for chunk in iter(lambda: f.read(1024 * 1024), b""):
                        h.update(chunk)
                if h.hexdigest().lower() != src_img.checksum_sha256.lower():
                    raise ConflictError(
                        f"Source Golden Image ID {src_img.id} failed SHA-256 integrity verification."
                    )
                source_vmdk_bytes = src_vmdk.stat().st_size
                if req.disk_gb < src_img.virtual_disk_size:
                    raise ValidationError(
                        f"Requested disk capacity ({req.disk_gb} GB) cannot be smaller than Golden Image virtual size ({src_img.virtual_disk_size} GB)."
                    )

            validated_iso = None if image_mode else self._validate_iso_path(req.iso_path)

            # 6b. Validate Autoinstall prerequisites and prepare/reuse cached boot ISO
            validated_ai_input: Optional[AutoinstallInput] = None
            effective_iso: Optional[Path] = validated_iso
            if autoinstall_enabled:
                if clean_os != "ubuntu-64":
                    raise ValidationError(
                        "Automated installation (Autoinstall) is currently supported only for 'ubuntu-64'."
                    )
                if validated_iso is None:
                    raise ValidationError(
                        "An approved Ubuntu Server installation ISO is required when Autoinstall is enabled."
                    )
                validated_ai_input = AutoinstallConfigService.validate_input(
                    AutoinstallInput(
                        vm_id=1,  # Placeholder for upfront validation; final ID bound after DB flush
                        real_name=req.autoinstall.real_name,
                        hostname=req.autoinstall.hostname,
                        username=req.autoinstall.username,
                        password=req.autoinstall.password,
                    )
                )
                effective_iso = AutoinstallBootISOPreparer().prepare_autoinstall_iso(validated_iso)

            # 7. Prepare dedicated VM directory and check for collisions
            folder_name = _sanitize_folder_name(clean_name)
            vm_dir = (resolved_storage / folder_name).resolve()
            if not vm_dir.is_relative_to(resolved_storage):
                raise SecurityValidationError("Resolved VM directory escapes approved storage root.")
            if vm_dir.exists():
                raise ConflictError(
                    f"Target VM directory already exists on disk: {vm_dir}"
                )

            vmdk_filename = f"{folder_name}.vmdk"
            vmdk_path = vm_dir / vmdk_filename
            vmx_path = (vm_dir / f"{folder_name}.vmx").resolve()

            if VMRepository.get_by_path(db, str(vmx_path)):
                raise ConflictError(f"A VM with path '{vmx_path}' is already registered.")

            # 8. Create dedicated VM directory
            vm_dir.mkdir(parents=True, exist_ok=False)
            created_vm_dir = True

            # 9. Create or clone growable sparse VMDK disk (-t 0)
            clone_initial_bytes: Optional[int] = None
            if image_mode and src_img is not None and image_svc is not None:
                await image_svc.create_independent_disk_from_image(
                    image_id=src_img.id,
                    dest_vmdk_path=vmdk_path,
                    user_id=user_id,
                    client_ip=client_ip,
                    timeout=settings.IMAGE_CLONE_TIMEOUT_SECONDS,
                )
                clone_desc = vmdk_path.open("rb").read(8192).decode("latin-1", errors="replace")
                if "parentCID=ffffffff" not in clone_desc:
                    raise RuntimeError("Cloned VMDK failed independence check (parentCID != ffffffff).")
                clone_initial_bytes = vmdk_path.stat().st_size
                if req.disk_gb > src_img.virtual_disk_size:
                    await self.driver.expand_disk(
                        disk_path=vmdk_path,
                        new_size_gb=req.disk_gb,
                        timeout=settings.DISK_CREATE_TIMEOUT_SECONDS,
                    )
                    clone_initial_bytes = vmdk_path.stat().st_size
            else:
                await self.driver.create_disk(
                    disk_path=vmdk_path,
                    size_gb=req.disk_gb,
                    adapter_type="lsilogic",
                    disk_type=0,
                    timeout=settings.DISK_CREATE_TIMEOUT_SECONDS,
                )

            # 10. Register new VM record (flush to obtain vm.id before seed ISO & credentials)
            new_vm = VMRecord(
                name=clean_name,
                vmx_path=str(vmx_path),
                status=VMStatus.STOPPED.value,
                description=req.description.strip() if req.description else None,
                cpus=req.cpus,
                memory_mb=req.memory_mb,
                guest_os=clean_os,
                source_image_id=src_img.id if (image_mode and src_img is not None) else None,
                ownership_status=VMOwnershipStatus.VWS_MANAGED.value,
            )
            db.add(new_vm)
            db.flush()

            seed_iso_path: Optional[Path] = None
            bundle = None
            final_ai_input: Optional[AutoinstallInput] = None
            final_ci_input: Optional[CloudInitInput] = None
            if image_mode and validated_ci_input is not None:
                final_ci_input = CloudInitInput(
                    vm_id=new_vm.id,
                    real_name=validated_ci_input.real_name,
                    hostname=validated_ci_input.hostname,
                    username=validated_ci_input.username,
                    password=validated_ci_input.password,
                    ssh_authorized_keys=validated_ci_input.ssh_authorized_keys,
                    allow_ssh_password=validated_ci_input.allow_ssh_password,
                )
                bundle = CloudInitConfigService().generate_bundle(final_ci_input)
                seed_result = SeedISOBuilder().build_seed_iso(vm_dir=vm_dir, bundle=bundle)
                seed_iso_path = seed_result.iso_path
            elif autoinstall_enabled and validated_ai_input is not None and effective_iso is not None:
                ai_service = AutoinstallConfigService()
                final_ai_input = AutoinstallInput(
                    vm_id=new_vm.id,
                    real_name=validated_ai_input.real_name,
                    hostname=validated_ai_input.hostname,
                    username=validated_ai_input.username,
                    password=validated_ai_input.password,
                )
                bundle = ai_service.generate_bundle(final_ai_input)
                seed_result = SeedISOBuilder().build_seed_iso(vm_dir=vm_dir, bundle=bundle)
                seed_iso_path = seed_result.iso_path

            # 11. Generate and write VMX configuration BEFORE committing credentials/installation records
            try:
                boot_order = (
                    "hdd,cdrom"
                    if image_mode
                    else ("cdrom,hdd" if (effective_iso or seed_iso_path) else None)
                )
                vmx_content = generate_vmx_content(
                    display_name=clean_name,
                    guest_os=clean_os,
                    cpus=req.cpus,
                    memory_mb=req.memory_mb,
                    disk_filename=vmdk_filename,
                    network_type=req.network_mode.value,
                    iso_path=None if image_mode else effective_iso,
                    seed_iso_path=seed_iso_path,
                    boot_order=boot_order,
                )
                if image_mode:
                    vmx_content += 'uuid.action = "create"\n'
            except VMXValidationError as exc:
                raise ValidationError(str(exc))

            vmx_path.write_text(vmx_content, encoding="utf-8")

            if image_mode and final_ci_input is not None and bundle is not None and seed_iso_path is not None:
                install_record = VMInstallationRecord(
                    vm_id=new_vm.id,
                    status="INSTALLATION_PENDING",
                    guest_os=clean_os,
                    real_name=final_ci_input.real_name,
                    hostname=final_ci_input.hostname,
                    username=final_ci_input.username,
                    instance_id=bundle.instance_id,
                    seed_iso_path=str(seed_iso_path),
                    boot_iso_path=None,
                    source_vmdk_bytes=source_vmdk_bytes,
                    clone_initial_bytes=clone_initial_bytes,
                    phase_detail="Queued for Golden Image cloud-init boot",
                )
                db.add(install_record)
                db.flush()

                ci_private_key = (
                    req.cloud_init.private_key.strip()
                    if req.cloud_init and req.cloud_init.private_key and req.cloud_init.private_key.strip()
                    else ephemeral_ci_private_key
                )
                if ci_private_key:
                    CredentialService(db).save_credentials(
                        vm_id=new_vm.id,
                        req=VMCredentialCreateRequest(
                            auth_type=SSHAuthType.PRIVATE_KEY,
                            username=final_ci_input.username,
                            port=22,
                            secret=ci_private_key,
                        ),
                        user_id=user_id,
                        client_ip=client_ip,
                    )
                elif final_ci_input.allow_ssh_password and final_ci_input.password:
                    CredentialService(db).save_credentials(
                        vm_id=new_vm.id,
                        req=VMCredentialCreateRequest(
                            auth_type=SSHAuthType.PASSWORD,
                            username=final_ci_input.username,
                            port=22,
                            secret=final_ci_input.password,
                        ),
                        user_id=user_id,
                        client_ip=client_ip,
                    )
                installation_summary = VMInstallationSummary.model_validate(install_record)
            elif autoinstall_enabled and final_ai_input is not None and bundle is not None and seed_iso_path is not None:
                install_record = VMInstallationRecord(
                    vm_id=new_vm.id,
                    status="INSTALLATION_PENDING",
                    guest_os=clean_os,
                    real_name=final_ai_input.real_name,
                    hostname=final_ai_input.hostname,
                    username=final_ai_input.username,
                    instance_id=bundle.instance_id,
                    seed_iso_path=str(seed_iso_path),
                    boot_iso_path=str(effective_iso),
                )
                db.add(install_record)
                db.flush()

                # Store encrypted SSH credentials via existing CredentialService
                CredentialService(db).save_credentials(
                    vm_id=new_vm.id,
                    req=VMCredentialCreateRequest(
                        auth_type=SSHAuthType.PASSWORD,
                        username=final_ai_input.username,
                        port=22,
                        secret=final_ai_input.password,
                    ),
                    user_id=user_id,
                    client_ip=client_ip,
                )
                installation_summary = VMInstallationSummary.model_validate(install_record)

            # Commit VM, credentials, and installation record together
            db.commit()
            db.refresh(new_vm)
            created_record = new_vm

            elapsed_ms = (time.perf_counter() - start_time) * 1000.0
            audit_entry.vm_id = created_record.id
            audit_entry.vm_name = created_record.name
            audit_entry.vmx_path = created_record.vmx_path
            AuditRepository.update_entry(
                db=db,
                entry_id=audit_entry.id,
                status=AuditStatus.SUCCESS,
                execution_time_ms=elapsed_ms,
            )

        except IntegrityError as exc:
            db.rollback()
            if created_vm_dir and vm_dir and vm_dir.exists():
                shutil.rmtree(vm_dir, ignore_errors=True)
            elapsed_ms = (time.perf_counter() - start_time) * 1000.0
            try:
                AuditRepository.update_entry(
                    db=db,
                    entry_id=audit_entry.id,
                    status=AuditStatus.FAILED,
                    execution_time_ms=elapsed_ms,
                    error_message=f"Database integrity error: {exc}",
                )
            except Exception:
                pass
            raise ConflictError("VM name or VMX path conflicts with an existing registered VM.")
        except Exception as exc:
            db.rollback()
            if created_vm_dir and vm_dir and vm_dir.exists():
                shutil.rmtree(vm_dir, ignore_errors=True)
            elapsed_ms = (time.perf_counter() - start_time) * 1000.0
            try:
                AuditRepository.update_entry(
                    db=db,
                    entry_id=audit_entry.id,
                    status=AuditStatus.FAILED,
                    execution_time_ms=elapsed_ms,
                    error_message=str(exc),
                )
            except Exception:
                pass
            raise

        # 12. Optional start after creation
        started = False
        start_error: Optional[str] = None
        if req.start_after_creation:
            if (autoinstall_enabled or image_mode) and installation_summary is not None:
                # Autoinstall / Golden Image VMs: hand off to the installation orchestrator
                # (it will start the VM, monitor installation, and update status)
                try:
                    from app.services.installation_worker import installation_worker
                    installation_worker.submit_installation(created_record.id)
                    started = True
                    logger.info(
                        "VM '%s' (ID %d) handed off to installation orchestrator",
                        clean_name, created_record.id
                    )
                except Exception as exc:
                    logger.warning(
                        "VM '%s' provisioned but installation orchestrator submission failed: %s",
                        clean_name, exc
                    )
                    start_error = str(exc)
            else:
                # Ordinary VM: start directly
                try:
                    await self.driver.start(str(vmx_path), gui=False)
                    VMRepository.update_status(db, created_record.id, VMStatus.RUNNING.value)
                    db.refresh(created_record)
                    started = True
                except Exception as exc:
                    logger.warning("VM '%s' provisioned successfully, but auto-start failed: %s", clean_name, exc)
                    start_error = str(exc)

        return ProvisionVMResponse(
            vm=VMResponse.model_validate(created_record),
            started=started,
            start_error=start_error,
            installation=installation_summary,
        )
