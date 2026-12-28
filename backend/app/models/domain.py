from datetime import datetime
from enum import Enum
from typing import Literal, Optional, List
from pydantic import BaseModel, Field, ConfigDict


class VMStatus(str, Enum):
    RUNNING = "running"
    STOPPED = "stopped"
    SUSPENDED = "suspended"
    UNKNOWN = "unknown"


class VMInventoryStatus(str, Enum):
    AVAILABLE = "available"
    VMX_MISSING = "vmx_missing"
    STORAGE_UNAVAILABLE = "storage_unavailable"
    PERMISSION_DENIED = "permission_denied"
    HYPERVISOR_UNAVAILABLE = "hypervisor_unavailable"


class VMAction(str, Enum):
    START = "start"
    STOP = "stop"
    RESET = "reset"
    SUSPEND = "suspend"
    STATUS = "status"


class PowerMode(str, Enum):
    SOFT = "soft"
    HARD = "hard"


class AuditStatus(str, Enum):
    IN_PROGRESS = "in_progress"
    SUCCESS = "success"
    FAILED = "failed"
    TIMEOUT = "timeout"


class SSHAuthType(str, Enum):
    PASSWORD = "password"
    PRIVATE_KEY = "private_key"


class UserRole(str, Enum):
    ADMIN = "admin"
    OPERATOR = "operator"
    AI_OPERATOR = "ai_operator"
    VIEWER = "viewer"



class VMSpecs(BaseModel):
    display_name: str
    guest_os: str = "other"
    cpus: int = 1
    memory_mb: int = 1024
    checkpoint_state: Optional[str] = None


class RegisterVMRequest(BaseModel):
    vmx_path: str = Field(..., description="Absolute or relative path to the .vmx file")
    name: Optional[str] = Field(None, description="Optional custom display name for the VM")
    description: Optional[str] = Field(None, description="Optional description of the VM")


class PowerActionRequest(BaseModel):
    action: VMAction = Field(..., description="Power operation to perform (start, stop, reset, suspend, status)")
    mode: PowerMode = Field(default=PowerMode.SOFT, description="'soft' for graceful ACPI, 'hard' for forceful")
    gui: bool = Field(default=False, description="Whether to launch VMware Workstation GUI on start")
    confirm: bool = Field(default=False, description="Required confirmation flag for hard stop or hard reset operations")


class StartVMRequest(BaseModel):
    gui: bool = Field(default=False, description="Launch VMware Workstation GUI window")


class StopVMRequest(BaseModel):
    mode: PowerMode = Field(default=PowerMode.SOFT, description="'soft' for graceful ACPI stop, 'hard' for immediate power cut")
    confirm: bool = Field(default=False, description="Required confirmation flag if mode is 'hard'")


class GracefulRestartRequest(BaseModel):
    pass


class HardResetRequest(BaseModel):
    confirm: bool = Field(default=False, description="Required confirmation flag for hard reset")


class SuspendVMRequest(BaseModel):
    mode: PowerMode = Field(default=PowerMode.SOFT, description="'soft' or 'hard' suspend")


class VMOwnershipStatus(str, Enum):
    PROTECTED_EXTERNAL = "PROTECTED_EXTERNAL"
    VWS_MANAGED = "VWS_MANAGED"
    UNCLASSIFIED = "UNCLASSIFIED"


class VMOwnershipUpdateRequest(BaseModel):
    ownership_status: VMOwnershipStatus
    reason: Optional[str] = Field(default=None, max_length=300)


class VMResponse(BaseModel):
    id: int
    name: str
    vmx_path: str
    status: VMStatus
    description: Optional[str] = None
    cpus: int
    memory_mb: int
    disk_gb: Optional[int] = None
    disk_physical_bytes: Optional[int] = None
    guest_os: str
    source_image_id: Optional[int] = None
    ownership_status: VMOwnershipStatus = VMOwnershipStatus.UNCLASSIFIED
    inventory_status: VMInventoryStatus = VMInventoryStatus.AVAILABLE
    inventory_detail: Optional[str] = None
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


class UpdateVMHardwareRequest(BaseModel):
    cpus: Optional[int] = Field(None, ge=1, le=64, description="New virtual CPU count")
    memory_mb: Optional[int] = Field(None, ge=128, le=65536, description="New memory in MB (multiple of 4)")
    disk_gb: Optional[int] = Field(None, ge=1, le=2048, description="New virtual disk capacity in GB (expand-only)")



class DiscoveredVM(BaseModel):
    vmx_path: str
    display_name: str
    guest_os: str
    cpus: int
    memory_mb: int
    status: VMStatus
    is_registered: bool
    registered_vm_id: Optional[int] = None
    ownership_status: VMOwnershipStatus = VMOwnershipStatus.UNCLASSIFIED


class DiscoveryResponse(BaseModel):
    scanned_directories: List[str]
    total_found: int
    vms: List[DiscoveredVM]


class AuditLogResponse(BaseModel):
    id: int
    timestamp: datetime
    vm_id: Optional[int] = None
    vm_name: Optional[str] = None
    vmx_path: Optional[str] = None
    action: str
    mode: Optional[str] = None
    status: AuditStatus
    execution_time_ms: Optional[float] = None
    error_message: Optional[str] = None
    client_ip: Optional[str] = None

    model_config = ConfigDict(from_attributes=True)


class VMCredentialCreateRequest(BaseModel):
    auth_type: SSHAuthType = Field(..., description="'password' or 'private_key'")
    username: str = Field(..., min_length=1, max_length=100, description="SSH username")
    port: int = Field(default=22, ge=1, le=65535, description="SSH port")
    host_override: Optional[str] = Field(None, max_length=255, description="Optional IP or hostname override")
    secret: str = Field(..., min_length=1, description="SSH password or private key in PEM/OpenSSH format")
    passphrase: Optional[str] = Field(None, description="Optional passphrase for encrypted private key")


class VMCredentialResponse(BaseModel):
    id: int
    vm_id: int
    auth_type: SSHAuthType
    username: str
    port: int
    host_override: Optional[str] = None
    has_passphrase: bool = False
    key_version: str
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


class SSHTestConnectionRequest(BaseModel):
    host: Optional[str] = Field(None, description="Optional host to test if overriding credential host")
    timeout_seconds: Optional[int] = Field(default=10, ge=1, le=60)


class SSHTestConnectionResponse(BaseModel):
    success: bool
    message: str
    host: str
    port: int
    latency_ms: Optional[float] = None
    server_banner: Optional[str] = None


class SSHExecRequest(BaseModel):
    command: str = Field(..., min_length=1, max_length=4096, description="Shell command to execute inside the guest VM")
    working_dir: Optional[str] = Field(default=None, max_length=512, description="Optional absolute POSIX working directory")
    timeout_seconds: int = Field(default=30, ge=1, le=300, description="Execution timeout in seconds")
    max_output_bytes: int = Field(default=65536, ge=1024, le=262144, description="Maximum captured bytes per stream (stdout/stderr)")
    sudo: bool = Field(default=False, description="Run command with sudo privileges")
    confirm: bool = Field(default=False, description="Explicit confirmation required for sudo or destructive commands")
    host: Optional[str] = Field(default=None, max_length=255, description="Optional host override")


class SSHExecResponse(BaseModel):
    vm_id: int
    host: str
    port: int
    username: str
    exit_code: int
    stdout: str
    stderr: str
    stdout_truncated: bool = False
    stderr_truncated: bool = False
    timed_out: bool = False
    duration_ms: float


class MCPAuthorizeRequest(BaseModel):
    client_id: str = Field(..., min_length=1, max_length=96)
    redirect_uri: str = Field(..., min_length=1, max_length=255)
    code_challenge: str = Field(..., min_length=43, max_length=128)
    code_challenge_method: Literal["S256"] = "S256"
    state: str = Field(..., min_length=8, max_length=256)
    scope: str = Field(default="vws:mcp", min_length=1, max_length=64)
    resource: Optional[str] = Field(default=None, max_length=512)
    consent: bool = Field(default=False)

    def __repr__(self) -> str:
        return f"MCPAuthorizeRequest(client_id={self.client_id!r}, redirect_uri={self.redirect_uri!r}, consent={self.consent})"


class MCPAuthorizeResponse(BaseModel):
    code: str
    state: str
    redirect_to: str
    expires_in: int


class MCPTokenExchangeRequest(BaseModel):
    grant_type: Literal["authorization_code", "refresh_token"] = "authorization_code"
    client_id: str = Field(..., min_length=1, max_length=96)
    code: Optional[str] = Field(default=None, min_length=16, max_length=256)
    code_verifier: Optional[str] = Field(default=None, min_length=43, max_length=128)
    redirect_uri: Optional[str] = Field(default=None, min_length=1, max_length=255)
    refresh_token: Optional[str] = Field(default=None, min_length=16, max_length=256)
    resource: Optional[str] = Field(default=None, max_length=512)

    def __repr__(self) -> str:
        return f"MCPTokenExchangeRequest(grant_type={self.grant_type!r}, client_id={self.client_id!r}, code='***', refresh_token='***')"


class DCRRegisterRequest(BaseModel):
    client_name: str = Field(..., min_length=1, max_length=120)
    redirect_uris: List[str] = Field(..., min_length=1, max_length=5)
    grant_types: List[str] = Field(default_factory=lambda: ["authorization_code", "refresh_token"])
    response_types: List[str] = Field(default_factory=lambda: ["code"])
    token_endpoint_auth_method: str = Field(default="none")
    scope: Optional[str] = Field(default="vws:mcp", max_length=64)


class DCRRegisterResponse(BaseModel):
    client_id: str
    client_name: str
    redirect_uris: List[str]
    grant_types: List[str]
    response_types: List[str]
    token_endpoint_auth_method: str
    scope: str
    client_id_issued_at: int


class OAuthClientInfoResponse(BaseModel):
    client_id: str
    client_name: str
    scope: str


class TerminalTicketResponse(BaseModel):
    ticket: str
    expires_in_seconds: int
    websocket_url: str


class TerminalResizeMessage(BaseModel):
    action: str = "resize"
    cols: int = Field(default=80, ge=10, le=500)
    rows: int = Field(default=24, ge=5, le=200)


class NetworkMode(str, Enum):
    NAT = "nat"
    BRIDGED = "bridged"
    HOSTONLY = "hostonly"


class GuestOSInfo(BaseModel):
    id: str
    label: str
    family: str


class StorageDirectoryInfo(BaseModel):
    path: str
    total_gb: float
    free_gb: float
    exists: bool


class ISOFileInfo(BaseModel):
    path: str
    filename: str
    size_mb: float
    directory: str


class HostResourceInfoResponse(BaseModel):
    cpu_count: int
    max_safe_cpus: int
    total_memory_mb: int
    available_memory_mb: int
    max_safe_memory_mb: int
    storage_directories: List[StorageDirectoryInfo]
    total_storage_gb: float
    free_storage_gb: float
    supported_guest_os: List[GuestOSInfo]
    supported_network_types: List[str]
    iso_directories: List[str]
    available_isos: List[ISOFileInfo]


class InstallationStatus(str, Enum):
    INSTALLATION_PENDING = "INSTALLATION_PENDING"
    INSTALLER_BOOTING = "INSTALLER_BOOTING"
    INSTALLING = "INSTALLING"
    REBOOTING = "REBOOTING"
    VERIFYING_GUEST = "VERIFYING_GUEST"
    READY = "READY"
    FAILED = "FAILED"


class AutoinstallProvisionConfig(BaseModel):
    enabled: bool = Field(default=False, description="Enable automated Ubuntu Server installation")
    real_name: str = Field(..., min_length=1, max_length=64, description="Guest user full name")
    hostname: str = Field(..., min_length=1, max_length=63, description="Guest OS hostname")
    username: str = Field(..., min_length=1, max_length=32, description="Guest OS SSH username")
    password: str = Field(..., min_length=1, max_length=128, description="Guest OS password (write-only)")

    def __repr__(self) -> str:
        return (
            f"AutoinstallProvisionConfig(enabled={self.enabled}, "
            f"hostname={self.hostname!r}, username={self.username!r}, password='***')"
        )


class CloudInitProvisionConfig(BaseModel):
    """Per-VM NoCloud cloud-init customization when provisioning from a Golden Image."""
    real_name: str = Field(default="Ubuntu User", min_length=1, max_length=100)
    hostname: str = Field(..., min_length=1, max_length=64)
    username: str = Field(..., min_length=1, max_length=32)
    password: Optional[str] = Field(default=None, min_length=1, max_length=128)
    ssh_authorized_keys: Optional[List[str]] = Field(default=None)
    private_key: Optional[str] = Field(default=None)
    allow_ssh_password: bool = Field(default=False)

    def __repr__(self) -> str:
        return (
            f"CloudInitProvisionConfig(hostname={self.hostname!r}, username={self.username!r}, "
            f"password={'***' if self.password else None}, private_key={'***' if self.private_key else None})"
        )

    def __str__(self) -> str:
        return self.__repr__()


class VMInstallationSummary(BaseModel):
    id: int
    vm_id: int
    status: InstallationStatus
    hostname: str
    username: str
    instance_id: str
    source_vmdk_bytes: Optional[int] = None
    clone_initial_bytes: Optional[int] = None
    clone_post_boot_bytes: Optional[int] = None
    clone_ready_bytes: Optional[int] = None
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


class VMInstallationDetailResponse(BaseModel):
    """
    Safe public view of VMInstallationRecord.
    NEVER includes: seed_iso_path, boot_iso_path, real_name, or any credential fields.
    """
    id: int
    vm_id: int
    status: InstallationStatus
    phase_detail: Optional[str] = None
    hostname: str
    username: str
    instance_id: str
    source_vmdk_bytes: Optional[int] = None
    clone_initial_bytes: Optional[int] = None
    clone_post_boot_bytes: Optional[int] = None
    clone_ready_bytes: Optional[int] = None
    seed_cleanup_pending: bool = False
    seed_cleanup_error: Optional[str] = None
    error_message: Optional[str] = None
    created_at: datetime
    updated_at: datetime
    completed_at: Optional[datetime] = None

    model_config = ConfigDict(from_attributes=True)


class ProvisionVMRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=64, description="VM display name")
    description: Optional[str] = Field(None, max_length=500, description="Optional VM description")
    guest_os: str = Field(..., min_length=1, max_length=64, description="VMware guestOS identifier")
    storage_directory: str = Field(..., min_length=1, description="Approved host storage directory")
    cpus: int = Field(default=2, ge=1, le=64, description="Number of virtual CPUs")
    memory_mb: int = Field(default=2048, ge=128, le=65536, description="Memory allocation in MB (multiple of 4)")
    disk_gb: int = Field(default=20, ge=1, le=2048, description="Virtual disk capacity in GB")
    network_mode: NetworkMode = Field(default=NetworkMode.NAT, description="Network adapter mode")
    iso_path: Optional[str] = Field(default=None, description="Optional path to an ISO in approved directories")
    source_image_id: Optional[int] = Field(default=None, ge=1, description="Optional Golden Machine Image ID to clone")
    start_after_creation: bool = Field(default=False, description="Whether to power on the VM after creation")
    autoinstall: Optional[AutoinstallProvisionConfig] = Field(
        default=None,
        description="Optional unattended Ubuntu Autoinstall configuration",
    )
    cloud_init: Optional[CloudInitProvisionConfig] = Field(
        default=None,
        description="Cloud-init customization when provisioning from a Golden Image",
    )


class ProvisionVMResponse(BaseModel):
    vm: VMResponse
    started: bool = False
    start_error: Optional[str] = None
    installation: Optional[VMInstallationSummary] = None


# ---------------------------------------------------------------------------
# P6.2: Machine Image Foundation Domain Models
# ---------------------------------------------------------------------------

class ImageStatus(str, Enum):
    CREATING = "CREATING"
    VALIDATING = "VALIDATING"
    AVAILABLE = "AVAILABLE"
    FAILED = "FAILED"
    DELETING = "DELETING"


class ImageValidationStatus(str, Enum):
    PENDING = "PENDING"
    PASSED = "PASSED"
    FAILED = "FAILED"


class MachineImageCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=100, description="Machine image logical name")
    description: Optional[str] = Field(None, max_length=500, description="Optional image description")
    os_type: str = Field(default="ubuntu-64", min_length=1, max_length=64, description="VMware guestOS identifier")
    os_version: str = Field(default="24.04", min_length=1, max_length=64, description="OS version string")
    image_version: str = Field(default="1.0.0", min_length=1, max_length=32, description="Semantic image version")
    disk_format: str = Field(default="monolithicSparse", min_length=1, max_length=32)
    disk_controller: str = Field(default="lsilogic", min_length=1, max_length=32)
    firmware_type: str = Field(default="bios", min_length=1, max_length=16)
    virtual_disk_size: int = Field(..., ge=1, le=2048, description="Virtual disk capacity in GB")
    physical_disk_size: int = Field(default=0, ge=0, description="Physical disk size in bytes")
    checksum_sha256: Optional[str] = Field(None, max_length=64, description="Optional SHA-256 checksum of VMDK")


class MachineImageStateUpdateRequest(BaseModel):
    status: ImageStatus = Field(..., description="Target image lifecycle state")
    validation_status: Optional[ImageValidationStatus] = Field(
        default=None,
        description="Optional validation status update",
    )
    physical_disk_size: Optional[int] = Field(default=None, ge=0)
    checksum_sha256: Optional[str] = Field(default=None, max_length=64)


class MachineImageResponse(BaseModel):
    id: int
    name: str
    description: Optional[str] = None
    os_type: str
    os_version: str
    image_version: str
    disk_path: Optional[str] = None
    disk_format: str
    disk_controller: str
    firmware_type: str
    virtual_disk_size: int
    physical_disk_size: int
    checksum_sha256: Optional[str] = None
    status: ImageStatus
    validation_status: ImageValidationStatus
    dependent_vm_count: int = 0
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


class MachineImageListResponse(BaseModel):
    total: int
    images: List[MachineImageResponse]


# ---------------------------------------------------------------------------
# P6.3: Machine Image Builder & Capture Domain Models
# ---------------------------------------------------------------------------

class ImageBuildStatus(str, Enum):
    BUILD_PENDING = "BUILD_PENDING"
    BUILDING_VM = "BUILDING_VM"
    INSTALLING_OS = "INSTALLING_OS"
    PREPARING_GUEST = "PREPARING_GUEST"
    CAPTURING_DISK = "CAPTURING_DISK"
    VALIDATING_IMAGE = "VALIDATING_IMAGE"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"


class MachineImageBuildRequest(BaseModel):
    name: str = Field(default="ubuntu-24.04-minimal", min_length=1, max_length=100)
    image_version: str = Field(default="1.0.0", min_length=1, max_length=32)
    description: Optional[str] = Field(default="Minimal Ubuntu 24.04 LTS Server base image", max_length=500)
    iso_path: str = Field(..., min_length=1, description="Approved Ubuntu 24.04 ISO path")
    storage_directory: Optional[str] = Field(default=None, description="Optional approved VM storage directory for temporary builder VM")
    disk_gb: int = Field(default=20, ge=10, le=2048, description="Virtual disk capacity in GB for base image")
    cpus: int = Field(default=2, ge=1, le=16, description="Temporary builder VM vCPU count")
    memory_mb: int = Field(default=2048, ge=2048, le=16384, description="Temporary builder VM memory in MB")
    network_mode: NetworkMode = Field(default=NetworkMode.NAT, description="Network mode for builder & validation VMs")


class MachineImageBuildResponse(BaseModel):
    id: int
    image_id: Optional[int] = None
    image_name: str
    image_version: str
    description: Optional[str] = None
    source_iso_path: Optional[str] = None
    status: ImageBuildStatus
    phase_detail: Optional[str] = None
    error_message: Optional[str] = None
    capture_duration_seconds: Optional[float] = None
    checksum_sha256: Optional[str] = None
    virtual_disk_size: Optional[int] = None
    physical_disk_size: Optional[int] = None
    installed_packages: Optional[str] = None
    created_at: datetime
    updated_at: datetime
    completed_at: Optional[datetime] = None

    model_config = ConfigDict(from_attributes=True)


class MachineImageBuildListResponse(BaseModel):
    total: int
    builds: List[MachineImageBuildResponse]


# ---------------------------------------------------------------------------
# P7.2: Host Discovery & Deployment Readiness Models
# ---------------------------------------------------------------------------

class StorageVolumeInfo(BaseModel):
    mount: str
    filesystem: Optional[str] = None
    total_gb: float
    free_gb: float
    used_percent: float


class VMwareServiceInfo(BaseModel):
    name: str
    display_name: str
    status: str  # "RUNNING" | "STOPPED" | "NOT_INSTALLED" | "UNKNOWN"


class VMwareInstallInfo(BaseModel):
    installed: bool
    install_dir: Optional[str] = None
    version: Optional[str] = None
    vmrun_path: Optional[str] = None
    vdiskmanager_path: Optional[str] = None
    services: List[VMwareServiceInfo] = Field(default_factory=list)


class NetworkAdapterInfo(BaseModel):
    name: str
    description: str = ""
    adapter_type: str  # "ethernet" | "wifi" | "vmware_vmnet" | "virtual" | "other"
    status: str  # "UP" | "DOWN" | "UNKNOWN"
    is_vmware_vmnet: bool = False
    ipv4_addresses: List[str] = Field(default_factory=list)


class HostInventoryResponse(BaseModel):
    os_name: str
    os_version: str
    os_edition: Optional[str] = None
    architecture: str
    hostname: str
    cpu_model: Optional[str] = None
    cpu_physical_cores: Optional[int] = None
    cpu_logical_processors: int
    cpu_utilization_percent: Optional[float] = None
    memory_total_mb: int
    memory_available_mb: int
    memory_utilization_percent: float
    storage_volumes: List[StorageVolumeInfo] = Field(default_factory=list)
    vmware: VMwareInstallInfo
    network_adapters: List[NetworkAdapterInfo] = Field(default_factory=list)
    collected_at: datetime


class ReadinessStatus(str, Enum):
    PASS = "PASS"
    WARN = "WARN"
    FAIL = "FAIL"


class ReadinessCheckItem(BaseModel):
    id: str
    status: ReadinessStatus
    message: str
    remediation: Optional[str] = None
    blocks_operations: bool = False


class ReadinessReportResponse(BaseModel):
    overall_status: ReadinessStatus
    can_run_vm_operations: bool
    checks: List[ReadinessCheckItem] = Field(default_factory=list)
    checked_at: datetime



