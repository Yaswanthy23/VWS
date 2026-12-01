from datetime import datetime
from enum import Enum
from typing import Optional, List
from pydantic import BaseModel, Field, ConfigDict


class VMStatus(str, Enum):
    RUNNING = "running"
    STOPPED = "stopped"
    SUSPENDED = "suspended"
    UNKNOWN = "unknown"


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


class VMResponse(BaseModel):
    id: int
    name: str
    vmx_path: str
    status: VMStatus
    description: Optional[str] = None
    cpus: int
    memory_mb: int
    disk_gb: Optional[int] = None
    guest_os: str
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


class VMInstallationSummary(BaseModel):
    id: int
    vm_id: int
    status: InstallationStatus
    hostname: str
    username: str
    instance_id: str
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
    start_after_creation: bool = Field(default=False, description="Whether to power on the VM after creation")
    autoinstall: Optional[AutoinstallProvisionConfig] = Field(
        default=None,
        description="Optional unattended Ubuntu Autoinstall configuration",
    )


class ProvisionVMResponse(BaseModel):
    vm: VMResponse
    started: bool = False
    start_error: Optional[str] = None
    installation: Optional[VMInstallationSummary] = None


