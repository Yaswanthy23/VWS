/**
 * MiniCloud Domain and API Models
 * Strictly mirrors backend schemas defined in backend/app/models/domain.py
 */

export type VMStatus = "running" | "stopped" | "suspended" | "unknown";

export type VMAction = "start" | "stop" | "reset" | "suspend" | "status";

export type PowerMode = "soft" | "hard";

export type AuditStatus = "in_progress" | "success" | "failed" | "timeout";

export type SSHAuthType = "password" | "private_key";

export interface VMSpecs {
  display_name: string;
  guest_os: string;
  cpus: number;
  memory_mb: number;
  checkpoint_state?: string | null;
}

export interface RegisterVMRequest {
  vmx_path: string;
  name?: string | null;
  description?: string | null;
}

export interface PowerActionRequest {
  action: VMAction;
  mode?: PowerMode;
  gui?: boolean;
  confirm?: boolean;
}

export interface StartVMRequest {
  gui?: boolean;
}

export interface StopVMRequest {
  mode?: PowerMode;
  confirm?: boolean;
}

// Empty body for POST /api/v1/vms/{id}/restart
export type GracefulRestartRequest = Record<string, never>;

export interface HardResetRequest {
  confirm?: boolean;
}

export interface SuspendVMRequest {
  mode?: PowerMode;
}

export interface VMResponse {
  id: number;
  name: string;
  vmx_path: string;
  status: VMStatus;
  description?: string | null;
  cpus: number;
  memory_mb: number;
  disk_gb?: number | null;
  guest_os: string;
  source_image_id?: number | null;
  disk_physical_bytes?: number | null;
  ownership_status?: VMOwnershipStatus;
  inventory_status?: VMInventoryStatus;
  inventory_detail?: string | null;
  created_at: string;
  updated_at: string;
}

export type VMInventoryStatus =
  | "available"
  | "vmx_missing"
  | "storage_unavailable"
  | "permission_denied"
  | "hypervisor_unavailable";

export type VMOwnershipStatus =
  | "PROTECTED_EXTERNAL"
  | "VWS_MANAGED"
  | "UNCLASSIFIED";

export interface VMOwnershipUpdateRequest {
  ownership_status: VMOwnershipStatus;
  reason?: string | null;
}

export interface UpdateVMHardwareRequest {
  cpus?: number;
  memory_mb?: number;
  disk_gb?: number;
}

export interface DiscoveredVM {
  vmx_path: string;
  display_name: string;
  guest_os: string;
  cpus: number;
  memory_mb: number;
  status: VMStatus;
  is_registered: boolean;
  registered_vm_id?: number | null;
  ownership_status?: VMOwnershipStatus;
}

export interface DiscoveryResponse {
  scanned_directories: string[];
  total_found: number;
  vms: DiscoveredVM[];
}

export interface AuditLogResponse {
  id: number;
  timestamp: string;
  vm_id?: number | null;
  vm_name?: string | null;
  vmx_path?: string | null;
  action: string;
  mode?: string | null;
  status: AuditStatus;
  execution_time_ms?: number | null;
  error_message?: string | null;
  client_ip?: string | null;
}

export interface VMCredentialCreateRequest {
  auth_type: SSHAuthType;
  username: string;
  port?: number;
  host_override?: string | null;
  secret: string;
  passphrase?: string | null;
}

export interface VMCredentialResponse {
  id: number;
  vm_id: number;
  auth_type: SSHAuthType;
  username: string;
  port: number;
  host_override?: string | null;
  has_passphrase: boolean;
  key_version: string;
  created_at: string;
  updated_at: string;
}

export interface VMCredentialDeleteResponse {
  deleted: boolean;
  vm_id: number;
}

export interface SSHTestConnectionRequest {
  host?: string | null;
  timeout_seconds?: number;
}

export interface SSHTestConnectionResponse {
  success: boolean;
  message: string;
  host: string;
  port: number;
  latency_ms?: number | null;
  server_banner?: string | null;
}

export interface TerminalTicketResponse {
  ticket: string;
  expires_in_seconds: number;
  websocket_url: string;
}

export interface TerminalResizeMessage {
  action: "resize";
  cols: number;
  rows: number;
}

export interface HealthResponse {
  status: string;
  app: string;
  version: string;
}

// ==========================================
// Authentication & Session Schemas (F5.1)
// ==========================================

export interface UserMetadata {
  id: number;
  username: string;
  role: string;
  permissions: string[];
}

export interface LoginRequest {
  username: string;
  password: string;
}

export interface LoginResponse {
  access_token: string;
  token_type: string;
  expires_in: number;
  user: UserMetadata;
}

export interface UserInfoResponse {
  id: number;
  username: string;
  role: string;
  permissions: string[];
  is_active: boolean;
}

export interface LogoutResponse {
  message: string;
}

// ==========================================
// VM Provisioning Schemas
// ==========================================

export type NetworkMode = "nat" | "bridged" | "hostonly";

export interface GuestOSInfo {
  id: string;
  label: string;
  family: string;
}

export interface StorageDirectoryInfo {
  path: string;
  total_gb: number;
  free_gb: number;
  exists: boolean;
}

export interface ISOFileInfo {
  path: string;
  filename: string;
  size_mb: number;
  directory: string;
}

export interface HostResourceInfoResponse {
  cpu_count: number;
  max_safe_cpus: number;
  total_memory_mb: number;
  available_memory_mb: number;
  max_safe_memory_mb: number;
  storage_directories: StorageDirectoryInfo[];
  total_storage_gb: number;
  free_storage_gb: number;
  supported_guest_os: GuestOSInfo[];
  supported_network_types: NetworkMode[];
  iso_directories: string[];
  available_isos: ISOFileInfo[];
}

export type InstallationStatus =
  | "INSTALLATION_PENDING"
  | "INSTALLER_BOOTING"
  | "INSTALLING"
  | "REBOOTING"
  | "VERIFYING_GUEST"
  | "READY"
  | "FAILED";

export interface AutoinstallProvisionConfig {
  enabled: boolean;
  real_name: string;
  hostname: string;
  username: string;
  password: string;
}

export interface VMInstallationSummary {
  id: number;
  vm_id: number;
  status: InstallationStatus;
  hostname: string;
  username: string;
  instance_id: string;
  created_at: string;
  updated_at: string;
}

/**
 * Detailed installation record returned by GET /api/v1/vms/{id}/installation.
 * Never contains seed_iso_path, boot_iso_path, real_name, or any credential data.
 */
export interface VMInstallationDetailResponse {
  id: number;
  vm_id: number;
  status: InstallationStatus;
  phase_detail?: string | null;
  hostname: string;
  username: string;
  instance_id: string;
  error_message?: string | null;
  created_at: string;
  updated_at: string;
  completed_at?: string | null;
}

export type ImageStatus =
  | "CREATING"
  | "VALIDATING"
  | "AVAILABLE"
  | "FAILED"
  | "DELETING";

export type ImageValidationStatus = "PENDING" | "PASSED" | "FAILED";

export interface MachineImageResponse {
  id: number;
  name: string;
  description?: string | null;
  os_type: string;
  os_version: string;
  image_version: string;
  disk_path?: string | null;
  disk_format: string;
  disk_controller: string;
  firmware_type: string;
  virtual_disk_size: number;
  physical_disk_size: number;
  checksum_sha256?: string | null;
  status: ImageStatus;
  validation_status: ImageValidationStatus;
  dependent_vm_count: number;
  created_at: string;
  updated_at: string;
}

export interface MachineImageListResponse {
  total: number;
  images: MachineImageResponse[];
}

export interface CloudInitProvisionConfig {
  real_name?: string;
  hostname: string;
  username: string;
  password?: string | null;
  ssh_authorized_keys?: string[] | null;
  private_key?: string | null;
  allow_ssh_password?: boolean;
}

export interface ProvisionVMRequest {
  name: string;
  description?: string | null;
  guest_os: string;
  storage_directory: string;
  cpus: number;
  memory_mb: number;
  disk_gb: number;
  network_mode: NetworkMode;
  iso_path?: string | null;
  start_after_creation: boolean;
  autoinstall?: AutoinstallProvisionConfig | null;
  source_image_id?: number | null;
  cloud_init?: CloudInitProvisionConfig | null;
}

export interface ProvisionVMResponse {
  vm: VMResponse;
  started: boolean;
  start_error?: string | null;
  installation?: VMInstallationSummary | null;
}

// P7.2: Host Discovery & Deployment Readiness Types
export interface StorageVolumeInfo {
  mount: string;
  filesystem?: string | null;
  total_gb: number;
  free_gb: number;
  used_percent: number;
}

export interface VMwareServiceInfo {
  name: string;
  display_name: string;
  status: string;
}

export interface VMwareInstallInfo {
  installed: boolean;
  install_dir?: string | null;
  version?: string | null;
  vmrun_path?: string | null;
  vdiskmanager_path?: string | null;
  services: VMwareServiceInfo[];
}

export interface NetworkAdapterInfo {
  name: string;
  description: string;
  adapter_type: string;
  status: string;
  is_vmware_vmnet: boolean;
  ipv4_addresses: string[];
}

export interface HostInventoryResponse {
  os_name: string;
  os_version: string;
  os_edition?: string | null;
  architecture: string;
  hostname: string;
  cpu_model?: string | null;
  cpu_physical_cores?: number | null;
  cpu_logical_processors: number;
  cpu_utilization_percent?: number | null;
  memory_total_mb: number;
  memory_available_mb: number;
  memory_utilization_percent: number;
  storage_volumes: StorageVolumeInfo[];
  vmware: VMwareInstallInfo;
  network_adapters: NetworkAdapterInfo[];
  collected_at: string;
}

export type ReadinessStatus = "PASS" | "WARN" | "FAIL";

export interface ReadinessCheckItem {
  id: string;
  status: ReadinessStatus;
  message: string;
  remediation?: string | null;
  blocks_operations: boolean;
}

export interface ReadinessReportResponse {
  overall_status: ReadinessStatus;
  can_run_vm_operations: boolean;
  checks: ReadinessCheckItem[];
  checked_at: string;
}

/**
 * Standard typed API error representing backend error payloads.
 */
export interface ApiErrorResponse {
  error?: string;
  message?: string;
  detail?: string | Array<{ loc?: (string | number)[]; msg: string; type?: string }>;
  details?: Record<string, unknown> | null;
}

export interface MCPAuthorizeRequest {
  client_id: string;
  redirect_uri: string;
  code_challenge: string;
  code_challenge_method: "S256";
  state: string;
  scope: string;
  resource?: string;
  consent: boolean;
}

export interface OAuthClientInfoResponse {
  client_id: string;
  client_name: string;
  scope: string;
}

export interface MCPAuthorizeResponse {
  code: string;
  state: string;
  redirect_to: string;
  expires_in: number;
}
