import type {
  CloudInitProvisionConfig,
  MachineImageResponse,
  NetworkMode,
  ProvisionVMRequest,
} from "@/types/api";

export type CreationMethod = "golden_image" | "iso";

const HOSTNAME_REGEX = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const USERNAME_REGEX = /^[a-z_][a-z0-9_-]{0,31}$/;
const SSH_PUBKEY_PREFIXES = [
  "ssh-ed25519 ",
  "ssh-rsa ",
  "ecdsa-sha2-nistp256 ",
  "ecdsa-sha2-nistp384 ",
  "ecdsa-sha2-nistp521 ",
  "sk-ssh-ed25519@openssh.com ",
  "sk-ecdsa-sha2-nistp256@openssh.com ",
];

/**
 * Filter machine images to only those that are AVAILABLE and PASSED validation.
 */
export function filterAvailableGoldenImages(
  images: MachineImageResponse[]
): MachineImageResponse[] {
  return images.filter(
    (img) => img.status === "AVAILABLE" && img.validation_status === "PASSED"
  );
}

/**
 * Select the default general-purpose Ubuntu Golden Image when available.
 */
export function selectDefaultGoldenImage(
  images: MachineImageResponse[]
): MachineImageResponse | null {
  const available = filterAvailableGoldenImages(images);
  if (available.length === 0) return null;

  const preferredMinimal = available.find(
    (img) => img.name.toLowerCase() === "ubuntu-24.04-minimal"
  );
  if (preferredMinimal) return preferredMinimal;

  const ubuntuImage = available.find(
    (img) =>
      img.os_type.toLowerCase().includes("ubuntu") ||
      img.name.toLowerCase().includes("ubuntu")
  );
  return ubuntuImage ?? available[0];
}

/**
 * Validate disk capacity against the selected Golden Image's virtual disk size.
 */
export function validateGoldenImageDiskGb(
  diskGb: number,
  image: MachineImageResponse | null,
  maxDiskGb: number
): string | null {
  if (!Number.isInteger(diskGb) || diskGb < 1 || diskGb > maxDiskGb) {
    return `Disk size must be between 1 and ${maxDiskGb} GiB.`;
  }
  if (image && diskGb < image.virtual_disk_size) {
    return `Disk capacity (${diskGb} GiB) cannot be smaller than the selected Golden Image's virtual disk size (${image.virtual_disk_size} GiB).`;
  }
  return null;
}

export interface CloudInitFormValues {
  realName: string;
  hostname: string;
  username: string;
  sshPublicKey: string;
  password: string;
  confirmPassword: string;
  privateKey?: string;
  allowSshPassword?: boolean;
}

/**
 * Validate cloud-init fields for Golden Image provisioning.
 */
export function validateCloudInitForm(values: CloudInitFormValues): string | null {
  const hostname = values.hostname.trim().toLowerCase();
  const username = values.username.trim();
  const sshKey = values.sshPublicKey.trim();
  const privateKey = (values.privateKey || "").trim();
  const password = values.password;
  const allowSshPassword = Boolean(values.allowSshPassword);

  if (!hostname) {
    return "Guest hostname is required for Golden Image provisioning.";
  }
  if (!HOSTNAME_REGEX.test(hostname)) {
    return "Guest hostname must be 1–63 lowercase letters, digits, or hyphens (cannot start or end with a hyphen).";
  }

  if (!username) {
    return "Guest username is required for Golden Image provisioning.";
  }
  if (!USERNAME_REGEX.test(username)) {
    return "Guest username must start with a lowercase letter or underscore and contain only lowercase letters, digits, hyphens, or underscores (max 32 chars).";
  }

  if (password) {
    if (password.length < 6) {
      return "Guest password must be at least 6 characters.";
    }
    if (password !== values.confirmPassword) {
      return "Guest password and confirmation do not match.";
    }
  }

  if (allowSshPassword && !password) {
    return "A guest password is required when SSH password authentication is enabled.";
  }

  if (sshKey) {
    const hasValidPrefix = SSH_PUBKEY_PREFIXES.some((prefix) =>
      sshKey.startsWith(prefix)
    );
    if (!hasValidPrefix || sshKey.includes("\n") || sshKey.includes("\r")) {
      return "SSH public key must be a valid single-line OpenSSH public key (e.g. ssh-ed25519 or ssh-rsa).";
    }
    if (!privateKey && !(allowSshPassword && password)) {
      return "When supplying a custom SSH public key, provide the matching private key for VWS readiness verification or enable SSH password authentication with a password (or leave SSH Public Key blank to auto-generate an Ed25519 keypair).";
    }
  }

  return null;
}

export interface BuildProvisionPayloadInput {
  creationMethod: CreationMethod;
  name: string;
  description: string;
  guestOs: string;
  storageDirectory: string;
  cpus: number;
  memoryMb: number;
  diskGb: number;
  networkMode: NetworkMode;
  startAfterCreation: boolean;
  // Golden Image fields
  selectedImage: MachineImageResponse | null;
  cloudInit: CloudInitFormValues;
  // ISO fields
  isoPath: string;
  autoinstallEnabled: boolean;
  autoinstallRealName: string;
  autoinstallHostname: string;
  autoinstallUsername: string;
  autoinstallPassword: string;
}

/**
 * Construct a ProvisionVMRequest for either Golden Image or ISO Installation.
 */
export function buildProvisionVMRequest(
  input: BuildProvisionPayloadInput
): ProvisionVMRequest {
  const base = {
    name: input.name.trim(),
    description: input.description.trim() || null,
    storage_directory: input.storageDirectory,
    cpus: input.cpus,
    memory_mb: input.memoryMb,
    disk_gb: input.diskGb,
    network_mode: input.networkMode,
    start_after_creation: input.startAfterCreation,
  };

  if (input.creationMethod === "golden_image") {
    if (!input.selectedImage) {
      throw new Error("A Golden Image must be selected.");
    }
    if (
      input.selectedImage.status !== "AVAILABLE" ||
      input.selectedImage.validation_status !== "PASSED"
    ) {
      throw new Error("Selected Golden Image is not available for provisioning.");
    }

    const sshKey = input.cloudInit.sshPublicKey.trim();
    const password = input.cloudInit.password;
    const privateKey = input.cloudInit.privateKey?.trim();
    const allowSshPassword = Boolean(input.cloudInit.allowSshPassword && password);

    const cloudInitPayload: CloudInitProvisionConfig = {
      real_name: input.cloudInit.realName.trim() || "Ubuntu User",
      hostname: input.cloudInit.hostname.trim().toLowerCase(),
      username: input.cloudInit.username.trim(),
      allow_ssh_password: allowSshPassword,
      ...(sshKey ? { ssh_authorized_keys: [sshKey] } : {}),
      ...(password ? { password } : {}),
      ...(privateKey ? { private_key: privateKey } : {}),
    };

    return {
      ...base,
      guest_os: "ubuntu-64",
      source_image_id: input.selectedImage.id,
      cloud_init: cloudInitPayload,
      iso_path: null,
    };
  }

  return {
    ...base,
    guest_os: input.guestOs,
    iso_path: input.isoPath || null,
    ...(input.autoinstallEnabled
      ? {
          autoinstall: {
            enabled: true,
            real_name: input.autoinstallRealName.trim(),
            hostname: input.autoinstallHostname.trim().toLowerCase(),
            username: input.autoinstallUsername.trim(),
            password: input.autoinstallPassword,
          },
        }
      : {}),
  };
}

export interface InstallationDiagnosticDisplay {
  code: string | null;
  title: string;
  message: string;
  hint: string | null;
}

const DIAGNOSTIC_META: Record<string, { title: string; hint: string }> = {
  BRIDGED_GUEST_IP_UNAVAILABLE: {
    title: "Bridged Guest IP Unavailable",
    hint: "On Wi-Fi adapters, router/AP MAC filtering can block bridged DHCP/ARP before VMware Tools starts. Use NAT for automated provisioning, connect via wired Ethernet, or set a guest IP override in SSH Credentials.",
  },
  GUEST_IP_DISCOVERY_TIMEOUT: {
    title: "Guest IP Discovery Timeout",
    hint: "VWS could not discover an IPv4 address via DHCP leases, VMware Tools, or ARP. Verify the guest booted cleanly and VMware DHCP/Tools are active.",
  },
  SSH_PORT_UNREACHABLE: {
    title: "SSH Port Unreachable",
    hint: "The guest IP was discovered, but TCP port 22 did not accept connections. Verify openssh-server is running and no firewall is blocking port 22.",
  },
  SSH_AUTHENTICATION_FAILED: {
    title: "SSH Authentication Failed",
    hint: "Verify the guest username, SSH keypair, or password settings match the cloud-init/autoinstall configuration.",
  },
  SSH_HOST_KEY_MISMATCH: {
    title: "SSH Host Key Mismatch",
    hint: "The guest SSH host key did not match known_hosts. Inspect the host key fingerprint on the VM details page before trusting it.",
  },
  CLOUD_INIT_TIMEOUT: {
    title: "Cloud-Init Readiness Timeout",
    hint: "SSH connected, but cloud-init did not complete in time. Check /var/log/cloud-init.log inside the guest console.",
  },
};

/**
 * Parse structured backend failure codes ([CODE] message) into actionable UI diagnostics.
 */
export function formatInstallationDiagnostic(
  errorMessage: string
): InstallationDiagnosticDisplay {
  const match = errorMessage.match(/^\[([A-Z0-9_]+)\]\s*(.+)$/);
  if (match) {
    const code = match[1];
    const message = match[2];
    const meta = DIAGNOSTIC_META[code];
    return {
      code,
      title: meta?.title ?? code.replace(/_/g, " "),
      message,
      hint: meta?.hint ?? null,
    };
  }
  return {
    code: null,
    title: "Provisioning Failed",
    message: errorMessage,
    hint: null,
  };
}
