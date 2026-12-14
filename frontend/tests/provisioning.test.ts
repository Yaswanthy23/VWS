import { describe, it, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { ApiClient, ApiError } from "@/lib/api/client";
import { InMemoryAuthProvider, setAuthProvider, hasPermission } from "@/lib/auth";
import {
  buildProvisionVMRequest,
  filterAvailableGoldenImages,
  formatInstallationDiagnostic,
  selectDefaultGoldenImage,
  validateCloudInitForm,
  validateGoldenImageDiskGb,
} from "@/lib/provisioning/goldenImage";
import type { MachineImageResponse } from "@/types/api";

function createMockFetch() {
  const calls: Array<{ url: string; options?: RequestInit }> = [];
  const queue: Array<() => Promise<Response>> = [];

  const fn = async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    calls.push({ url: input.toString(), options: init });
    if (queue.length > 0) {
      return queue.shift()!();
    }
    throw new Error(`Unexpected fetch call to ${input}`);
  };

  fn.calls = calls;
  fn.mockResolvedValueOnce = (res: {
    ok: boolean;
    status: number;
    json?: () => Promise<unknown>;
  }) => {
    queue.push(async () => ({
      ok: res.ok,
      status: res.status,
      statusText: res.ok ? "OK" : "Error",
      headers: new Headers({ "content-type": "application/json" }),
      json: res.json || (async () => ({})),
      text: async () => "",
    } as unknown as Response));
  };

  return fn;
}

describe("VM Provisioning API & Admin Authorization", () => {
  let mockFetch: ReturnType<typeof createMockFetch>;
  let client: ApiClient;
  let authProvider: InMemoryAuthProvider;

  beforeEach(() => {
    mockFetch = createMockFetch();
    client = new ApiClient({
      baseUrl: "http://127.0.0.1:8000",
      fetchFn: mockFetch as unknown as typeof fetch,
    });
    authProvider = new InMemoryAuthProvider();
    setAuthProvider(authProvider);
  });

  it("grants vm:create permission to admin only, denying operator and viewer", () => {
    assert.equal(hasPermission({ id: 1, username: "admin", role: "admin", permissions: ["*"] }, "vm:create"), true);
    assert.equal(
      hasPermission(
        { id: 2, username: "op", role: "operator", permissions: ["vm:read", "vm:control"] },
        "vm:create"
      ),
      false
    );
    assert.equal(
      hasPermission({ id: 3, username: "vw", role: "viewer", permissions: ["vm:read"] }, "vm:create"),
      false
    );
    assert.equal(hasPermission(null, "vm:create"), false);
  });

  it("fetches host resource diagnostics (GET /api/v1/vms/provision/host-info)", async () => {
    authProvider.setSession("admin-token", {
      id: 1,
      username: "admin",
      role: "admin",
      permissions: ["*"],
    });

    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 200,
      json: async () => ({
        cpu_count: 8,
        max_safe_cpus: 6,
        total_memory_mb: 16384,
        available_memory_mb: 10240,
        max_safe_memory_mb: 10240,
        storage_directories: [{ path: "C:\\mini-cloud\\vms_storage", total_gb: 500, free_gb: 200, exists: true }],
        total_storage_gb: 500,
        free_storage_gb: 200,
        supported_guest_os: [{ id: "ubuntu-64", label: "Ubuntu Linux (64-bit)", family: "Linux" }],
        supported_network_types: ["nat", "bridged", "hostonly"],
        iso_directories: ["C:\\mini-cloud\\isos"],
        available_isos: [],
      }),
    });

    const info = await client.vms.getProvisionHostInfo();
    assert.equal(info.cpu_count, 8);
    assert.equal(info.max_safe_cpus, 6);
    assert.equal(mockFetch.calls[0].url, "http://127.0.0.1:8000/api/v1/vms/provision/host-info");
    assert.equal((mockFetch.calls[0].options?.headers as Record<string, string>)["Authorization"], "Bearer admin-token");
  });

  it("submits provisioning payload (POST /api/v1/vms/provision) and surfaces errors", async () => {
    authProvider.setSession("admin-token", {
      id: 1,
      username: "admin",
      role: "admin",
      permissions: ["*"],
    });

    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 201,
      json: async () => ({
        vm: {
          id: 10,
          name: "Ubuntu-Prod",
          vmx_path: "C:\\mini-cloud\\vms_storage\\Ubuntu-Prod\\Ubuntu-Prod.vmx",
          status: "stopped",
          cpus: 2,
          memory_mb: 2048,
          guest_os: "ubuntu-64",
          created_at: "2026-11-25T10:00:00Z",
          updated_at: "2026-11-25T10:00:00Z",
        },
        started: false,
        start_error: null,
      }),
    });

    const res = await client.vms.provision({
      name: "Ubuntu-Prod",
      guest_os: "ubuntu-64",
      storage_directory: "C:\\mini-cloud\\vms_storage",
      cpus: 2,
      memory_mb: 2048,
      disk_gb: 20,
      network_mode: "nat",
      iso_path: null,
      start_after_creation: false,
    });

    assert.equal(res.vm.id, 10);
    assert.equal(res.started, false);
    assert.equal(mockFetch.calls[0].url, "http://127.0.0.1:8000/api/v1/vms/provision");
    assert.equal(mockFetch.calls[0].options?.method, "POST");

    mockFetch.mockResolvedValueOnce({
      ok: false,
      status: 409,
      json: async () => ({
        error: "ConflictError",
        message: "A virtual machine named 'Ubuntu-Prod' already exists.",
      }),
    });

    await assert.rejects(
      () =>
        client.vms.provision({
          name: "Ubuntu-Prod",
          guest_os: "ubuntu-64",
          storage_directory: "C:\\mini-cloud\\vms_storage",
          cpus: 2,
          memory_mb: 2048,
          disk_gb: 20,
          network_mode: "nat",
          start_after_creation: false,
        }),
      (err: unknown) => err instanceof ApiError && err.status === 409
    );
  });

  it("supports independent NAT and Bridged network_mode selection on provision", async () => {
    authProvider.setSession("admin-token", {
      id: 1,
      username: "admin",
      role: "admin",
      permissions: ["*"],
    });

    for (const mode of ["nat", "bridged"] as const) {
      mockFetch.mockResolvedValueOnce({
        ok: true,
        status: 201,
        json: async () => ({
          vm: {
            id: mode === "nat" ? 11 : 12,
            name: `VM-${mode}`,
            vmx_path: `C:\\mini-cloud\\vms_storage\\VM-${mode}\\VM-${mode}.vmx`,
            status: "stopped",
            cpus: 2,
            memory_mb: 2048,
            guest_os: "ubuntu-64",
            created_at: "2026-12-07T00:00:00Z",
            updated_at: "2026-12-07T00:00:00Z",
          },
          started: false,
        }),
      });

      const res = await client.vms.provision({
        name: `VM-${mode}`,
        guest_os: "ubuntu-64",
        storage_directory: "C:\\mini-cloud\\vms_storage",
        cpus: 2,
        memory_mb: 2048,
        disk_gb: 20,
        network_mode: mode,
        iso_path: "C:\\isos\\ubuntu-24.04.4-live-server-amd64.iso",
        start_after_creation: false,
      });
      assert.equal(res.vm.name, `VM-${mode}`);
      const sentBody = JSON.parse(String(mockFetch.calls[mockFetch.calls.length - 1].options?.body));
      assert.equal(sentBody.network_mode, mode);
    }
  });
});

describe("Golden Image Provisioning Integration (P6.4-C)", () => {
  const availableUbuntuImage: MachineImageResponse = {
    id: 1,
    name: "ubuntu-24.04-minimal",
    description: "Clean Ubuntu 24.04 LTS Golden Image",
    os_type: "ubuntu",
    os_version: "24.04",
    image_version: "1.0.0",
    disk_path: "C:\\mini-cloud\\images\\ubuntu-24.04-minimal-1.0.0.vmdk",
    disk_format: "monolithicSparse",
    disk_controller: "lsilogic",
    firmware_type: "bios",
    virtual_disk_size: 20,
    physical_disk_size: 7354974208,
    checksum_sha256: "fe11cf323d78a9de299455d23c139a8e65ae13da25ef3da464373807918809c0",
    status: "AVAILABLE",
    validation_status: "PASSED",
    dependent_vm_count: 1,
    created_at: "2026-12-08T00:00:00Z",
    updated_at: "2026-12-08T00:00:00Z",
  };

  const failedImage: MachineImageResponse = {
    ...availableUbuntuImage,
    id: 2,
    name: "ubuntu-broken",
    image_version: "0.9.0",
    status: "FAILED",
    validation_status: "FAILED",
  };

  const unvalidatedImage: MachineImageResponse = {
    ...availableUbuntuImage,
    id: 3,
    name: "ubuntu-pending",
    image_version: "1.1.0",
    status: "AVAILABLE",
    validation_status: "PENDING",
  };

  let mockFetch: ReturnType<typeof createMockFetch>;
  let client: ApiClient;
  let authProvider: InMemoryAuthProvider;

  beforeEach(() => {
    mockFetch = createMockFetch();
    client = new ApiClient({
      baseUrl: "http://127.0.0.1:8000",
      fetchFn: mockFetch as unknown as typeof fetch,
    });
    authProvider = new InMemoryAuthProvider();
    setAuthProvider(authProvider);
    authProvider.setSession("admin-token", {
      id: 1,
      username: "admin",
      role: "admin",
      permissions: ["*"],
    });
  });

  it("fetches Golden Images from GET /api/v1/images and filters AVAILABLE + PASSED only", async () => {
    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 200,
      json: async () => ({
        total: 3,
        images: [failedImage, unvalidatedImage, availableUbuntuImage],
      }),
    });

    const list = await client.images.list();
    assert.equal(list.total, 3);
    assert.equal(mockFetch.calls[0].url, "http://127.0.0.1:8000/api/v1/images");

    const filtered = filterAvailableGoldenImages(list.images);
    assert.equal(filtered.length, 1);
    assert.equal(filtered[0].id, 1);
    assert.equal(filtered[0].name, "ubuntu-24.04-minimal");

    const defaulted = selectDefaultGoldenImage(list.images);
    assert.equal(defaulted?.id, 1);
  });

  it("returns null default image when no AVAILABLE + PASSED images exist", () => {
    assert.equal(filterAvailableGoldenImages([failedImage, unvalidatedImage]).length, 0);
    assert.equal(selectDefaultGoldenImage([failedImage, unvalidatedImage]), null);
  });

  it("constructs Golden Image ProvisionVMRequest with source_image_id and cloud_init", async () => {
    const payload = buildProvisionVMRequest({
      creationMethod: "golden_image",
      name: "app-vm-01",
      description: "Golden Image VM",
      guestOs: "ubuntu-64",
      storageDirectory: "C:\\mini-cloud\\vms_storage",
      cpus: 2,
      memoryMb: 2048,
      diskGb: 25,
      networkMode: "nat",
      startAfterCreation: true,
      selectedImage: availableUbuntuImage,
      cloudInit: {
        realName: "App Admin",
        hostname: "app-vm-01",
        username: "ubuntu",
        sshPublicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKey user@host",
        password: "",
        confirmPassword: "",
      },
      isoPath: "",
      autoinstallEnabled: false,
      autoinstallRealName: "",
      autoinstallHostname: "",
      autoinstallUsername: "",
      autoinstallPassword: "",
    });

    assert.equal(payload.source_image_id, 1);
    assert.equal(payload.guest_os, "ubuntu-64");
    assert.equal(payload.iso_path, null);
    assert.equal(payload.autoinstall, undefined);
    assert.deepEqual(payload.cloud_init, {
      real_name: "App Admin",
      hostname: "app-vm-01",
      username: "ubuntu",
      allow_ssh_password: false,
      ssh_authorized_keys: ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKey user@host"],
    });

    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 201,
      json: async () => ({
        vm: {
          id: 20,
          name: "app-vm-01",
          vmx_path: "C:\\mini-cloud\\vms_storage\\app-vm-01\\app-vm-01.vmx",
          status: "running",
          cpus: 2,
          memory_mb: 2048,
          disk_gb: 25,
          guest_os: "ubuntu-64",
          source_image_id: 1,
          created_at: "2026-12-08T00:00:00Z",
          updated_at: "2026-12-08T00:00:00Z",
        },
        started: true,
      }),
    });

    const res = await client.vms.provision(payload);
    assert.equal(res.vm.source_image_id, 1);
    const sentBody = JSON.parse(String(mockFetch.calls[0].options?.body));
    assert.equal(sentBody.source_image_id, 1);
    assert.equal(sentBody.cloud_init.hostname, "app-vm-01");
  });

  it("rejects unavailable or unvalidated Golden Image during payload construction", () => {
    assert.throws(
      () =>
        buildProvisionVMRequest({
          creationMethod: "golden_image",
          name: "bad-vm",
          description: "",
          guestOs: "ubuntu-64",
          storageDirectory: "C:\\mini-cloud\\vms_storage",
          cpus: 2,
          memoryMb: 2048,
          diskGb: 20,
          networkMode: "nat",
          startAfterCreation: false,
          selectedImage: failedImage,
          cloudInit: {
            realName: "Ubuntu User",
            hostname: "bad-vm",
            username: "ubuntu",
            sshPublicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKey user@host",
            password: "",
            confirmPassword: "",
          },
          isoPath: "",
          autoinstallEnabled: false,
          autoinstallRealName: "",
          autoinstallHostname: "",
          autoinstallUsername: "",
          autoinstallPassword: "",
        }),
      /not available/
    );
  });

  it("validates disk capacity >= image virtual_disk_size and cloud-init inputs", () => {
    assert.match(
      validateGoldenImageDiskGb(10, availableUbuntuImage, 100) || "",
      /cannot be smaller than/
    );
    assert.equal(validateGoldenImageDiskGb(20, availableUbuntuImage, 100), null);
    assert.equal(validateGoldenImageDiskGb(40, availableUbuntuImage, 100), null);

    assert.match(
      validateCloudInitForm({
        realName: "User",
        hostname: "Invalid_Host",
        username: "ubuntu",
        sshPublicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKey user@host",
        password: "",
        confirmPassword: "",
      }) || "",
      /hostname/
    );

    // Empty SSH public key is allowed (backend generates ephemeral Ed25519 keypair)
    assert.equal(
      validateCloudInitForm({
        realName: "User",
        hostname: "valid-host",
        username: "ubuntu",
        sshPublicKey: "",
        password: "",
        confirmPassword: "",
      }),
      null
    );

    // Custom SSH public key without privateKey or allowSshPassword+password is rejected
    assert.match(
      validateCloudInitForm({
        realName: "User",
        hostname: "valid-host",
        username: "ubuntu",
        sshPublicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKey user@host",
        password: "",
        confirmPassword: "",
      }) || "",
      /private key/
    );

    // Custom SSH public key with matching privateKey is accepted
    assert.equal(
      validateCloudInitForm({
        realName: "User",
        hostname: "valid-host",
        username: "ubuntu",
        sshPublicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKey user@host",
        privateKey: "-----BEGIN OPENSSH PRIVATE KEY-----\nMOCK\n-----END OPENSSH PRIVATE KEY-----",
        password: "",
        confirmPassword: "",
      }),
      null
    );
  });

  it("preserves ISO installation payload construction without source_image_id or cloud_init", () => {
    const payload = buildProvisionVMRequest({
      creationMethod: "iso",
      name: "iso-vm-01",
      description: "",
      guestOs: "ubuntu-64",
      storageDirectory: "C:\\mini-cloud\\vms_storage",
      cpus: 2,
      memoryMb: 2048,
      diskGb: 20,
      networkMode: "bridged",
      startAfterCreation: true,
      selectedImage: availableUbuntuImage,
      cloudInit: {
        realName: "Ubuntu User",
        hostname: "ignored",
        username: "ubuntu",
        sshPublicKey: "",
        password: "",
        confirmPassword: "",
      },
      isoPath: "C:\\isos\\ubuntu-24.04.4-live-server-amd64.iso",
      autoinstallEnabled: true,
      autoinstallRealName: "ISO Admin",
      autoinstallHostname: "iso-vm-01",
      autoinstallUsername: "ubuntu",
      autoinstallPassword: "StrongPassword123",
    });

    assert.equal(payload.source_image_id, undefined);
    assert.equal(payload.cloud_init, undefined);
    assert.equal(payload.iso_path, "C:\\isos\\ubuntu-24.04.4-live-server-amd64.iso");
    assert.equal(payload.autoinstall?.enabled, true);
    assert.equal(payload.autoinstall?.hostname, "iso-vm-01");
  });

  it("parses structured backend failure codes into actionable UI diagnostics", () => {
    const bridged = formatInstallationDiagnostic(
      "[BRIDGED_GUEST_IP_UNAVAILABLE] VM 2 (bridged, MAC 00:0c:29:a5:e6:71): cannot determine guest IP address within 300s."
    );
    assert.equal(bridged.code, "BRIDGED_GUEST_IP_UNAVAILABLE");
    assert.equal(bridged.title, "Bridged Guest IP Unavailable");
    assert.match(bridged.hint || "", /Wi-Fi/);

    const fallback = formatInstallationDiagnostic("Legacy failure message");
    assert.equal(fallback.code, null);
    assert.equal(fallback.title, "Provisioning Failed");
    assert.equal(fallback.message, "Legacy failure message");
  });
});
