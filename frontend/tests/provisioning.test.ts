import { describe, it, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { ApiClient, ApiError } from "@/lib/api/client";
import { InMemoryAuthProvider, setAuthProvider, hasPermission } from "@/lib/auth";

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
});
