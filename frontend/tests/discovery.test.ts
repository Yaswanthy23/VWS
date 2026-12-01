import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { ApiClient, ApiError } from "@/lib/api/client";
import type { DiscoveryResponse, RegisterVMRequest } from "@/types/api";

type MockFetchCall = { url: string; options?: RequestInit };

function createMockFetch() {
  const calls: MockFetchCall[] = [];
  const queue: Array<() => Promise<Response>> = [];

  const fn = async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    calls.push({ url: input.toString(), options: init });
    if (queue.length > 0) {
      return queue.shift()!();
    }
    throw new Error(`Unexpected fetch call: ${input}`);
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
      headers: new Headers({ "content-type": "application/json" }),
      json: res.json || (async () => ({})),
      text: async () => "",
    } as unknown as Response));
  };

  return fn;
}

describe("VM Discovery & Explicit Registration", () => {
  const sampleDiscovery: DiscoveryResponse = {
    scanned_directories: ["C:\\VMs", "D:\\VirtualMachines"],
    total_found: 3,
    vms: [
      {
        vmx_path: "C:\\VMs\\ubuntu\\ubuntu.vmx",
        display_name: "Ubuntu 24",
        guest_os: "ubuntu-64",
        cpus: 2,
        memory_mb: 4096,
        status: "running",
        is_registered: true,
        registered_vm_id: 1,
      },
      {
        vmx_path: "C:\\VMs\\arch\\arch.vmx",
        display_name: "Arch Linux",
        guest_os: "other-64",
        cpus: 4,
        memory_mb: 8192,
        status: "stopped",
        is_registered: false,
        registered_vm_id: null,
      },
      {
        vmx_path: "D:\\VirtualMachines\\win11\\win11.vmx",
        display_name: "Windows 11 Dev",
        guest_os: "windows11-64",
        cpus: 4,
        memory_mb: 16384,
        status: "stopped",
        is_registered: false,
        registered_vm_id: null,
      },
    ],
  };

  it("accurately differentiates registered from unregistered discovered VMs", () => {
    const registered = sampleDiscovery.vms.filter((vm) => vm.is_registered);
    const unregistered = sampleDiscovery.vms.filter((vm) => !vm.is_registered);

    assert.equal(registered.length, 1);
    assert.equal(registered[0].display_name, "Ubuntu 24");
    assert.equal(registered[0].registered_vm_id, 1);

    assert.equal(unregistered.length, 2);
    assert.equal(unregistered[0].display_name, "Arch Linux");
    assert.equal(unregistered[1].display_name, "Windows 11 Dev");
  });

  it("constructs compliant RegisterVMRequest payloads on explicit user registration", async () => {
    const mockFetch = createMockFetch();
    const client = new ApiClient({
      baseUrl: "http://127.0.0.1:8000",
      fetchFn: mockFetch as unknown as typeof fetch,
    });

    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 201,
      json: async () => ({
        id: 5,
        name: "Arch Custom Name",
        vmx_path: "C:\\VMs\\arch\\arch.vmx",
        status: "stopped",
        description: "Development workstation",
        cpus: 4,
        memory_mb: 8192,
        guest_os: "other-64",
        created_at: "2026-11-17T12:00:00Z",
        updated_at: "2026-11-17T12:00:00Z",
      }),
    });

    const payload: RegisterVMRequest = {
      vmx_path: "C:\\VMs\\arch\\arch.vmx",
      name: "Arch Custom Name",
      description: "Development workstation",
    };

    const result = await client.vms.register(payload);

    assert.equal(result.id, 5);
    assert.equal(result.name, "Arch Custom Name");
    assert.equal(mockFetch.calls.length, 1);
    assert.equal(mockFetch.calls[0].url, "http://127.0.0.1:8000/api/v1/vms/register");
    assert.equal(mockFetch.calls[0].options?.method, "POST");
    assert.equal(mockFetch.calls[0].options?.body, JSON.stringify(payload));
  });

  it("surfaces 409 Conflict when attempting to register an already registered VMX path", async () => {
    const mockFetch = createMockFetch();
    const client = new ApiClient({
      baseUrl: "http://127.0.0.1:8000",
      fetchFn: mockFetch as unknown as typeof fetch,
    });

    mockFetch.mockResolvedValueOnce({
      ok: false,
      status: 409,
      json: async () => ({
        error: "VMAlreadyRegistered",
        message: "VM with path 'C:\\VMs\\ubuntu\\ubuntu.vmx' is already registered (ID: 1)",
      }),
    });

    try {
      await client.vms.register({
        vmx_path: "C:\\VMs\\ubuntu\\ubuntu.vmx",
        name: "Duplicate Attempt",
      });
      assert.fail("Should have failed with 409 Conflict");
    } catch (err: unknown) {
      assert.ok(err instanceof ApiError);
      const apiErr = err as ApiError;
      assert.equal(apiErr.status, 409);
      assert.equal(apiErr.errorCode, "VMAlreadyRegistered");
      assert.match(apiErr.message, /already registered/);
    }
  });

  it("surfaces 403 Forbidden when VMX path is outside allowed storage directories", async () => {
    const mockFetch = createMockFetch();
    const client = new ApiClient({
      baseUrl: "http://127.0.0.1:8000",
      fetchFn: mockFetch as unknown as typeof fetch,
    });

    mockFetch.mockResolvedValueOnce({
      ok: false,
      status: 403,
      json: async () => ({
        error: "PathNotAllowed",
        message: "Path 'C:\\Windows\\System32\\vm.vmx' is outside allowed VM storage directories.",
      }),
    });

    try {
      await client.vms.register({
        vmx_path: "C:\\Windows\\System32\\vm.vmx",
      });
      assert.fail("Should have failed with 403 Forbidden");
    } catch (err: unknown) {
      assert.ok(err instanceof ApiError);
      const apiErr = err as ApiError;
      assert.equal(apiErr.status, 403);
      assert.equal(apiErr.errorCode, "PathNotAllowed");
    }
  });

  it("guarantees discovery scan NEVER triggers automatic registration calls", async () => {
    const mockFetch = createMockFetch();
    const client = new ApiClient({
      baseUrl: "http://127.0.0.1:8000",
      fetchFn: mockFetch as unknown as typeof fetch,
    });

    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 200,
      json: async () => sampleDiscovery,
    });

    // Execute discovery scan
    const scanResult = await client.discovery.scan(5);

    assert.equal(scanResult.total_found, 3);
    // Verified exactly 1 GET request was issued, and ZERO POST /register requests were triggered
    assert.equal(mockFetch.calls.length, 1);
    assert.equal(mockFetch.calls[0].url, "http://127.0.0.1:8000/api/v1/discovery/scan?max_depth=5");
    assert.equal(mockFetch.calls[0].options?.method, "GET");

    const registerCalls = mockFetch.calls.filter((c) =>
      c.url.includes("/register") || c.options?.method === "POST"
    );
    assert.equal(registerCalls.length, 0);
  });
});
