import { describe, it, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { ApiClient, ApiError } from "@/lib/api/client";
import { InMemoryAuthProvider, setAuthProvider } from "@/lib/auth";

type MockFetchCall = { url: string; options?: RequestInit };

function createMockFetch() {
  const calls: MockFetchCall[] = [];
  const queue: Array<() => Promise<Response>> = [];
  let defaultResponse: (() => Promise<Response>) | null = null;

  const fn = async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    calls.push({ url: input.toString(), options: init });
    if (queue.length > 0) {
      return queue.shift()!();
    }
    if (defaultResponse) {
      return defaultResponse();
    }
    throw new Error(`Unexpected fetch call to ${input}`);
  };

  fn.calls = calls;

  fn.mockResolvedValueOnce = (res: {
    ok: boolean;
    status: number;
    statusText?: string;
    headers?: Headers;
    json?: () => Promise<unknown>;
    text?: () => Promise<string>;
  }) => {
    queue.push(async () => ({
      ok: res.ok,
      status: res.status,
      statusText: res.statusText || (res.ok ? "OK" : "Error"),
      headers: res.headers || new Headers({ "content-type": "application/json" }),
      json: res.json || (async () => ({})),
      text: res.text || (async () => ""),
    } as unknown as Response));
  };

  fn.mockResolvedValue = (res: {
    ok: boolean;
    status: number;
    statusText?: string;
    headers?: Headers;
    json?: () => Promise<unknown>;
    text?: () => Promise<string>;
  }) => {
    defaultResponse = async () => ({
      ok: res.ok,
      status: res.status,
      statusText: res.statusText || (res.ok ? "OK" : "Error"),
      headers: res.headers || new Headers({ "content-type": "application/json" }),
      json: res.json || (async () => ({})),
      text: res.text || (async () => ""),
    } as unknown as Response);
  };

  fn.mockRejectedValueOnce = (err: Error) => {
    queue.push(async () => {
      throw err;
    });
  };

  return fn;
}

describe("Typed ApiClient & Error Mapping", () => {
  let mockFetch: ReturnType<typeof createMockFetch>;
  let client: ApiClient;
  let authProvider: InMemoryAuthProvider;

  beforeEach(() => {
    mockFetch = createMockFetch();
    client = new ApiClient({
      baseUrl: "http://127.0.0.1:8000",
      wsBaseUrl: "ws://127.0.0.1:8000",
      fetchFn: mockFetch as unknown as typeof fetch,
    });
    authProvider = new InMemoryAuthProvider();
    setAuthProvider(authProvider);
  });

  it("checks backend health status (GET /health)", async () => {
    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 200,
      headers: new Headers({ "content-type": "application/json" }),
      json: async () => ({ status: "ok", app: "mini-cloud-backend", version: "0.1.0" }),
    });

    const res = await client.health.check();
    assert.equal(res.status, "ok");
    assert.equal(res.app, "mini-cloud-backend");
    assert.equal(mockFetch.calls.length, 1);
    assert.equal(mockFetch.calls[0].url, "http://127.0.0.1:8000/health");
    assert.equal(mockFetch.calls[0].options?.method, "GET");
  });

  it("scans storage directories for VMs (GET /api/v1/discovery/scan)", async () => {
    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 200,
      headers: new Headers({ "content-type": "application/json" }),
      json: async () => ({
        scanned_directories: ["C:\\VMs"],
        total_found: 1,
        vms: [
          {
            vmx_path: "C:\\VMs\\test.vmx",
            display_name: "Test VM",
            guest_os: "ubuntu-64",
            cpus: 2,
            memory_mb: 2048,
            status: "stopped",
            is_registered: false,
            registered_vm_id: null,
          },
        ],
      }),
    });

    const res = await client.discovery.scan(3);
    assert.equal(res.total_found, 1);
    assert.equal(mockFetch.calls.length, 1);
    assert.equal(
      mockFetch.calls[0].url,
      "http://127.0.0.1:8000/api/v1/discovery/scan?max_depth=3"
    );
    assert.equal(mockFetch.calls[0].options?.method, "GET");
  });

  it("lists virtual machines with sync query param (GET /api/v1/vms)", async () => {
    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 200,
      headers: new Headers({ "content-type": "application/json" }),
      json: async () => [
        {
          id: 1,
          name: "Ubuntu VM",
          vmx_path: "C:\\VMs\\ubuntu.vmx",
          status: "running",
          cpus: 2,
          memory_mb: 4096,
          guest_os: "ubuntu-64",
          created_at: "2026-11-17T10:00:00Z",
          updated_at: "2026-11-17T10:00:00Z",
        },
      ],
    });

    const vms = await client.vms.list(true);
    assert.equal(vms.length, 1);
    assert.equal(vms[0].name, "Ubuntu VM");
    assert.equal(mockFetch.calls[0].url, "http://127.0.0.1:8000/api/v1/vms?sync=true");
    assert.equal(mockFetch.calls[0].options?.method, "GET");
  });

  it("registers a new VM (POST /api/v1/vms/register)", async () => {
    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 201,
      headers: new Headers({ "content-type": "application/json" }),
      json: async () => ({
        id: 2,
        name: "Debian Server",
        vmx_path: "C:\\VMs\\debian.vmx",
        status: "stopped",
        cpus: 1,
        memory_mb: 2048,
        guest_os: "debian-64",
        created_at: "2026-11-17T10:00:00Z",
        updated_at: "2026-11-17T10:00:00Z",
      }),
    });

    const res = await client.vms.register({
      vmx_path: "C:\\VMs\\debian.vmx",
      name: "Debian Server",
    });

    assert.equal(res.id, 2);
    assert.equal(mockFetch.calls[0].url, "http://127.0.0.1:8000/api/v1/vms/register");
    assert.equal(mockFetch.calls[0].options?.method, "POST");
    assert.equal(
      mockFetch.calls[0].options?.body,
      JSON.stringify({ vmx_path: "C:\\VMs\\debian.vmx", name: "Debian Server" })
    );
  });

  it("handles VM lifecycle actions (start, stop, restart, reset, suspend)", async () => {
    mockFetch.mockResolvedValue({
      ok: true,
      status: 200,
      headers: new Headers({ "content-type": "application/json" }),
      json: async () => ({
        id: 1,
        name: "Ubuntu VM",
        vmx_path: "C:\\VMs\\ubuntu.vmx",
        status: "running",
        cpus: 2,
        memory_mb: 4096,
        guest_os: "ubuntu-64",
        created_at: "2026-11-17T10:00:00Z",
        updated_at: "2026-11-17T10:00:00Z",
      }),
    });

    await client.vms.start(1, { gui: false });
    assert.equal(mockFetch.calls[mockFetch.calls.length - 1].url, "http://127.0.0.1:8000/api/v1/vms/1/start");
    assert.equal(mockFetch.calls[mockFetch.calls.length - 1].options?.method, "POST");

    await client.vms.stop(1, { mode: "soft" });
    assert.equal(mockFetch.calls[mockFetch.calls.length - 1].url, "http://127.0.0.1:8000/api/v1/vms/1/stop");
    assert.equal(mockFetch.calls[mockFetch.calls.length - 1].options?.method, "POST");

    await client.vms.restart(1);
    assert.equal(mockFetch.calls[mockFetch.calls.length - 1].url, "http://127.0.0.1:8000/api/v1/vms/1/restart");
    assert.equal(mockFetch.calls[mockFetch.calls.length - 1].options?.method, "POST");

    await client.vms.reset(1, { confirm: true });
    assert.equal(mockFetch.calls[mockFetch.calls.length - 1].url, "http://127.0.0.1:8000/api/v1/vms/1/reset");
    assert.equal(mockFetch.calls[mockFetch.calls.length - 1].options?.method, "POST");

    await client.vms.suspend(1, { mode: "soft" });
    assert.equal(mockFetch.calls[mockFetch.calls.length - 1].url, "http://127.0.0.1:8000/api/v1/vms/1/suspend");
    assert.equal(mockFetch.calls[mockFetch.calls.length - 1].options?.method, "POST");
  });

  it("manages SSH credentials without exposing plaintext secrets in response", async () => {
    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 200,
      headers: new Headers({ "content-type": "application/json" }),
      json: async () => ({
        id: 5,
        vm_id: 1,
        auth_type: "password",
        username: "root",
        port: 22,
        host_override: null,
        has_passphrase: false,
        key_version: "v1",
        created_at: "2026-11-17T10:00:00Z",
        updated_at: "2026-11-17T10:00:00Z",
      }),
    });

    const cred = await client.ssh.saveCredentials(1, {
      auth_type: "password",
      username: "root",
      secret: "supersecretpassword",
    });

    assert.equal(cred.id, 5);
    assert.equal(cred.username, "root");
    assert.equal((cred as unknown as Record<string, unknown>).secret, undefined);
  });

  it("issues single-use terminal ticket and generates WebSocket URL", async () => {
    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 201,
      headers: new Headers({ "content-type": "application/json" }),
      json: async () => ({
        ticket: "tk_abc123xyz",
        expires_in_seconds: 60,
        websocket_url: "ws://127.0.0.1:8000/api/v1/vms/1/terminal/ws?ticket=tk_abc123xyz",
      }),
    });

    const ticketRes = await client.terminal.createTicket(1);
    assert.equal(ticketRes.ticket, "tk_abc123xyz");

    const wsUrl = client.terminal.getWebSocketUrl(1, ticketRes.ticket);
    assert.equal(wsUrl, "ws://127.0.0.1:8000/api/v1/vms/1/terminal/ws?ticket=tk_abc123xyz");
  });

  it("attaches Authorization header when user is authenticated", async () => {
    authProvider.setSession("jwt-bearer-token-123");

    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 200,
      headers: new Headers({ "content-type": "application/json" }),
      json: async () => [],
    });

    await client.audit.getLogs(10);

    const callHeaders = mockFetch.calls[0].options?.headers as Record<string, string>;
    assert.equal(callHeaders["Authorization"], "Bearer jwt-bearer-token-123");
    assert.equal(callHeaders["Accept"], "application/json");
  });

  it("correctly parses and maps FastAPI backend errors into typed ApiError", async () => {
    mockFetch.mockResolvedValueOnce({
      ok: false,
      status: 404,
      statusText: "Not Found",
      headers: new Headers({ "content-type": "application/json" }),
      json: async () => ({
        error: "VMNotFound",
        message: "Virtual machine with ID 999 does not exist.",
        details: { vm_id: 999 },
      }),
    });

    await assert.rejects(async () => {
      await client.vms.get(999);
    }, ApiError);

    mockFetch.mockResolvedValueOnce({
      ok: false,
      status: 409,
      statusText: "Conflict",
      headers: new Headers({ "content-type": "application/json" }),
      json: async () => ({
        error: "VMAlreadyRunning",
        message: "VM is already in running state.",
      }),
    });

    try {
      await client.vms.start(1);
      assert.fail("Should have thrown ApiError");
    } catch (err: unknown) {
      assert.ok(err instanceof ApiError);
      const apiErr = err as ApiError;
      assert.equal(apiErr.status, 409);
      assert.equal(apiErr.errorCode, "VMAlreadyRunning");
      assert.equal(apiErr.message, "VM is already in running state.");
    }
  });

  it("handles network failure and sets isNetworkError flag", async () => {
    mockFetch.mockRejectedValueOnce(new Error("Connection refused"));

    try {
      await client.health.check();
      assert.fail("Should have thrown ApiError");
    } catch (err: unknown) {
      assert.ok(err instanceof ApiError);
      const apiErr = err as ApiError;
      assert.equal(apiErr.isNetworkError, true);
      assert.equal(apiErr.status, 0);
      assert.match(apiErr.message, /Failed to connect to backend server/);
    }
  });

  it("resolves NEXT_PUBLIC_API_URL, reverse-proxy same-origin, and local dev port 3000 cleanly", () => {
    const prevApi = process.env.NEXT_PUBLIC_API_URL;
    const prevWs = process.env.NEXT_PUBLIC_WS_URL;
    const prevWindow = (globalThis as { window?: unknown }).window;

    try {
      // 1. Explicit NEXT_PUBLIC_API_URL overrides window.location
      process.env.NEXT_PUBLIC_API_URL = "https://api.example.com/";
      delete process.env.NEXT_PUBLIC_WS_URL;
      (globalThis as { window?: unknown }).window = {
        location: { hostname: "vws.example.com", protocol: "https:", port: "", origin: "https://vws.example.com" },
      };
      const envClient = new ApiClient({ fetchFn: mockFetch as unknown as typeof fetch });
      assert.equal(envClient.baseUrl, "https://api.example.com");
      assert.equal(envClient.wsBaseUrl, "wss://api.example.com");

      // 2. same-origin / reverse-proxy "/" resolves to empty relative baseUrl
      process.env.NEXT_PUBLIC_API_URL = "/";
      const sameOriginClient = new ApiClient({ fetchFn: mockFetch as unknown as typeof fetch });
      assert.equal(sameOriginClient.baseUrl, "");
      assert.equal(sameOriginClient.wsBaseUrl, "wss://vws.example.com");

      // 3. No NEXT_PUBLIC_API_URL behind reverse proxy (port != 3000) uses window.location.origin
      delete process.env.NEXT_PUBLIC_API_URL;
      const proxyClient = new ApiClient({ fetchFn: mockFetch as unknown as typeof fetch });
      assert.equal(proxyClient.baseUrl, "https://vws.example.com");

      // 4. Local Next.js server on port 3000 without env override maps to :8000 on same hostname
      (globalThis as { window?: unknown }).window = {
        location: { hostname: "10.20.30.40", protocol: "http:", port: "3000", origin: "http://10.20.30.40:3000" },
      };
      const devClient = new ApiClient({ fetchFn: mockFetch as unknown as typeof fetch });
      assert.equal(devClient.baseUrl, "http://10.20.30.40:8000");
      assert.equal(devClient.wsBaseUrl, "ws://10.20.30.40:8000");

      // 5. Loopback NEXT_PUBLIC_API_URL on non-loopback LAN browser maps to browser hostname:8000
      process.env.NEXT_PUBLIC_API_URL = "http://127.0.0.1:8000";
      process.env.NEXT_PUBLIC_WS_URL = "ws://127.0.0.1:8000";
      (globalThis as { window?: unknown }).window = {
        location: { hostname: "10.12.61.24", protocol: "http:", port: "3000", origin: "http://10.12.61.24:3000" },
      };
      const lanClient = new ApiClient({ fetchFn: mockFetch as unknown as typeof fetch });
      assert.equal(lanClient.baseUrl, "http://10.12.61.24:8000");
      assert.equal(lanClient.wsBaseUrl, "ws://10.12.61.24:8000");
    } finally {
      if (prevApi === undefined) delete process.env.NEXT_PUBLIC_API_URL;
      else process.env.NEXT_PUBLIC_API_URL = prevApi;
      if (prevWs === undefined) delete process.env.NEXT_PUBLIC_WS_URL;
      else process.env.NEXT_PUBLIC_WS_URL = prevWs;
      if (prevWindow === undefined) delete (globalThis as { window?: unknown }).window;
      else (globalThis as { window?: unknown }).window = prevWindow;
    }
  });

  it("fetches host inventory and deployment readiness (P7.2)", async () => {
    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 200,
      headers: new Headers({ "content-type": "application/json" }),
      json: async () => ({
        os_name: "Windows",
        os_version: "24H2",
        architecture: "AMD64",
        hostname: "vws-host",
        cpu_logical_processors: 8,
        memory_total_mb: 16384,
        memory_available_mb: 8192,
        memory_utilization_percent: 50.0,
        storage_volumes: [],
        vmware: { installed: true, services: [] },
        network_adapters: [],
        collected_at: "2026-12-15T00:00:00Z",
      }),
    });
    const inv = await client.system.getHostInventory();
    assert.equal(inv.hostname, "vws-host");
    assert.equal(mockFetch.calls[0].url, "http://127.0.0.1:8000/api/v1/system/host-inventory");

    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 200,
      headers: new Headers({ "content-type": "application/json" }),
      json: async () => ({
        overall_status: "WARN",
        can_run_vm_operations: true,
        checks: [{ id: "network_adapters", status: "WARN", message: "Wi-Fi only", blocks_operations: false }],
        checked_at: "2026-12-15T00:00:00Z",
      }),
    });
    const rdy = await client.system.getReadiness();
    assert.equal(rdy.overall_status, "WARN");
    assert.equal(mockFetch.calls[1].url, "http://127.0.0.1:8000/api/v1/system/readiness");
  });
});
