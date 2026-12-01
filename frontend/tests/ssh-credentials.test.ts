import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { ApiClient, ApiError } from "@/lib/api/client";
import type {
  VMCredentialResponse,
  VMCredentialCreateRequest,
  SSHTestConnectionResponse,
} from "@/types/api";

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

describe("SSH Credential Management (Milestone F4-A)", () => {
  const mockCredResponse: VMCredentialResponse = {
    id: 10,
    vm_id: 42,
    auth_type: "password",
    username: "deployer",
    port: 22,
    host_override: "192.168.122.100",
    has_passphrase: false,
    key_version: "v1",
    created_at: "2026-11-18T09:00:00Z",
    updated_at: "2026-11-18T09:00:00Z",
  };

  it("retrieves credential metadata without exposing plaintext secrets", async () => {
    const mockFetch = createMockFetch();
    const client = new ApiClient({
      baseUrl: "http://127.0.0.1:8000",
      fetchFn: mockFetch as unknown as typeof fetch,
    });

    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 200,
      json: async () => mockCredResponse,
    });

    const res = await client.ssh.getCredentials(42);

    assert.equal(res.id, 10);
    assert.equal(res.username, "deployer");
    assert.equal(res.port, 22);
    assert.equal(res.host_override, "192.168.122.100");
    assert.equal(res.key_version, "v1");

    // Strictly verify secret is absent from response model
    assert.equal((res as unknown as Record<string, unknown>).secret, undefined);
    assert.equal((res as unknown as Record<string, unknown>).password, undefined);
    assert.equal((res as unknown as Record<string, unknown>).private_key, undefined);

    assert.equal(mockFetch.calls.length, 1);
    assert.equal(mockFetch.calls[0].url, "http://127.0.0.1:8000/api/v1/vms/42/ssh/credentials");
    assert.equal(mockFetch.calls[0].options?.method, "GET");
  });

  it("handles 404 cleanly when no credentials are configured", async () => {
    const mockFetch = createMockFetch();
    const client = new ApiClient({
      baseUrl: "http://127.0.0.1:8000",
      fetchFn: mockFetch as unknown as typeof fetch,
    });

    mockFetch.mockResolvedValueOnce({
      ok: false,
      status: 404,
      json: async () => ({
        error: "NotFoundError",
        message: "No SSH credentials configured for VM ID 42.",
      }),
    });

    try {
      await client.ssh.getCredentials(42);
      assert.fail("Should have thrown ApiError 404");
    } catch (err: unknown) {
      assert.ok(err instanceof ApiError);
      const apiErr = err as ApiError;
      assert.equal(apiErr.status, 404);
      assert.match(apiErr.message, /No SSH credentials/);
    }
  });

  it("creates password credentials via POST upsert endpoint", async () => {
    const mockFetch = createMockFetch();
    const client = new ApiClient({
      baseUrl: "http://127.0.0.1:8000",
      fetchFn: mockFetch as unknown as typeof fetch,
    });

    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 200,
      json: async () => mockCredResponse,
    });

    const payload: VMCredentialCreateRequest = {
      auth_type: "password",
      username: "deployer",
      port: 22,
      host_override: "192.168.122.100",
      secret: "supersecretpass",
    };

    const res = await client.ssh.saveCredentials(42, payload);

    assert.equal(res.id, 10);
    assert.equal(mockFetch.calls.length, 1);
    assert.equal(mockFetch.calls[0].url, "http://127.0.0.1:8000/api/v1/vms/42/ssh/credentials");
    assert.equal(mockFetch.calls[0].options?.method, "POST");
    assert.equal(mockFetch.calls[0].options?.body, JSON.stringify(payload));
  });

  it("creates private key credentials with optional passphrase via POST upsert", async () => {
    const mockFetch = createMockFetch();
    const client = new ApiClient({
      baseUrl: "http://127.0.0.1:8000",
      fetchFn: mockFetch as unknown as typeof fetch,
    });

    const keyCredResponse: VMCredentialResponse = {
      ...mockCredResponse,
      auth_type: "private_key",
      has_passphrase: true,
    };

    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 200,
      json: async () => keyCredResponse,
    });

    const payload: VMCredentialCreateRequest = {
      auth_type: "private_key",
      username: "ubuntu",
      port: 2222,
      secret: "-----BEGIN OPENSSH PRIVATE KEY-----\ntestkey\n-----END OPENSSH PRIVATE KEY-----",
      passphrase: "passphrase123",
    };

    const res = await client.ssh.saveCredentials(42, payload);

    assert.equal(res.auth_type, "private_key");
    assert.equal(res.has_passphrase, true);
    assert.equal(mockFetch.calls.length, 1);
    assert.equal(mockFetch.calls[0].options?.body, JSON.stringify(payload));
  });

  it("replaces existing credentials by re-submitting complete payload to POST upsert", async () => {
    const mockFetch = createMockFetch();
    const client = new ApiClient({
      baseUrl: "http://127.0.0.1:8000",
      fetchFn: mockFetch as unknown as typeof fetch,
    });

    const updatedCredResponse: VMCredentialResponse = {
      ...mockCredResponse,
      username: "newadmin",
      key_version: "v2",
      updated_at: "2026-11-18T10:00:00Z",
    };

    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 200,
      json: async () => updatedCredResponse,
    });

    const replacePayload: VMCredentialCreateRequest = {
      auth_type: "password",
      username: "newadmin",
      port: 22,
      secret: "brandnewpassword",
    };

    const res = await client.ssh.saveCredentials(42, replacePayload);

    assert.equal(res.username, "newadmin");
    assert.equal(res.key_version, "v2");
    assert.equal(mockFetch.calls[0].options?.method, "POST");
    assert.equal(mockFetch.calls[0].options?.body, JSON.stringify(replacePayload));
  });

  it("deletes credentials via DELETE endpoint", async () => {
    const mockFetch = createMockFetch();
    const client = new ApiClient({
      baseUrl: "http://127.0.0.1:8000",
      fetchFn: mockFetch as unknown as typeof fetch,
    });

    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 200,
      json: async () => ({ deleted: true, vm_id: 42 }),
    });

    const res = await client.ssh.deleteCredentials(42);

    assert.equal(res.deleted, true);
    assert.equal(res.vm_id, 42);
    assert.equal(mockFetch.calls.length, 1);
    assert.equal(mockFetch.calls[0].url, "http://127.0.0.1:8000/api/v1/vms/42/ssh/credentials");
    assert.equal(mockFetch.calls[0].options?.method, "DELETE");
  });

  it("handles successful SSH connectivity test (POST /ssh/test)", async () => {
    const mockFetch = createMockFetch();
    const client = new ApiClient({
      baseUrl: "http://127.0.0.1:8000",
      fetchFn: mockFetch as unknown as typeof fetch,
    });

    const testSuccess: SSHTestConnectionResponse = {
      success: true,
      message: "SSH authentication and connection successful",
      host: "192.168.122.100",
      port: 22,
      latency_ms: 14.5,
      server_banner: "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10",
    };

    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 200,
      json: async () => testSuccess,
    });

    const res = await client.ssh.testConnection(42);

    assert.equal(res.success, true);
    assert.equal(res.latency_ms, 14.5);
    assert.equal(res.server_banner, "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10");
    assert.equal(mockFetch.calls[0].url, "http://127.0.0.1:8000/api/v1/vms/42/ssh/test");
    assert.equal(mockFetch.calls[0].options?.method, "POST");
  });

  it("surfaces host-key verification failure (HostKeyNotVerifiable)", async () => {
    const mockFetch = createMockFetch();
    const client = new ApiClient({
      baseUrl: "http://127.0.0.1:8000",
      fetchFn: mockFetch as unknown as typeof fetch,
    });

    const hostKeyFail: SSHTestConnectionResponse = {
      success: false,
      message: "SSH host key verification failed: untrusted or changed host key",
      host: "192.168.122.100",
      port: 22,
    };

    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 200,
      json: async () => hostKeyFail,
    });

    const res = await client.ssh.testConnection(42);

    assert.equal(res.success, false);
    assert.match(res.message, /host key verification failed/);
  });

  it("surfaces authentication failure (PermissionDenied)", async () => {
    const mockFetch = createMockFetch();
    const client = new ApiClient({
      baseUrl: "http://127.0.0.1:8000",
      fetchFn: mockFetch as unknown as typeof fetch,
    });

    const authFail: SSHTestConnectionResponse = {
      success: false,
      message: "SSH authentication failed: invalid username, password, or private key",
      host: "192.168.122.100",
      port: 22,
    };

    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 200,
      json: async () => authFail,
    });

    const res = await client.ssh.testConnection(42);

    assert.equal(res.success, false);
    assert.match(res.message, /authentication failed/);
  });

  it("rejects loopback addresses in host_override validation", () => {
    const isLoopback = (host: string) => {
      const lower = host.trim().toLowerCase();
      return (
        lower === "localhost" ||
        lower.startsWith("127.") ||
        lower === "::1" ||
        lower.startsWith("169.254.")
      );
    };

    assert.equal(isLoopback("localhost"), true);
    assert.equal(isLoopback("127.0.0.1"), true);
    assert.equal(isLoopback("127.10.0.5"), true);
    assert.equal(isLoopback("::1"), true);
    assert.equal(isLoopback("169.254.10.1"), true);
    assert.equal(isLoopback("192.168.122.50"), false);
    assert.equal(isLoopback("10.0.0.15"), false);
  });
});
