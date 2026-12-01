import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { ApiClient, ApiError } from "@/lib/api/client";
import type { VMResponse, StartVMRequest, StopVMRequest, SuspendVMRequest, HardResetRequest } from "@/types/api";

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

describe("VM Details & Lifecycle Controls (Milestone F3)", () => {
  const baseVM: VMResponse = {
    id: 42,
    name: "Production Ubuntu Web",
    vmx_path: "C:\\VMs\\ubuntu-prod\\ubuntu.vmx",
    status: "stopped",
    description: "Core HTTP and API gateway",
    cpus: 4,
    memory_mb: 8192,
    guest_os: "ubuntu-64",
    created_at: "2026-11-17T10:00:00Z",
    updated_at: "2026-11-17T10:00:00Z",
  };

  it("retrieves VM details on page load without executing any lifecycle mutations", async () => {
    const mockFetch = createMockFetch();
    const client = new ApiClient({
      baseUrl: "http://127.0.0.1:8000",
      fetchFn: mockFetch as unknown as typeof fetch,
    });

    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 200,
      json: async () => ({ ...baseVM, status: "running" }),
    });

    // Loading VM Details page triggers get(42, true)
    const result = await client.vms.get(42, true);

    assert.equal(result.id, 42);
    assert.equal(result.status, "running");
    assert.equal(result.cpus, 4);
    assert.equal(result.memory_mb, 8192);

    // Verify STRICT READ-ONLY: Exactly 1 GET request was performed
    assert.equal(mockFetch.calls.length, 1);
    assert.equal(mockFetch.calls[0].url, "http://127.0.0.1:8000/api/v1/vms/42?sync=true");
    assert.equal(mockFetch.calls[0].options?.method, "GET");

    // Verify zero POST mutation requests were issued
    const mutationCalls = mockFetch.calls.filter((c) => c.options?.method === "POST");
    assert.equal(mutationCalls.length, 0);
  });

  it("executes Start operation with exact StartVMRequest payload (POST /start)", async () => {
    const mockFetch = createMockFetch();
    const client = new ApiClient({
      baseUrl: "http://127.0.0.1:8000",
      fetchFn: mockFetch as unknown as typeof fetch,
    });

    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 200,
      json: async () => ({ ...baseVM, status: "running", updated_at: "2026-11-18T10:00:00Z" }),
    });

    const startPayload: StartVMRequest = { gui: false };
    const updated = await client.vms.start(42, startPayload);

    assert.equal(updated.status, "running");
    assert.equal(mockFetch.calls.length, 1);
    assert.equal(mockFetch.calls[0].url, "http://127.0.0.1:8000/api/v1/vms/42/start");
    assert.equal(mockFetch.calls[0].options?.method, "POST");
    assert.equal(mockFetch.calls[0].options?.body, JSON.stringify({ gui: false }));
  });

  it("executes Graceful Stop with mode='soft' and confirm=false (POST /stop)", async () => {
    const mockFetch = createMockFetch();
    const client = new ApiClient({
      baseUrl: "http://127.0.0.1:8000",
      fetchFn: mockFetch as unknown as typeof fetch,
    });

    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 200,
      json: async () => ({ ...baseVM, status: "stopped", updated_at: "2026-11-18T10:01:00Z" }),
    });

    const stopPayload: StopVMRequest = { mode: "soft", confirm: false };
    const updated = await client.vms.stop(42, stopPayload);

    assert.equal(updated.status, "stopped");
    assert.equal(mockFetch.calls.length, 1);
    assert.equal(mockFetch.calls[0].url, "http://127.0.0.1:8000/api/v1/vms/42/stop");
    assert.equal(mockFetch.calls[0].options?.method, "POST");
    assert.equal(mockFetch.calls[0].options?.body, JSON.stringify(stopPayload));
  });

  it("executes Graceful Restart with clean power-cycle body (POST /restart)", async () => {
    const mockFetch = createMockFetch();
    const client = new ApiClient({
      baseUrl: "http://127.0.0.1:8000",
      fetchFn: mockFetch as unknown as typeof fetch,
    });

    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 200,
      json: async () => ({ ...baseVM, status: "running", updated_at: "2026-11-18T10:02:00Z" }),
    });

    const updated = await client.vms.restart(42);

    assert.equal(updated.status, "running");
    assert.equal(mockFetch.calls.length, 1);
    assert.equal(mockFetch.calls[0].url, "http://127.0.0.1:8000/api/v1/vms/42/restart");
    assert.equal(mockFetch.calls[0].options?.method, "POST");
    assert.equal(mockFetch.calls[0].options?.body, JSON.stringify({}));
  });

  it("executes Suspend with mode='soft' (POST /suspend)", async () => {
    const mockFetch = createMockFetch();
    const client = new ApiClient({
      baseUrl: "http://127.0.0.1:8000",
      fetchFn: mockFetch as unknown as typeof fetch,
    });

    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 200,
      json: async () => ({ ...baseVM, status: "suspended", updated_at: "2026-11-18T10:03:00Z" }),
    });

    const suspendPayload: SuspendVMRequest = { mode: "soft" };
    const updated = await client.vms.suspend(42, suspendPayload);

    assert.equal(updated.status, "suspended");
    assert.equal(mockFetch.calls.length, 1);
    assert.equal(mockFetch.calls[0].url, "http://127.0.0.1:8000/api/v1/vms/42/suspend");
    assert.equal(mockFetch.calls[0].options?.method, "POST");
    assert.equal(mockFetch.calls[0].options?.body, JSON.stringify(suspendPayload));
  });

  it("requires explicit confirmation for Hard Stop (POST /stop mode='hard' confirm=true)", async () => {
    const mockFetch = createMockFetch();
    const client = new ApiClient({
      baseUrl: "http://127.0.0.1:8000",
      fetchFn: mockFetch as unknown as typeof fetch,
    });

    // Unconfirmed attempt is rejected by backend with 400 ConfirmationRequired
    mockFetch.mockResolvedValueOnce({
      ok: false,
      status: 400,
      json: async () => ({
        error: "ConfirmationRequired",
        message: "Confirmation is required to hard stop a virtual machine.",
      }),
    });

    try {
      await client.vms.stop(42, { mode: "hard", confirm: false });
      assert.fail("Should have failed without explicit confirmation");
    } catch (err: unknown) {
      assert.ok(err instanceof ApiError);
      const apiErr = err as ApiError;
      assert.equal(apiErr.status, 400);
      assert.equal(apiErr.errorCode, "ConfirmationRequired");
    }

    // Explicitly confirmed attempt succeeds
    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 200,
      json: async () => ({ ...baseVM, status: "stopped", updated_at: "2026-11-18T10:04:00Z" }),
    });

    const hardStopPayload: StopVMRequest = { mode: "hard", confirm: true };
    const result = await client.vms.stop(42, hardStopPayload);

    assert.equal(result.status, "stopped");
    assert.equal(mockFetch.calls[1].options?.body, JSON.stringify(hardStopPayload));
  });

  it("requires explicit confirmation for Hard Reset (POST /reset confirm=true)", async () => {
    const mockFetch = createMockFetch();
    const client = new ApiClient({
      baseUrl: "http://127.0.0.1:8000",
      fetchFn: mockFetch as unknown as typeof fetch,
    });

    // Unconfirmed attempt rejected
    mockFetch.mockResolvedValueOnce({
      ok: false,
      status: 400,
      json: async () => ({
        error: "ConfirmationRequired",
        message: "Confirmation is required to hard reset a virtual machine.",
      }),
    });

    try {
      await client.vms.reset(42, { confirm: false });
      assert.fail("Should have failed without explicit confirmation");
    } catch (err: unknown) {
      assert.ok(err instanceof ApiError);
      const apiErr = err as ApiError;
      assert.equal(apiErr.status, 400);
      assert.equal(apiErr.errorCode, "ConfirmationRequired");
    }

    // Confirmed attempt succeeds
    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 200,
      json: async () => ({ ...baseVM, status: "running", updated_at: "2026-11-18T10:05:00Z" }),
    });

    const resetPayload: HardResetRequest = { confirm: true };
    const result = await client.vms.reset(42, resetPayload);

    assert.equal(result.status, "running");
    assert.equal(mockFetch.calls[1].options?.body, JSON.stringify(resetPayload));
  });

  it("handles 504 Gateway Timeout and preserves error details without auto-retrying", async () => {
    const mockFetch = createMockFetch();
    const client = new ApiClient({
      baseUrl: "http://127.0.0.1:8000",
      fetchFn: mockFetch as unknown as typeof fetch,
    });

    mockFetch.mockResolvedValueOnce({
      ok: false,
      status: 504,
      json: async () => ({
        error: "VMOperationTimeout",
        message: "Lifecycle operation 'stop' timed out after 30 seconds.",
        details: { vm_id: 42, action: "stop" },
      }),
    });

    try {
      await client.vms.stop(42, { mode: "soft" });
      assert.fail("Should have thrown 504 ApiError");
    } catch (err: unknown) {
      assert.ok(err instanceof ApiError);
      const apiErr = err as ApiError;
      assert.equal(apiErr.status, 504);
      assert.equal(apiErr.errorCode, "VMOperationTimeout");
      assert.match(apiErr.message, /timed out/);
    }

    // Verified ZERO AUTOMATIC RETRIES: exactly 1 call was made
    assert.equal(mockFetch.calls.length, 1);
  });

  it("handles 409 Conflict when operation is already in progress or state is invalid", async () => {
    const mockFetch = createMockFetch();
    const client = new ApiClient({
      baseUrl: "http://127.0.0.1:8000",
      fetchFn: mockFetch as unknown as typeof fetch,
    });

    mockFetch.mockResolvedValueOnce({
      ok: false,
      status: 409,
      json: async () => ({
        error: "VMOperationInProgress",
        message: "Another lifecycle operation is currently in progress for VM 42.",
      }),
    });

    try {
      await client.vms.start(42);
      assert.fail("Should have thrown 409 ApiError");
    } catch (err: unknown) {
      assert.ok(err instanceof ApiError);
      const apiErr = err as ApiError;
      assert.equal(apiErr.status, 409);
      assert.equal(apiErr.errorCode, "VMOperationInProgress");
    }

    // Verified zero retries
    assert.equal(mockFetch.calls.length, 1);
  });

  it("handles UNKNOWN runtime status response correctly", async () => {
    const mockFetch = createMockFetch();
    const client = new ApiClient({
      baseUrl: "http://127.0.0.1:8000",
      fetchFn: mockFetch as unknown as typeof fetch,
    });

    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 200,
      json: async () => ({ ...baseVM, status: "unknown" }),
    });

    const result = await client.vms.getStatus(42);
    assert.equal(result.status, "unknown");
    assert.equal(mockFetch.calls[0].url, "http://127.0.0.1:8000/api/v1/vms/42/status");
  });
});
