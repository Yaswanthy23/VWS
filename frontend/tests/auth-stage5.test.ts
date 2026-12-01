import { describe, it, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { ApiClient, ApiError } from "@/lib/api/client";
import {
  InMemoryAuthProvider,
  setAuthProvider,
  hasPermission,
  type UserInfo,
} from "@/lib/auth";
import type { LoginRequest, LoginResponse, UserInfoResponse } from "@/types/api";

type MockFetchCall = { url: string; options?: RequestInit };

function createMockFetch() {
  const calls: MockFetchCall[] = [];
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

  return fn;
}

describe("Stage 5: Frontend Authentication & Authorization Integration", () => {
  let mockFetch: ReturnType<typeof createMockFetch>;
  let authProvider: InMemoryAuthProvider;
  let client: ApiClient;

  beforeEach(() => {
    authProvider = new InMemoryAuthProvider();
    setAuthProvider(authProvider);
    mockFetch = createMockFetch();
    client = new ApiClient({
      baseUrl: "http://127.0.0.1:8000",
      fetchFn: mockFetch as unknown as typeof fetch,
    });
  });

  describe("1. Login API & In-Memory Token Handling", () => {
    it("successfully logs in and receives JWT access token and permissions", async () => {
      const mockLoginResponse: LoginResponse = {
        access_token: "jwt-token-admin-stage5",
        token_type: "bearer",
        expires_in: 43200,
        user: {
          id: 1,
          username: "admin",
          role: "admin",
          permissions: ["*"],
        },
      };

      mockFetch.mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: async () => mockLoginResponse,
      });

      const creds: LoginRequest = { username: "admin", password: "AdminPassword2026!" };
      const res = await client.auth.login(creds);

      assert.equal(res.access_token, "jwt-token-admin-stage5");
      assert.equal(res.user.username, "admin");
      assert.equal(res.user.role, "admin");
      assert.deepEqual(res.user.permissions, ["*"]);

      // Verify request payload sent to backend
      assert.equal(mockFetch.calls.length, 1);
      assert.equal(mockFetch.calls[0].url, "http://127.0.0.1:8000/api/v1/auth/login");
      assert.equal(mockFetch.calls[0].options?.method, "POST");
      const parsedBody = JSON.parse(mockFetch.calls[0].options?.body as string);
      assert.equal(parsedBody.username, "admin");
      assert.equal(parsedBody.password, "AdminPassword2026!");
    });

    it("rejects login with 401 Unauthorized on invalid credentials without triggering global unauthorized hook", async () => {
      let unauthorizedHookTriggered = false;
      authProvider.onUnauthorized(() => {
        unauthorizedHookTriggered = true;
      });

      mockFetch.mockResolvedValueOnce({
        ok: false,
        status: 401,
        json: async () => ({ detail: "Invalid username or password." }),
      });

      await assert.rejects(
        async () => {
          await client.auth.login({ username: "admin", password: "WrongPassword!" });
        },
        (err: unknown) => {
          assert(err instanceof ApiError);
          assert.equal(err.status, 401);
          assert.equal(err.message, "Invalid username or password.");
          return true;
        }
      );

      // Verify that login 401 does NOT trigger global session clearance hook
      assert.equal(unauthorizedHookTriggered, false);
    });

    it("surfaces 429 Too Many Requests when login rate limit is breached", async () => {
      mockFetch.mockResolvedValueOnce({
        ok: false,
        status: 429,
        json: async () => ({
          detail: "Too many failed login attempts. Locked out for 900 seconds.",
        }),
      });

      await assert.rejects(
        async () => {
          await client.auth.login({ username: "admin", password: "wrong" });
        },
        (err: unknown) => {
          assert(err instanceof ApiError);
          assert.equal(err.status, 429);
          assert(err.message.includes("Locked out"));
          return true;
        }
      );
    });
  });

  describe("2. User Profile API (GET /api/v1/auth/me)", () => {
    it("fetches current user profile with live permissions", async () => {
      authProvider.setSession("jwt-operator-stage5", {
        id: 2,
        username: "operator",
        role: "operator",
        permissions: ["vm:read", "vm:control"],
      });

      const mockMeResponse: UserInfoResponse = {
        id: 2,
        username: "operator",
        role: "operator",
        permissions: ["vm:read", "vm:control", "terminal:ticket"],
        is_active: true,
      };

      mockFetch.mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: async () => mockMeResponse,
      });

      const me = await client.auth.getMe();
      assert.equal(me.username, "operator");
      assert.equal(me.role, "operator");
      assert.deepEqual(me.permissions, ["vm:read", "vm:control", "terminal:ticket"]);

      // Verify Authorization Bearer was attached
      const headers = mockFetch.calls[0].options?.headers as Record<string, string>;
      assert.equal(headers["Authorization"], "Bearer jwt-operator-stage5");
    });
  });

  describe("3. Logout API & Session Revocation", () => {
    it("calls POST /api/v1/auth/logout with Bearer token", async () => {
      authProvider.setSession("active-session-jwt", {
        id: 1,
        username: "admin",
        role: "admin",
        permissions: ["*"],
      });

      mockFetch.mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: async () => ({ message: "Logged out successfully" }),
      });

      const res = await client.auth.logout();
      assert.equal(res.message, "Logged out successfully");

      const headers = mockFetch.calls[0].options?.headers as Record<string, string>;
      assert.equal(headers["Authorization"], "Bearer active-session-jwt");
    });

    it("clears in-memory session and notifies subscribers on clearSession", () => {
      let notifiedUser: UserInfo | null = { id: 99, username: "dummy", permissions: [] };

      authProvider.setSession("jwt-1", {
        id: 1,
        username: "admin",
        role: "admin",
        permissions: ["*"],
      });

      authProvider.subscribe((u) => {
        notifiedUser = u;
      });

      assert.equal(authProvider.isAuthenticated(), true);

      authProvider.clearSession();

      assert.equal(authProvider.isAuthenticated(), false);
      assert.equal(authProvider.getToken(), null);
      assert.equal(authProvider.getUser(), null);
      assert.equal(notifiedUser, null);
    });
  });

  describe("4. Permission Evaluation (hasPermission)", () => {
    it("grants everything to admin with wildcard '*' permission", () => {
      const adminUser: UserInfo = {
        id: 1,
        username: "admin",
        role: "admin",
        permissions: ["*"],
      };

      assert.equal(hasPermission(adminUser, "vm:read"), true);
      assert.equal(hasPermission(adminUser, "vm:control"), true);
      assert.equal(hasPermission(adminUser, "vm:register"), true);
      assert.equal(hasPermission(adminUser, "ssh:credentials:write"), true);
      assert.equal(hasPermission(adminUser, "terminal:ticket"), true);
      assert.equal(hasPermission(adminUser, "arbitrary:unknown:permission"), true);
    });

    it("accurately evaluates operator permissions", () => {
      const operatorUser: UserInfo = {
        id: 2,
        username: "operator",
        role: "operator",
        permissions: [
          "vm:read",
          "vm:control",
          "vm:register",
          "ssh:credentials:read",
          "ssh:credentials:write",
          "terminal:ticket",
          "audit:read",
        ],
      };

      assert.equal(hasPermission(operatorUser, "vm:read"), true);
      assert.equal(hasPermission(operatorUser, "vm:control"), true);
      assert.equal(hasPermission(operatorUser, "vm:register"), true);
      assert.equal(hasPermission(operatorUser, "ssh:credentials:write"), true);
      assert.equal(hasPermission(operatorUser, "terminal:ticket"), true);
      assert.equal(hasPermission(operatorUser, "audit:read"), true);
      assert.equal(hasPermission(operatorUser, "admin:system:shutdown"), false);
    });

    it("accurately evaluates viewer permissions (read-only)", () => {
      const viewerUser: UserInfo = {
        id: 3,
        username: "viewer",
        role: "viewer",
        permissions: ["vm:read", "audit:read"],
      };

      assert.equal(hasPermission(viewerUser, "vm:read"), true);
      assert.equal(hasPermission(viewerUser, "audit:read"), true);
      assert.equal(hasPermission(viewerUser, "vm:control"), false);
      assert.equal(hasPermission(viewerUser, "vm:register"), false);
      assert.equal(hasPermission(viewerUser, "ssh:credentials:write"), false);
      assert.equal(hasPermission(viewerUser, "terminal:ticket"), false);
    });

    it("denies all permissions when user is null or undefined", () => {
      assert.equal(hasPermission(null, "vm:read"), false);
      assert.equal(hasPermission(undefined, "vm:control"), false);
    });
  });

  describe("5. 401 Unauthorized & 403 Forbidden Global Handling", () => {
    it("triggers onUnauthorized and clears session when a protected route returns 401", async () => {
      authProvider.setSession("expired-or-revoked-token", {
        id: 1,
        username: "admin",
        role: "admin",
        permissions: ["*"],
      });

      let unauthorizedFired = false;
      authProvider.onUnauthorized(() => {
        unauthorizedFired = true;
      });

      mockFetch.mockResolvedValueOnce({
        ok: false,
        status: 401,
        json: async () => ({ detail: "Session revoked or expired." }),
      });

      await assert.rejects(
        async () => {
          await client.vms.list();
        },
        (err: unknown) => {
          assert(err instanceof ApiError);
          assert.equal(err.status, 401);
          return true;
        }
      );

      // Session must be cleared and hook triggered
      assert.equal(unauthorizedFired, true);
      assert.equal(authProvider.isAuthenticated(), false);
      assert.equal(authProvider.getToken(), null);
    });

    it("preserves in-memory session when an operation returns 403 Forbidden", async () => {
      authProvider.setSession("valid-viewer-token", {
        id: 3,
        username: "viewer",
        role: "viewer",
        permissions: ["vm:read"],
      });

      let unauthorizedFired = false;
      authProvider.onUnauthorized(() => {
        unauthorizedFired = true;
      });

      mockFetch.mockResolvedValueOnce({
        ok: false,
        status: 403,
        json: async () => ({ detail: "Permission denied: requires vm:control" }),
      });

      await assert.rejects(
        async () => {
          await client.vms.start(1);
        },
        (err: unknown) => {
          assert(err instanceof ApiError);
          assert.equal(err.status, 403);
          return true;
        }
      );

      // 403 Forbidden does NOT revoke the session
      assert.equal(unauthorizedFired, false);
      assert.equal(authProvider.isAuthenticated(), true);
      assert.equal(authProvider.getToken(), "valid-viewer-token");
    });
  });

  describe("6. Terminal Ticket Integration With Auth", () => {
    it("issues single-use terminal ticket with Bearer token", async () => {
      authProvider.setSession("jwt-operator-terminal", {
        id: 2,
        username: "operator",
        role: "operator",
        permissions: ["vm:read", "terminal:ticket"],
      });

      mockFetch.mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: async () => ({
          ticket: "single-use-ticket-abc",
          expires_in_seconds: 60,
          websocket_url: "ws://127.0.0.1:8000/api/v1/vms/1/terminal/ws?ticket=single-use-ticket-abc",
        }),
      });

      const res = await client.terminal.createTicket(1);
      assert.equal(res.ticket, "single-use-ticket-abc");

      const headers = mockFetch.calls[0].options?.headers as Record<string, string>;
      assert.equal(headers["Authorization"], "Bearer jwt-operator-terminal");
    });
  });
});
