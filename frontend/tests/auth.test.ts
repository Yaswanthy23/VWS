import { describe, it, beforeEach } from "node:test";
import assert from "node:assert/strict";
import {
  InMemoryAuthProvider,
  getAuthProvider,
  setAuthProvider,
  type UserInfo,
} from "@/lib/auth";

describe("Authentication Abstraction & Security Boundaries", () => {
  beforeEach(() => {
    // Reset to fresh provider before each test
    setAuthProvider(new InMemoryAuthProvider());
  });

  it("initializes with unauthenticated state", () => {
    const auth = getAuthProvider();
    assert.equal(auth.isAuthenticated(), false);
    assert.equal(auth.getToken(), null);
    assert.equal(auth.getUser(), null);
  });

  it("returns empty auth headers when unauthenticated", async () => {
    const auth = getAuthProvider();
    const headers: Record<string, string | undefined> = await auth.getAuthHeaders();
    assert.deepEqual(headers, {});
    assert.equal(headers["Authorization"], undefined);
    assert.equal(headers["X-User-Id"], undefined);
    assert.equal(headers["X-User-Role"], undefined);
  });

  it("manages session strictly in-memory", async () => {
    const provider = new InMemoryAuthProvider();
    const userInfo: UserInfo = {
      userId: "usr-123",
      username: "operator",
      roles: ["operator"],
      permissions: ["vm:read", "vm:control"],
    };

    provider.setSession("test-bearer-token-secret", userInfo);

    assert.equal(provider.isAuthenticated(), true);
    assert.equal(provider.getToken(), "test-bearer-token-secret");
    assert.equal(provider.getUser()?.username, "operator");

    const headers: Record<string, string | undefined> = await provider.getAuthHeaders();
    assert.deepEqual(headers, {
      Authorization: "Bearer test-bearer-token-secret",
    });

    // Verify no untrusted client-side spoofing headers are injected
    assert.equal("X-User-Id" in headers, false);
    assert.equal("X-User-Role" in headers, false);

    // Verify clear session removes token and user immediately
    provider.clearSession();
    assert.equal(provider.isAuthenticated(), false);
    assert.equal(provider.getToken(), null);
    assert.equal(provider.getUser(), null);
    assert.deepEqual(await provider.getAuthHeaders(), {});
  });

  it("allows plugging in custom production identity providers", async () => {
    class MockOIDCAuthProvider {
      async getToken() {
        return "oidc-jwt-token";
      }
      async getAuthHeaders() {
        return { Authorization: "Bearer oidc-jwt-token" };
      }
      isAuthenticated() {
        return true;
      }
      getUser() {
        return {
          userId: "oidc-sub-001",
          username: "oidc-user",
          roles: ["admin"],
          permissions: ["*"],
        };
      }
    }

    setAuthProvider(new MockOIDCAuthProvider());
    const auth = getAuthProvider();

    assert.equal(auth.isAuthenticated(), true);
    assert.equal(await auth.getToken(), "oidc-jwt-token");
    assert.equal(auth.getUser()?.username, "oidc-user");
    assert.deepEqual(await auth.getAuthHeaders(), {
      Authorization: "Bearer oidc-jwt-token",
    });
  });
});
