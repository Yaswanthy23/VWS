import { describe, it, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { ApiClient, ApiError } from "@/lib/api/client";
import { InMemoryAuthProvider, setAuthProvider } from "@/lib/auth";
import {
  isSafeCallbackRedirect,
  isSafeReturnPath,
  MCP_OAUTH_CLIENT_ID,
  MCP_OAUTH_SCOPE,
  validateLoopbackRedirectUri,
  validateMCPAuthorizeSearchParams,
} from "@/lib/mcpOAuth";

function buildValidParams(overrides: Record<string, string | null> = {}): URLSearchParams {
  const base: Record<string, string> = {
    client_id: MCP_OAUTH_CLIENT_ID,
    redirect_uri: "http://127.0.0.1:54321/callback",
    code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
    code_challenge_method: "S256",
    state: "csrf-state-12345678",
    scope: MCP_OAUTH_SCOPE,
  };
  const sp = new URLSearchParams();
  for (const [k, v] of Object.entries(base)) {
    const val = k in overrides ? overrides[k] : v;
    if (val !== null) {
      sp.set(k, val);
    }
  }
  return sp;
}

describe("Phase B: Frontend /mcp-authorize OAuth 2.1 + PKCE Validation & API Integration", () => {
  let authProvider: InMemoryAuthProvider;

  beforeEach(() => {
    authProvider = new InMemoryAuthProvider();
    setAuthProvider(authProvider);
  });

  it("accepts a valid authorization request and preserves exact parameters", () => {
    const sp = buildValidParams();
    const res = validateMCPAuthorizeSearchParams(sp);
    assert.equal(res.ok, true);
    if (res.ok) {
      assert.equal(res.params.client_id, MCP_OAUTH_CLIENT_ID);
      assert.equal(res.params.redirect_uri, "http://127.0.0.1:54321/callback");
      assert.equal(res.params.code_challenge, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
      assert.equal(res.params.code_challenge_method, "S256");
      assert.equal(res.params.state, "csrf-state-12345678");
      assert.equal(res.params.scope, MCP_OAUTH_SCOPE);
    }
  });

  it("accepts DCR client_id with approved Antigravity callback URIs and optional resource", () => {
    const sp = new URLSearchParams({
      client_id: "vws-dcr-abc123456789",
      redirect_uri: "https://antigravity.google/oauth-callback",
      code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
      code_challenge_method: "S256",
      state: "csrf-state-12345678",
      scope: MCP_OAUTH_SCOPE,
      resource: "https://vws.example.com/mcp",
    });
    const res = validateMCPAuthorizeSearchParams(sp);
    assert.equal(res.ok, true);
    if (res.ok) {
      assert.equal(res.params.client_id, "vws-dcr-abc123456789");
      assert.equal(res.params.redirect_uri, "https://antigravity.google/oauth-callback");
      assert.equal(res.params.resource, "https://vws.example.com/mcp");
    }

    const badDcr = new URLSearchParams({
      client_id: "vws-dcr-abc123456789",
      redirect_uri: "https://evil.example.com/oauth-callback",
      code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
      code_challenge_method: "S256",
      state: "csrf-state-12345678",
      scope: MCP_OAUTH_SCOPE,
    });
    assert.equal(validateMCPAuthorizeSearchParams(badDcr).ok, false);
  });

  it("rejects invalid client_id", () => {
    const res = validateMCPAuthorizeSearchParams(buildValidParams({ client_id: "evil-client" }));
    assert.equal(res.ok, false);
    if (!res.ok) assert.match(res.error, /client_id/);
  });

  it("rejects invalid or non-loopback redirect_uri values", () => {
    const badUris = [
      "https://evil.example.com/callback",
      "http://localhost:54321/callback",
      "http://127.0.0.1:80/callback",
      "http://127.0.0.1:54321/other",
      "http://127.0.0.1:54321/callback?extra=1",
      "http://127.0.0.1:54321/callback#frag",
      "http://user@127.0.0.1:54321/callback",
    ];
    for (const uri of badUris) {
      assert.equal(validateLoopbackRedirectUri(uri), null);
      const res = validateMCPAuthorizeSearchParams(buildValidParams({ redirect_uri: uri }));
      assert.equal(res.ok, false);
    }
  });

  it("rejects unsupported PKCE methods (plain or missing)", () => {
    assert.equal(
      validateMCPAuthorizeSearchParams(buildValidParams({ code_challenge_method: "plain" })).ok,
      false
    );
    assert.equal(
      validateMCPAuthorizeSearchParams(buildValidParams({ code_challenge_method: null })).ok,
      false
    );
  });

  it("rejects missing or arbitrary scopes", () => {
    assert.equal(validateMCPAuthorizeSearchParams(buildValidParams({ scope: null })).ok, false);
    assert.equal(
      validateMCPAuthorizeSearchParams(buildValidParams({ scope: "admin:*" })).ok,
      false
    );
  });

  it("validates safe return paths for unauthenticated login redirect and blocks open redirects", () => {
    assert.equal(
      isSafeReturnPath("/mcp-authorize?client_id=vws-mcp-bridge&state=12345678"),
      true
    );
    assert.equal(isSafeReturnPath("//evil.com/mcp-authorize"), false);
    assert.equal(isSafeReturnPath("https://evil.com/mcp-authorize"), false);
    assert.equal(isSafeReturnPath("/settings"), false);
    assert.equal(isSafeReturnPath("/mcp-authorize\\evil"), false);
  });

  it("sends explicit consent=true and X-Requested-With CSRF header on approval and validates callback", async () => {
    const calls: Array<{ url: string; init?: RequestInit }> = [];
    const mockFetch = async (input: string | URL | Request, init?: RequestInit) => {
      calls.push({ url: input.toString(), init });
      return new Response(
        JSON.stringify({
          code: "auth-code-xyz",
          state: "csrf-state-12345678",
          redirect_to: "http://127.0.0.1:54321/callback?code=auth-code-xyz&state=csrf-state-12345678",
          expires_in: 60,
        }),
        { status: 200, headers: { "content-type": "application/json" } }
      );
    };

    const client = new ApiClient({
      baseUrl: "http://127.0.0.1:8000",
      fetchFn: mockFetch as unknown as typeof fetch,
    });

    const resp = await client.auth.mcpAuthorize({
      client_id: MCP_OAUTH_CLIENT_ID,
      redirect_uri: "http://127.0.0.1:54321/callback",
      code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
      code_challenge_method: "S256",
      state: "csrf-state-12345678",
      scope: MCP_OAUTH_SCOPE,
      consent: true,
    });

    assert.equal(calls.length, 1);
    assert.equal(calls[0].url, "http://127.0.0.1:8000/api/v1/auth/mcp/authorize");
    assert.equal(calls[0].init?.credentials, "include");
    const hdrs = calls[0].init?.headers as Record<string, string>;
    assert.equal(hdrs["X-Requested-With"], "XMLHttpRequest");

    const sentBody = JSON.parse(String(calls[0].init?.body));
    assert.equal(sentBody.consent, true);
    assert.equal(sentBody.state, "csrf-state-12345678");
    assert.equal("password" in sentBody, false);
    assert.equal("access_token" in sentBody, false);

    assert.equal(
      isSafeCallbackRedirect(resp.redirect_to, "http://127.0.0.1:54321/callback"),
      true
    );
    assert.equal(
      isSafeCallbackRedirect("https://evil.example.com/callback?code=1", "http://127.0.0.1:54321/callback"),
      false
    );
  });

  it("handles explicit cancellation without issuing an authorization request", () => {
    const sp = buildValidParams();
    const res = validateMCPAuthorizeSearchParams(sp);
    assert.equal(res.ok, true);
    if (res.ok) {
      const cancelRedirect = `${res.params.redirect_uri}?error=access_denied&state=${encodeURIComponent(
        res.params.state
      )}`;
      assert.equal(isSafeCallbackRedirect(cancelRedirect, res.params.redirect_uri), true);
      assert.match(cancelRedirect, /error=access_denied/);
      assert.match(cancelRedirect, /state=csrf-state-12345678/);
    }
  });

  it("surfaces safe errors on 401 unauthenticated/expired and 403 CSRF rejection without leaking secrets", async () => {
    for (const [status, detail] of [
      [401, "Session expired"],
      [403, "CSRF validation failed"],
      [400, "Expired authorization request"],
    ] as const) {
      const mockFetch = async () =>
        new Response(JSON.stringify({ detail }), {
          status,
          headers: { "content-type": "application/json" },
        });
      const client = new ApiClient({
        baseUrl: "http://127.0.0.1:8000",
        fetchFn: mockFetch as unknown as typeof fetch,
      });

      await assert.rejects(
        () =>
          client.auth.mcpAuthorize({
            client_id: MCP_OAUTH_CLIENT_ID,
            redirect_uri: "http://127.0.0.1:54321/callback",
            code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
            code_challenge_method: "S256",
            state: "csrf-state-12345678",
            scope: MCP_OAUTH_SCOPE,
            consent: true,
          }),
        (err: unknown) => {
          assert.ok(err instanceof ApiError);
          assert.equal(err.status, status);
          assert.equal(err.message, detail);
          return true;
        }
      );
    }
  });
});
