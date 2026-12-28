/**
 * Strict OAuth 2.1 + PKCE (S256) parameter validation and redirect safety
 * for the VWS MCP Browser Consent flow (/mcp-authorize).
 */

export const MCP_OAUTH_CLIENT_ID = "vws-mcp-bridge";
export const MCP_OAUTH_SCOPE = "vws:mcp";

export const ALLOWED_ANTIGRAVITY_REDIRECT_URIS = [
  "https://antigravity.google/oauth-callback",
  "https://antigravity.google.com/oauth/callback",
] as const;

const CODE_CHALLENGE_RE = /^[A-Za-z0-9_-]{43,128}$/;
const DCR_CLIENT_ID_RE = /^vws-dcr-[A-Za-z0-9_-]{8,80}$/;

export interface ValidatedMCPAuthorizeParams {
  client_id: string;
  redirect_uri: string;
  code_challenge: string;
  code_challenge_method: "S256";
  state: string;
  scope: typeof MCP_OAUTH_SCOPE;
  resource?: string;
}

export type MCPAuthorizeParamValidationResult =
  | { ok: true; params: ValidatedMCPAuthorizeParams }
  | { ok: false; error: string };

/**
 * Validates that redirect_uri is strictly http://127.0.0.1:<port>/callback
 * with an ephemeral/non-privileged port (1024..65535) and no userinfo, query, or fragment.
 */
export function validateLoopbackRedirectUri(rawUri: string | null | undefined): string | null {
  const trimmed = (rawUri ?? "").trim();
  if (!trimmed) return null;

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }

  if (parsed.protocol !== "http:") return null;
  if (parsed.hostname !== "127.0.0.1") return null;
  if (parsed.username !== "" || parsed.password !== "") return null;
  if (!parsed.port) return null;

  const portNum = Number(parsed.port);
  if (!Number.isInteger(portNum) || portNum < 1024 || portNum > 65535) return null;
  if (parsed.pathname !== "/callback") return null;
  if (parsed.search !== "" || parsed.hash !== "") return null;

  return `http://127.0.0.1:${portNum}/callback`;
}

export function validateAllowedRedirectUriForClient(
  clientId: string,
  rawUri: string | null | undefined
): string | null {
  const trimmed = (rawUri ?? "").trim();
  if (!trimmed) return null;
  if (clientId === MCP_OAUTH_CLIENT_ID) {
    return validateLoopbackRedirectUri(trimmed);
  }
  if (DCR_CLIENT_ID_RE.test(clientId)) {
    return (ALLOWED_DCR_REDIRECT_URIS_SET.has(trimmed)) ? trimmed : null;
  }
  return null;
}

const ALLOWED_DCR_REDIRECT_URIS_SET = new Set<string>(ALLOWED_ANTIGRAVITY_REDIRECT_URIS);

/**
 * Parses and strictly validates incoming /mcp-authorize query parameters,
 * preserving exact values without modification.
 */
export function validateMCPAuthorizeSearchParams(
  searchParams: Pick<URLSearchParams, "get">
): MCPAuthorizeParamValidationResult {
  const clientId = searchParams.get("client_id");
  const redirectUri = searchParams.get("redirect_uri");
  const codeChallenge = searchParams.get("code_challenge");
  const codeChallengeMethod = searchParams.get("code_challenge_method");
  const state = searchParams.get("state");
  const scope = searchParams.get("scope");
  const resource = searchParams.get("resource");

  const isBridge = clientId === MCP_OAUTH_CLIENT_ID;
  const isDcr = Boolean(clientId && DCR_CLIENT_ID_RE.test(clientId));
  if (!clientId || (!isBridge && !isDcr)) {
    return {
      ok: false,
      error: "Invalid or unsupported client_id.",
    };
  }

  const validatedRedirect = validateAllowedRedirectUriForClient(clientId, redirectUri);
  if (!validatedRedirect || validatedRedirect !== redirectUri) {
    return {
      ok: false,
      error: "Invalid redirect_uri for this OAuth client.",
    };
  }

  if (codeChallengeMethod !== "S256") {
    return {
      ok: false,
      error: "Unsupported code_challenge_method. PKCE S256 is required.",
    };
  }

  if (!codeChallenge || !CODE_CHALLENGE_RE.test(codeChallenge)) {
    return {
      ok: false,
      error: "Invalid or missing PKCE code_challenge.",
    };
  }

  if (!state || state.length < 8 || state.length > 256) {
    return {
      ok: false,
      error: "Invalid or missing OAuth state parameter (8–256 characters required).",
    };
  }

  if (scope !== MCP_OAUTH_SCOPE) {
    return {
      ok: false,
      error: `Invalid or missing scope. Only '${MCP_OAUTH_SCOPE}' is permitted.`,
    };
  }

  let cleanResource: string | undefined;
  if (resource !== null && resource.trim() !== "") {
    try {
      const rUrl = new URL(resource.trim());
      if (rUrl.protocol !== "http:" && rUrl.protocol !== "https:") {
        return { ok: false, error: "Invalid OAuth resource parameter." };
      }
      cleanResource = resource.trim();
    } catch {
      return { ok: false, error: "Invalid OAuth resource parameter." };
    }
  }

  return {
    ok: true,
    params: {
      client_id: clientId,
      redirect_uri: validatedRedirect,
      code_challenge: codeChallenge,
      code_challenge_method: "S256",
      state,
      scope: MCP_OAUTH_SCOPE,
      ...(cleanResource ? { resource: cleanResource } : {}),
    },
  };
}

/**
 * Verifies that a post-login return path is strictly a relative /mcp-authorize path
 * (prevents open redirects on /login?next=...).
 */
export function isSafeReturnPath(nextPath: string | null | undefined): nextPath is string {
  if (!nextPath) return false;
  if (!nextPath.startsWith("/mcp-authorize")) return false;
  if (nextPath.startsWith("//") || nextPath.includes("\\")) return false;
  return true;
}

/**
 * Verifies that a backend-returned redirect_to URL targets the exact validated
 * callback redirect_uri before browser navigation.
 */
export function isSafeCallbackRedirect(
  redirectTo: string | null | undefined,
  expectedRedirectUri: string
): boolean {
  if (!redirectTo) return false;
  try {
    const target = new URL(redirectTo);
    const expected = new URL(expectedRedirectUri);
    return (
      target.protocol === expected.protocol &&
      target.hostname === expected.hostname &&
      target.port === expected.port &&
      target.pathname === expected.pathname
    );
  } catch {
    return false;
  }
}
